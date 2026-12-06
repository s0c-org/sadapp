use crate::unix_timestamp;
use ring::digest::{Context, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
#[cfg(test)]
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

const BUILTIN_MANIFEST: &[u8] = include_bytes!("../manifests/custom-checks.json");
const MAX_CHECKS: usize = 64;
const MAX_COMMANDS: usize = 128;
const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
const MAX_PROGRAM_BYTES: u64 = 128 * 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_METRICS: usize = 64;
const MAX_MESSAGES: usize = 64;
const MAX_MESSAGE_BYTES: usize = 1024;
const MIN_INTERVAL_SECONDS: u64 = 10;
const MAX_INTERVAL_SECONDS: u64 = 86_400;
const DEFAULT_TIMEOUT_SECONDS: u64 = 10;
const MAX_TIMEOUT_SECONDS: u64 = 60;
const MAX_COLLECTION_SECONDS: u64 = 300;

#[derive(Clone, Debug, Serialize, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    ExecuteProcess,
    ReadProcesses,
    ReadServices,
    ReadFilesystem,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u8,
    checks: Vec<Probe>,
    #[serde(default)]
    command_allowlist: Vec<CommandDefinition>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, tag = "runner", rename_all = "snake_case")]
enum Probe {
    Service {
        id: String,
        interval_seconds: u64,
        capabilities: Vec<Capability>,
        parameters: ServiceParameters,
    },
    Process {
        id: String,
        interval_seconds: u64,
        capabilities: Vec<Capability>,
        parameters: ProcessParameters,
    },
    Directory {
        id: String,
        interval_seconds: u64,
        capabilities: Vec<Capability>,
        parameters: DirectoryParameters,
    },
    Command {
        id: String,
        interval_seconds: u64,
        capabilities: Vec<Capability>,
        command: String,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceParameters {
    unit: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProcessParameters {
    name: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectoryParameters {
    path: PathBuf,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandDefinition {
    id: String,
    program: PathBuf,
    program_sha256: String,
    #[serde(default)]
    args: Vec<String>,
    capabilities: Vec<Capability>,
    #[serde(default)]
    timeout_seconds: Option<u64>,
    result: NormalizedResultKind,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum NormalizedResultKind {
    Metric,
    Check,
    Log,
}

#[derive(Clone, Debug, Serialize)]
pub struct CustomChecksHealth {
    trust_mode: String,
    manifest_sha256: String,
    configured_checks: usize,
    last_collected_at: u64,
    min_interval_seconds: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct CustomChecksSnapshot {
    pub collected_at: u64,
    pub manifest_sha256: String,
    pub trust_mode: String,
    pub results: Vec<CustomCheckResult>,
}

#[derive(Clone, Debug, Serialize)]
pub struct CustomCheckResult {
    pub id: String,
    pub runner: String,
    pub interval_seconds: u64,
    pub observed_at: u64,
    pub duration_ms: f64,
    pub status: String,
    pub message: String,
    pub metrics: Vec<NormalizedMetric>,
    pub checks: Vec<NormalizedCheck>,
    pub logs: Vec<NormalizedLog>,
}

#[derive(Clone, Debug, Serialize)]
pub struct NormalizedMetric {
    name: String,
    value: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    unit: Option<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    labels: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct NormalizedCheck {
    name: String,
    status: String,
    message: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct NormalizedLog {
    severity: String,
    source: String,
    message: String,
}

#[derive(Default)]
struct RuntimeState {
    last_started_at: HashMap<String, u64>,
    latest: HashMap<String, CustomCheckResult>,
}

pub struct CustomCheckRuntime {
    manifest_sha256: String,
    trust_mode: String,
    checks: Vec<Probe>,
    commands: HashMap<String, CommandDefinition>,
    state: Mutex<RuntimeState>,
    redactions: Vec<String>,
}

fn process_identifier_matches(value: &OsStr, expected: &str) -> bool {
    let basename = Path::new(value)
        .file_name()
        .unwrap_or(value)
        .to_string_lossy()
        .to_ascii_lowercase();
    let candidate = basename.strip_suffix(".exe").unwrap_or(&basename);
    if candidate.contains(expected) {
        return true;
    }
    // Linux /proc/<pid>/comm names are limited to 15 bytes. A long executable
    // therefore appears truncated even though the process is healthy.
    let truncated = expected.chars().take(15).collect::<String>();
    candidate == truncated
}

impl CustomCheckRuntime {
    #[cfg(test)]
    pub(crate) fn builtin() -> Self {
        Self::from_bytes(BUILTIN_MANIFEST, None, "built_in").expect("valid built-in manifest")
    }

    pub fn from_environment() -> io::Result<Self> {
        match env::var_os("API_CUSTOM_CHECKS_MANIFEST") {
            Some(path) => {
                let expected_pin = env::var("API_CUSTOM_CHECKS_MANIFEST_SHA256")
                    .ok()
                    .filter(|value| !value.trim().is_empty())
                    .ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "API_CUSTOM_CHECKS_MANIFEST_SHA256 is required for a custom manifest",
                        )
                    })?;
                let path = PathBuf::from(path);
                let metadata = fs::symlink_metadata(&path)?;
                if metadata.file_type().is_symlink() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "custom-check manifest must not be a symbolic link",
                    ));
                }
                if !metadata.is_file() || metadata.len() > MAX_MANIFEST_BYTES {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "custom-check manifest must be a regular file of at most 1 MiB",
                    ));
                }
                let bytes = fs::read(path)?;
                Self::from_bytes(&bytes, Some(expected_pin), "pinned")
            }
            None => {
                if env::var_os("API_CUSTOM_CHECKS_MANIFEST_SHA256").is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "API_CUSTOM_CHECKS_MANIFEST_SHA256 is set without API_CUSTOM_CHECKS_MANIFEST",
                    ));
                }
                Self::from_bytes(BUILTIN_MANIFEST, None, "built_in")
            }
        }
    }

    fn from_bytes(
        bytes: &[u8],
        expected_pin: Option<String>,
        trust_mode: &str,
    ) -> io::Result<Self> {
        let manifest_sha256 = sha256_hex(bytes);
        if let Some(expected) = expected_pin.as_deref() {
            let expected = expected.trim().to_ascii_lowercase();
            if expected.len() != 64
                || !expected.bytes().all(|byte| byte.is_ascii_hexdigit())
                || expected != manifest_sha256
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "custom-check manifest SHA-256 does not match API_CUSTOM_CHECKS_MANIFEST_SHA256",
                ));
            }
        }

        let manifest: Manifest = serde_json::from_slice(bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        validate_manifest(&manifest)?;
        let commands = manifest
            .command_allowlist
            .iter()
            .cloned()
            .map(|command| (command.id.clone(), command))
            .collect();

        let mut redactions = Vec::new();
        for name in [
            "API_KEY_SECRET",
            "API_INVITE_TOKEN",
            "API_INVITATION_LINK",
            "API_CUSTOM_CHECKS_REDACT_VALUES",
        ] {
            if let Ok(value) = env::var(name) {
                redactions.extend(
                    value
                        .split(',')
                        .filter(|value| value.len() >= 4)
                        .map(str::to_owned),
                );
            }
        }

        Ok(Self {
            manifest_sha256,
            trust_mode: trust_mode.to_string(),
            checks: manifest.checks,
            commands,
            state: Mutex::new(RuntimeState::default()),
            redactions,
        })
    }

    pub fn min_interval_seconds(&self) -> u64 {
        self.checks
            .iter()
            .map(probe_interval)
            .min()
            .unwrap_or(MIN_INTERVAL_SECONDS)
    }

    pub fn collect_due(&self, shutdown_requested: &AtomicBool) -> CustomChecksSnapshot {
        let now = unix_timestamp();
        let started = Instant::now();
        for probe in &self.checks {
            if shutdown_requested.load(Ordering::Acquire) {
                break;
            }
            if started.elapsed() >= Duration::from_secs(MAX_COLLECTION_SECONDS) {
                break;
            }
            let should_run = {
                let mut state = self
                    .state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let previous = state.last_started_at.get(probe_id(probe)).copied();
                if previous
                    .map(|last| now.saturating_sub(last) < probe_interval(probe))
                    .unwrap_or(false)
                {
                    false
                } else {
                    state
                        .last_started_at
                        .insert(probe_id(probe).to_string(), now);
                    true
                }
            };
            if should_run {
                let result = self.execute_probe(probe, shutdown_requested);
                self.state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .latest
                    .insert(probe_id(probe).to_string(), result);
            }
        }

        let latest = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .latest
            .clone();
        let mut results = self
            .checks
            .iter()
            .filter_map(|probe| latest.get(probe_id(probe)).cloned())
            .collect::<Vec<_>>();
        results.sort_by(|left, right| left.id.cmp(&right.id));
        CustomChecksSnapshot {
            collected_at: unix_timestamp(),
            manifest_sha256: self.manifest_sha256.clone(),
            trust_mode: self.trust_mode.clone(),
            results,
        }
    }

    pub fn health(&self, snapshot: Option<&CustomChecksSnapshot>) -> CustomChecksHealth {
        CustomChecksHealth {
            trust_mode: self.trust_mode.clone(),
            manifest_sha256: self.manifest_sha256.clone(),
            configured_checks: self.checks.len(),
            last_collected_at: snapshot.map(|snapshot| snapshot.collected_at).unwrap_or(0),
            min_interval_seconds: self.min_interval_seconds(),
        }
    }

    fn execute_probe(&self, probe: &Probe, shutdown_requested: &AtomicBool) -> CustomCheckResult {
        let started = Instant::now();
        let result = match probe {
            Probe::Service { parameters, .. } => {
                self.run_service_probe(&parameters.unit, shutdown_requested)
            }
            Probe::Process { parameters, .. } => self.run_process_probe(&parameters.name),
            Probe::Directory { parameters, .. } => self.run_directory_probe(&parameters.path),
            Probe::Command {
                id: _,
                command,
                capabilities,
                ..
            } => self.run_command_probe(command, capabilities, shutdown_requested),
        };
        CustomCheckResult {
            id: probe_id(probe).to_string(),
            runner: probe_runner(probe).to_string(),
            interval_seconds: probe_interval(probe),
            observed_at: unix_timestamp(),
            duration_ms: started.elapsed().as_secs_f64() * 1000.0,
            status: redact_status(&result.status),
            message: self.redact(&result.message),
            metrics: result
                .metrics
                .into_iter()
                .map(|mut metric| {
                    metric.name = self.redact(&metric.name);
                    metric.unit = metric.unit.map(|unit| self.redact(&unit));
                    metric.labels = metric
                        .labels
                        .into_iter()
                        .map(|(key, value)| (self.redact(&key), self.redact(&value)))
                        .collect();
                    metric
                })
                .collect(),
            checks: result
                .checks
                .into_iter()
                .map(|mut check| {
                    check.name = self.redact(&check.name);
                    check.message = self.redact(&check.message);
                    check
                })
                .collect(),
            logs: result
                .logs
                .into_iter()
                .map(|mut log| {
                    log.source = self.redact(&log.source);
                    log.message = self.redact(&log.message);
                    log
                })
                .collect(),
        }
    }

    fn run_service_probe(&self, unit: &str, shutdown_requested: &AtomicBool) -> ProbeOutcome {
        let systemctl = ["/usr/bin/systemctl", "/bin/systemctl"]
            .into_iter()
            .find(|path| Path::new(path).is_file())
            .unwrap_or("/usr/bin/systemctl");
        let execution = run_bounded_child(
            Path::new(systemctl),
            &[
                "is-active".to_string(),
                "--quiet".to_string(),
                unit.to_string(),
            ],
            Duration::from_secs(DEFAULT_TIMEOUT_SECONDS),
            shutdown_requested,
        );
        match execution {
            Ok(execution) if execution.cancelled => ProbeOutcome::cancelled(),
            Ok(execution) if execution.timed_out => ProbeOutcome::timed_out("service probe"),
            Ok(execution) if execution.success => ProbeOutcome::check(
                "ok",
                format!("{unit} is active"),
                vec![NormalizedCheck {
                    name: unit.to_string(),
                    status: "ok".into(),
                    message: "service is active".into(),
                }],
            ),
            Ok(execution) => ProbeOutcome::check(
                "critical",
                bounded_message(format!(
                    "{} is not active (exit {})",
                    unit,
                    execution
                        .status_code
                        .map(|code| code.to_string())
                        .unwrap_or_else(|| "unknown".into())
                )),
                vec![NormalizedCheck {
                    name: unit.to_string(),
                    status: "critical".into(),
                    message: "service is not active".into(),
                }],
            ),
            Err(error) => ProbeOutcome::unknown(format!("service probe failed: {error}")),
        }
    }

    fn run_process_probe(&self, name: &str) -> ProbeOutcome {
        let mut system = System::new();
        system.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cmd(UpdateKind::OnlyIfNotSet)
                .with_exe(UpdateKind::OnlyIfNotSet)
                .without_tasks(),
        );
        let expected = name.to_ascii_lowercase();
        let matches = system
            .processes()
            .values()
            .filter(|process| {
                process_identifier_matches(process.name(), &expected)
                    || process
                        .exe()
                        .and_then(Path::file_name)
                        .is_some_and(|candidate| process_identifier_matches(candidate, &expected))
                    || process.cmd().first().is_some_and(|candidate| {
                        process_identifier_matches(candidate.as_os_str(), &expected)
                    })
            })
            .count();
        let status = if matches > 0 { "ok" } else { "critical" };
        ProbeOutcome::metric(
            status,
            if matches > 0 {
                format!("{name} process is present")
            } else {
                format!("{name} process is absent")
            },
            vec![NormalizedMetric {
                name: format!("{name}.process_count"),
                value: matches as f64,
                unit: Some("processes".into()),
                labels: BTreeMap::new(),
            }],
        )
    }

    fn run_directory_probe(&self, path: &Path) -> ProbeOutcome {
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) => {
                return ProbeOutcome::check(
                    "critical",
                    format!(
                        "directory unavailable: {path_display}: {error}",
                        path_display = path.display()
                    ),
                    vec![NormalizedCheck {
                        name: path.to_string_lossy().into_owned(),
                        status: "critical".into(),
                        message: "directory metadata is unavailable".into(),
                    }],
                );
            }
        };
        if !metadata.is_dir() {
            return ProbeOutcome::check(
                "critical",
                format!("path is not a directory: {}", path.display()),
                vec![NormalizedCheck {
                    name: path.to_string_lossy().into_owned(),
                    status: "critical".into(),
                    message: "path is not a directory".into(),
                }],
            );
        }
        let entries = fs::read_dir(path)
            .map(|entries| entries.take(1024).filter(Result::is_ok).count())
            .unwrap_or(0);
        ProbeOutcome {
            status: "ok".into(),
            message: format!("directory is available: {}", path.display()),
            metrics: vec![NormalizedMetric {
                name: format!("{}.entries", path.display()),
                value: entries as f64,
                unit: Some("entries".into()),
                labels: BTreeMap::new(),
            }],
            checks: vec![NormalizedCheck {
                name: path.to_string_lossy().into_owned(),
                status: "ok".into(),
                message: "directory is available".into(),
            }],
            logs: Vec::new(),
        }
    }

    fn run_command_probe(
        &self,
        command_id: &str,
        granted_capabilities: &[Capability],
        shutdown_requested: &AtomicBool,
    ) -> ProbeOutcome {
        let Some(command) = self.commands.get(command_id) else {
            return ProbeOutcome::unknown("command is not present in exact allowlist");
        };
        if !capabilities_include(granted_capabilities, &command.capabilities) {
            return ProbeOutcome::unknown("probe does not grant every command capability");
        }
        let timeout = Duration::from_secs(
            command
                .timeout_seconds
                .unwrap_or(DEFAULT_TIMEOUT_SECONDS)
                .clamp(1, MAX_TIMEOUT_SECONDS),
        );
        let execution =
            match run_bounded_child(&command.program, &command.args, timeout, shutdown_requested) {
                Ok(execution) => execution,
                Err(error) => {
                    return ProbeOutcome::unknown(format!("command failed to start: {error}"));
                }
            };
        if execution.cancelled {
            return ProbeOutcome::cancelled();
        }
        if execution.timed_out {
            return ProbeOutcome::timed_out(&command.id);
        }
        if execution.output_truncated {
            return ProbeOutcome::unknown("command output exceeded 64 KiB");
        }
        if !execution.success {
            return ProbeOutcome::check(
                "critical",
                bounded_message(format!(
                    "allowlisted command exited {}: {}",
                    execution
                        .status_code
                        .map(|code| code.to_string())
                        .unwrap_or_else(|| "unknown".into()),
                    String::from_utf8_lossy(&execution.stderr).trim()
                )),
                vec![NormalizedCheck {
                    name: command.id.clone(),
                    status: "critical".into(),
                    message: "allowlisted command failed".into(),
                }],
            );
        }
        match command.result {
            NormalizedResultKind::Metric => normalize_metrics(&execution.stdout)
                .unwrap_or_else(ProbeOutcome::normalization_error),
            NormalizedResultKind::Check => normalize_checks(&execution.stdout)
                .unwrap_or_else(ProbeOutcome::normalization_error),
            NormalizedResultKind::Log => {
                normalize_logs(&execution.stdout).unwrap_or_else(ProbeOutcome::normalization_error)
            }
        }
    }

    fn redact(&self, text: &str) -> String {
        redact_known_values(text, &self.redactions)
    }
}

fn validate_manifest(manifest: &Manifest) -> io::Result<()> {
    if manifest.version != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "custom-check manifest version must be 1",
        ));
    }
    if manifest.checks.is_empty() || manifest.checks.len() > MAX_CHECKS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("custom-check manifest must contain 1..={MAX_CHECKS} checks"),
        ));
    }
    if manifest.command_allowlist.len() > MAX_COMMANDS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("custom-check command allowlist exceeds {MAX_COMMANDS} entries"),
        ));
    }

    let mut check_ids = HashSet::new();
    for probe in &manifest.checks {
        validate_identifier(probe_id(probe))?;
        if !check_ids.insert(probe_id(probe)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("duplicate custom-check id {}", probe_id(probe)),
            ));
        }
        if !(MIN_INTERVAL_SECONDS..=MAX_INTERVAL_SECONDS).contains(&probe_interval(probe)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "custom-check {} interval must be {MIN_INTERVAL_SECONDS}..={MAX_INTERVAL_SECONDS}",
                    probe_id(probe)
                ),
            ));
        }
        validate_probe(probe)?;
    }

    let mut command_ids = HashSet::new();
    for command in &manifest.command_allowlist {
        validate_identifier(&command.id)?;
        if !command_ids.insert(command.id.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("duplicate command allowlist id {}", command.id),
            ));
        }
        validate_command(command)?;
    }
    for probe in &manifest.checks {
        if let Probe::Command { command, .. } = probe
            && !command_ids.contains(command.as_str())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("custom-check references unknown command {command}"),
            ));
        }
    }
    Ok(())
}

fn validate_probe(probe: &Probe) -> io::Result<()> {
    let expected = match probe {
        Probe::Service {
            capabilities,
            parameters,
            ..
        } => {
            validate_capabilities(capabilities, &[Capability::ReadServices])?;
            if !valid_unit_name(&parameters.unit) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "service probe unit must be a plain systemd unit name",
                ));
            }
            Capability::ReadServices
        }
        Probe::Process {
            capabilities,
            parameters,
            ..
        } => {
            validate_capabilities(capabilities, &[Capability::ReadProcesses])?;
            if parameters.name.is_empty() || parameters.name.len() > 128 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "process probe name must contain 1..=128 bytes",
                ));
            }
            Capability::ReadProcesses
        }
        Probe::Directory {
            capabilities,
            parameters,
            ..
        } => {
            validate_capabilities(capabilities, &[Capability::ReadFilesystem])?;
            if !parameters.path.is_absolute() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "directory probe path must be absolute",
                ));
            }
            Capability::ReadFilesystem
        }
        Probe::Command { capabilities, .. } => {
            validate_capabilities(capabilities, &[Capability::ExecuteProcess])?;
            Capability::ExecuteProcess
        }
    };
    if !probe_capabilities(probe).contains(&expected) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "custom-check {} is missing its required capability",
                probe_id(probe)
            ),
        ));
    }
    Ok(())
}

fn validate_command(command: &CommandDefinition) -> io::Result<()> {
    validate_capabilities(&command.capabilities, &[Capability::ExecuteProcess])?;
    if !command.program.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "allowlisted command program must be an absolute path",
        ));
    }
    if command.args.len() > 32
        || command
            .args
            .iter()
            .any(|arg| arg.len() > 4096 || arg.as_bytes().contains(&0))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "allowlisted command has too many or overly long arguments",
        ));
    }
    let program_name = command
        .program
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if matches!(
        program_name,
        "sh" | "bash" | "dash" | "zsh" | "ksh" | "csh" | "fish" | "pwsh" | "powershell"
    ) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "shell executables are not permitted by the custom-check runtime",
        ));
    }
    let metadata = fs::symlink_metadata(&command.program)?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "allowlisted command must be a regular file, not a symbolic link",
        ));
    }
    if metadata.mode() & 0o111 == 0 || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "allowlisted command must be executable and not group/world-writable",
        ));
    }
    if unsafe { geteuid() } == 0 && metadata.uid() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "root agent commands must be root-owned",
        ));
    }
    if metadata.len() > MAX_PROGRAM_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("allowlisted command exceeds {} bytes", MAX_PROGRAM_BYTES),
        ));
    }
    let mut file = File::open(&command.program)?;
    let mut prefix = [0_u8; 2];
    if file.read_exact(&mut prefix).is_ok() && prefix == *b"#!" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "interpreted scripts are not permitted; use a pinned native executable",
        ));
    }
    if command.program_sha256.len() != 64
        || !command
            .program_sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "allowlisted command program_sha256 must be a lowercase SHA-256 hex digest",
        ));
    }
    if command.program_sha256 != sha256_file(&command.program)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "allowlisted command program SHA-256 does not match",
        ));
    }
    if command
        .timeout_seconds
        .is_some_and(|timeout| !(1..=MAX_TIMEOUT_SECONDS).contains(&timeout))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("allowlisted command timeout must be 1..={MAX_TIMEOUT_SECONDS} seconds"),
        ));
    }
    Ok(())
}

fn validate_capabilities(capabilities: &[Capability], required: &[Capability]) -> io::Result<()> {
    let unique: HashSet<_> = capabilities.iter().collect();
    if unique.len() != capabilities.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "capabilities must not contain duplicates",
        ));
    }
    if required
        .iter()
        .any(|required| !capabilities.contains(required))
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "probe or command is missing an explicit required capability",
        ));
    }
    Ok(())
}

fn capabilities_include(granted: &[Capability], required: &[Capability]) -> bool {
    required
        .iter()
        .all(|capability| granted.contains(capability))
}

fn validate_identifier(identifier: &str) -> io::Result<()> {
    if identifier.is_empty()
        || identifier.len() > 128
        || !identifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ids must use 1..=128 ASCII letters, digits, '-', '_', '.', or ':'",
        ));
    }
    Ok(())
}

fn valid_unit_name(unit: &str) -> bool {
    unit.len() <= 255
        && unit.ends_with(".service")
        && unit
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'@'))
        && !unit.contains("..")
}

fn probe_id(probe: &Probe) -> &str {
    match probe {
        Probe::Service { id, .. }
        | Probe::Process { id, .. }
        | Probe::Directory { id, .. }
        | Probe::Command { id, .. } => id,
    }
}

fn probe_interval(probe: &Probe) -> u64 {
    match probe {
        Probe::Service {
            interval_seconds, ..
        }
        | Probe::Process {
            interval_seconds, ..
        }
        | Probe::Directory {
            interval_seconds, ..
        }
        | Probe::Command {
            interval_seconds, ..
        } => *interval_seconds,
    }
}

fn probe_runner(probe: &Probe) -> &'static str {
    match probe {
        Probe::Service { .. } => "service",
        Probe::Process { .. } => "process",
        Probe::Directory { .. } => "directory",
        Probe::Command { .. } => "command",
    }
}

fn probe_capabilities(probe: &Probe) -> &[Capability] {
    match probe {
        Probe::Service { capabilities, .. }
        | Probe::Process { capabilities, .. }
        | Probe::Directory { capabilities, .. }
        | Probe::Command { capabilities, .. } => capabilities,
    }
}

struct ProbeOutcome {
    status: String,
    message: String,
    metrics: Vec<NormalizedMetric>,
    checks: Vec<NormalizedCheck>,
    logs: Vec<NormalizedLog>,
}

impl ProbeOutcome {
    fn unknown(message: impl Into<String>) -> Self {
        Self {
            status: "unknown".into(),
            message: bounded_message(message),
            metrics: Vec::new(),
            checks: Vec::new(),
            logs: Vec::new(),
        }
    }

    fn cancelled() -> Self {
        Self::unknown("custom-check cancelled by agent shutdown")
    }

    fn timed_out(label: &str) -> Self {
        Self::unknown(format!("custom-check {label} exceeded its deadline"))
    }

    fn normalization_error(message: String) -> Self {
        Self::unknown(format!("result normalization failed: {message}"))
    }

    fn check(status: &str, message: impl Into<String>, checks: Vec<NormalizedCheck>) -> Self {
        Self {
            status: status.into(),
            message: bounded_message(message),
            metrics: Vec::new(),
            checks,
            logs: Vec::new(),
        }
    }

    fn metric(status: &str, message: impl Into<String>, metrics: Vec<NormalizedMetric>) -> Self {
        Self {
            status: status.into(),
            message: bounded_message(message),
            metrics,
            checks: Vec::new(),
            logs: Vec::new(),
        }
    }
}

fn normalize_metrics(bytes: &[u8]) -> Result<ProbeOutcome, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    let values = match value {
        Value::Array(values) => values,
        value @ Value::Object(_) => vec![value],
        _ => return Err("metric output must be an object or array".into()),
    };
    if values.len() > MAX_METRICS {
        return Err(format!("metric output exceeds {MAX_METRICS} values"));
    }
    let mut metrics = Vec::new();
    for value in values {
        let object = value
            .as_object()
            .ok_or_else(|| "metric entries must be objects".to_string())?;
        let name = required_bounded_string(object, "name")?;
        let number = object
            .get("value")
            .and_then(Value::as_f64)
            .filter(|value| value.is_finite())
            .ok_or_else(|| "metric value must be a finite number".to_string())?;
        let unit = optional_bounded_string(object, "unit")?;
        let labels = object
            .get("labels")
            .map(|value| {
                value
                    .as_object()
                    .ok_or_else(|| "metric labels must be an object".to_string())
                    .and_then(|labels| {
                        if labels.len() > 16 {
                            return Err("metric labels exceed 16 entries".into());
                        }
                        labels
                            .iter()
                            .map(|(key, value)| {
                                let value = value.as_str().ok_or_else(|| {
                                    "metric label values must be strings".to_string()
                                })?;
                                Ok((bounded_string(key, 128), bounded_string(value, 256)))
                            })
                            .collect()
                    })
            })
            .transpose()?
            .unwrap_or_default();
        metrics.push(NormalizedMetric {
            name,
            value: number,
            unit,
            labels,
        });
    }
    Ok(ProbeOutcome::metric("ok", "metrics normalized", metrics))
}

fn normalize_checks(bytes: &[u8]) -> Result<ProbeOutcome, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    let values = match value {
        Value::Array(values) => values,
        value @ Value::Object(_) => vec![value],
        _ => return Err("check output must be an object or array".into()),
    };
    if values.len() > MAX_MESSAGES {
        return Err(format!("check output exceeds {MAX_MESSAGES} values"));
    }
    let mut checks = Vec::new();
    for value in values {
        let object = value
            .as_object()
            .ok_or_else(|| "check entries must be objects".to_string())?;
        checks.push(NormalizedCheck {
            name: required_bounded_string(object, "name")?,
            status: normalize_result_status(
                optional_bounded_string(object, "status")?
                    .as_deref()
                    .unwrap_or("unknown"),
            ),
            message: optional_bounded_string(object, "message")?.unwrap_or_default(),
        });
    }
    let status = aggregate_check_status(checks.iter().map(|check| check.status.as_str()));
    Ok(ProbeOutcome::check(&status, "checks normalized", checks))
}

fn normalize_logs(bytes: &[u8]) -> Result<ProbeOutcome, String> {
    let value: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    let values = match value {
        Value::Array(values) => values,
        value @ Value::Object(_) => vec![value],
        _ => return Err("log output must be an object or array".into()),
    };
    if values.len() > MAX_MESSAGES {
        return Err(format!("log output exceeds {MAX_MESSAGES} values"));
    }
    let mut logs = Vec::new();
    for value in values {
        let object = value
            .as_object()
            .ok_or_else(|| "log entries must be objects".to_string())?;
        let severity =
            optional_bounded_string(object, "severity")?.unwrap_or_else(|| "info".into());
        logs.push(NormalizedLog {
            severity: match severity.to_ascii_lowercase().as_str() {
                "debug" => "debug",
                "warn" | "warning" => "warn",
                "error" | "critical" => "error",
                _ => "info",
            }
            .into(),
            source: optional_bounded_string(object, "source")?
                .unwrap_or_else(|| "custom-check".into()),
            message: required_bounded_string(object, "message")?,
        });
    }
    Ok(ProbeOutcome {
        status: "ok".into(),
        message: "logs normalized".into(),
        metrics: Vec::new(),
        checks: Vec::new(),
        logs,
    })
}

fn required_bounded_string(
    object: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<String, String> {
    optional_bounded_string(object, key)?
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("{key} must be a non-empty string"))
}

fn optional_bounded_string(
    object: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<String>, String> {
    match object.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(bounded_string(value, MAX_MESSAGE_BYTES))),
        Some(_) => Err(format!("{key} must be a string")),
    }
}

fn normalize_result_status(status: &str) -> String {
    match status.trim().to_ascii_lowercase().as_str() {
        "ok" | "healthy" | "pass" | "passing" => "ok",
        "warning" | "warn" => "warning",
        "critical" | "error" | "fail" | "failed" => "critical",
        _ => "unknown",
    }
    .into()
}

fn aggregate_check_status<'a>(statuses: impl Iterator<Item = &'a str>) -> String {
    let mut aggregate = "ok";
    for status in statuses {
        aggregate = match (aggregate, status) {
            (_, "critical") | ("critical", _) => "critical",
            (_, "unknown") | ("unknown", _) => "unknown",
            (_, "warning") | ("warning", _) => "warning",
            _ => "ok",
        };
    }
    aggregate.into()
}

fn redact_status(status: &str) -> String {
    normalize_result_status(status)
}

struct ChildExecution {
    success: bool,
    status_code: Option<i32>,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    output_truncated: bool,
    timed_out: bool,
    cancelled: bool,
}

fn run_bounded_child(
    program: &Path,
    args: &[String],
    timeout: Duration,
    shutdown_requested: &AtomicBool,
) -> io::Result<ChildExecution> {
    let mut command = Command::new(program);
    command
        .args(args)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(|| {
            if setsid() == -1 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn()?;
    let stdout = child.stdout.take().expect("stdout is piped");
    let stderr = child.stderr.take().expect("stderr is piped");
    let stdout_reader = spawn_output_reader(stdout);
    let stderr_reader = spawn_output_reader(stderr);
    let started = Instant::now();
    let mut timed_out = false;
    let mut cancelled = false;
    let status = loop {
        if shutdown_requested.load(Ordering::Acquire) {
            cancelled = true;
            break terminate_and_wait(&mut child)?;
        }
        if started.elapsed() >= timeout {
            timed_out = true;
            break terminate_and_wait(&mut child)?;
        }
        if let Some(status) = child.try_wait()? {
            break status;
        }
        thread::sleep(Duration::from_millis(20));
    };
    terminate_process_group(&mut child)?;
    let stdout_result = join_output_reader(stdout_reader);
    let stderr_result = join_output_reader(stderr_reader);
    Ok(ChildExecution {
        success: status.success(),
        status_code: status.code(),
        stdout: stdout_result.bytes,
        stderr: stderr_result.bytes,
        output_truncated: stdout_result.truncated || stderr_result.truncated,
        timed_out,
        cancelled,
    })
}

fn terminate_and_wait(child: &mut Child) -> io::Result<std::process::ExitStatus> {
    let termination = terminate_process_group(child);
    let wait = child.wait();
    termination?;
    wait
}

fn terminate_process_group(child: &mut Child) -> io::Result<()> {
    let process_group = child.id() as i32;
    if unsafe { kill(-process_group, 9) } == -1 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(3) {
            return Err(error);
        }
    }
    Ok(())
}

struct ReaderOutput {
    bytes: Vec<u8>,
    truncated: bool,
}

fn spawn_output_reader(mut source: impl Read + Send + 'static) -> thread::JoinHandle<ReaderOutput> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        let mut truncated = false;
        let mut buffer = [0_u8; 8192];
        loop {
            let count = match source.read(&mut buffer) {
                Ok(0) => break,
                Ok(count) => count,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            };
            let remaining = MAX_OUTPUT_BYTES.saturating_sub(bytes.len());
            let retained = count.min(remaining);
            bytes.extend_from_slice(&buffer[..retained]);
            if retained < count {
                truncated = true;
            }
        }
        ReaderOutput { bytes, truncated }
    })
}

fn join_output_reader(handle: thread::JoinHandle<ReaderOutput>) -> ReaderOutput {
    handle.join().unwrap_or_else(|_| ReaderOutput {
        bytes: Vec::new(),
        truncated: true,
    })
}

fn bounded_message(message: impl Into<String>) -> String {
    bounded_string(&message.into(), MAX_MESSAGE_BYTES)
}

fn bounded_string(value: &str, max_bytes: usize) -> String {
    if value.len() <= max_bytes {
        return value.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

fn redact_known_values(text: &str, redactions: &[String]) -> String {
    let mut value = text.to_string();
    for secret in redactions {
        if !secret.is_empty() {
            value = value.replace(secret, "[REDACTED]");
        }
    }
    redact_key_value_fields(&value)
}

fn redact_key_value_fields(value: &str) -> String {
    const KEYS: &[&str] = &[
        "password",
        "secret",
        "token",
        "api_key",
        "api-key",
        "authorization",
    ];
    let mut redacted = value.to_string();
    for key in KEYS {
        let mut offset = 0;
        loop {
            let lower = redacted.to_ascii_lowercase();
            let Some(found) = lower[offset..].find(key) else {
                break;
            };
            let key_start = offset + found;
            let after_key = key_start + key.len();
            let separator = redacted[after_key..]
                .find(['=', ':'])
                .filter(|distance| *distance <= 8)
                .map(|distance| after_key + distance + 1);
            if let Some(mut start) = separator {
                while start < redacted.len()
                    && matches!(redacted.as_bytes()[start], b' ' | b'\t' | b'"' | b'\'')
                {
                    start += 1;
                }
                let mut end = start;
                while end < redacted.len()
                    && !matches!(
                        redacted.as_bytes()[end],
                        b'\r' | b'\n' | b',' | b'"' | b'&' | b'}'
                    )
                    && (*key == "authorization"
                        || !matches!(redacted.as_bytes()[end], b' ' | b'\t'))
                {
                    end += 1;
                }
                if end > start {
                    redacted.replace_range(start..end, "[REDACTED]");
                    offset = start + "[REDACTED]".len();
                    continue;
                }
            }
            offset = after_key;
        }
    }
    redacted
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut context = Context::new(&SHA256);
    context.update(bytes);
    context
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut context = Context::new(&SHA256);
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        context.update(&buffer[..count]);
    }
    Ok(context
        .finish()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

unsafe extern "C" {
    fn setsid() -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
    fn geteuid() -> u32;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_path(label: &str) -> PathBuf {
        env::temp_dir().join(format!(
            "sadapp-custom-checks-{label}-{}-{}",
            std::process::id(),
            unix_timestamp()
        ))
    }

    #[test]
    fn process_matching_accepts_full_paths_windows_suffixes_and_linux_comm_truncation() {
        let expected = "sadapp-host-agent";
        assert!(process_identifier_matches(
            OsStr::new("/usr/bin/sadapp-host-agent"),
            expected
        ));
        assert!(process_identifier_matches(
            OsStr::new("sadapp-host-agent.exe"),
            expected
        ));
        assert!(process_identifier_matches(
            OsStr::new("sadapp-host-age"),
            expected
        ));
        assert!(!process_identifier_matches(
            OsStr::new("unrelated-agent"),
            expected
        ));
    }

    #[test]
    fn builtin_manifest_is_pinned_and_has_required_builtin_probes() {
        let runtime = CustomCheckRuntime::from_bytes(BUILTIN_MANIFEST, None, "built_in").unwrap();
        assert_eq!(runtime.checks.len(), 3);
        assert!(
            runtime
                .checks
                .iter()
                .any(|probe| probe_id(probe) == "agent-service")
        );
        assert!(
            runtime
                .checks
                .iter()
                .any(|probe| probe_id(probe) == "agent-process")
        );
        assert!(
            runtime
                .checks
                .iter()
                .any(|probe| probe_id(probe) == "agent-state-directory")
        );
        assert_eq!(runtime.manifest_sha256.len(), 64);
    }

    #[test]
    fn pinned_manifest_rejects_tampering_and_missing_capabilities() {
        let manifest = br#"{"version":1,"checks":[{"id":"bad","interval_seconds":60,"capabilities":[],"runner":"process","parameters":{"name":"agent"}}],"command_allowlist":[]}"#;
        let pin = sha256_hex(manifest);
        let error = CustomCheckRuntime::from_bytes(manifest, Some(pin), "pinned")
            .err()
            .expect("missing capability must fail");
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(CustomCheckRuntime::from_bytes(manifest, Some("0".repeat(64)), "pinned").is_err());
    }

    #[test]
    fn exact_command_allowlist_rejects_shells_and_executes_pinned_commands() {
        let shell = CommandDefinition {
            id: "shell".into(),
            program: PathBuf::from("/bin/sh"),
            program_sha256: sha256_file(Path::new("/bin/sh")).unwrap(),
            args: vec!["-c".into(), "echo nope".into()],
            capabilities: vec![Capability::ExecuteProcess],
            timeout_seconds: None,
            result: NormalizedResultKind::Check,
        };
        assert!(validate_command(&shell).is_err());

        let resolved_printf = fs::canonicalize("/usr/bin/printf").unwrap();
        let program = resolved_printf.as_path();
        let manifest = serde_json::to_vec(&serde_json::json!({
            "version": 1,
            "checks": [{
                "id": "metric",
                "interval_seconds": 10,
                "capabilities": ["execute_process"],
                "runner": "command",
                "command": "printf-metric"
            }],
            "command_allowlist": [{
                "id": "printf-metric",
                "program": program,
                "program_sha256": sha256_file(program).unwrap(),
                "args": ["{\"name\":\"lease\",\"value\":1}"],
                "capabilities": ["execute_process"],
                "timeout_seconds": 2,
                "result": "metric"
            }]
        }))
        .unwrap();
        let runtime = CustomCheckRuntime::from_bytes(&manifest, None, "test").unwrap();
        let result = runtime.collect_due(&AtomicBool::new(false));
        assert_eq!(result.results[0].metrics[0].value, 1.0);

        let shutdown = AtomicBool::new(false);
        let execution = run_bounded_child(
            program,
            &[String::from("{\"name\":\"lease\",\"value\":1}")],
            Duration::from_secs(2),
            &shutdown,
        )
        .unwrap();
        let normalized = normalize_metrics(&execution.stdout).unwrap();
        assert_eq!(normalized.metrics[0].name, "lease");
        assert_eq!(normalized.metrics[0].value, 1.0);

        let head = fs::canonicalize("/usr/bin/head").unwrap();
        let truncated = run_bounded_child(
            &head,
            &[
                "-c".into(),
                (MAX_OUTPUT_BYTES + 1).to_string(),
                "/dev/zero".into(),
            ],
            Duration::from_secs(2),
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(truncated.output_truncated);
        assert_eq!(truncated.stdout.len(), MAX_OUTPUT_BYTES);
    }

    #[test]
    fn cancellation_and_deadlines_terminate_children() {
        let cancelled = Arc::new(AtomicBool::new(true));
        let result = run_bounded_child(
            Path::new("/bin/sleep"),
            &[String::from("30")],
            Duration::from_secs(5),
            &cancelled,
        )
        .unwrap();
        assert!(result.cancelled);

        let result = run_bounded_child(
            Path::new("/bin/sleep"),
            &[String::from("30")],
            Duration::from_millis(50),
            &AtomicBool::new(false),
        )
        .unwrap();
        assert!(result.timed_out);
    }

    #[test]
    fn command_output_is_normalized_and_bounded() {
        let metrics = normalize_metrics(
            br#"[{"name":"requests","value":3.5,"unit":"requests/s","labels":{"tier":"api"}}]"#,
        )
        .unwrap();
        assert_eq!(metrics.metrics.len(), 1);
        assert_eq!(metrics.metrics[0].labels["tier"], "api");

        let checks = normalize_checks(
            br#"[{"name":"database","status":"pass","message":"ready"},{"name":"cache","status":"warning"}]"#,
        )
        .unwrap();
        assert_eq!(checks.status, "warning");

        let logs =
            normalize_logs(br#"{"severity":"warning","source":"probe","message":"queue delayed"}"#)
                .unwrap();
        assert_eq!(logs.logs[0].severity, "warn");
        assert!(normalize_metrics(&vec![b'x'; MAX_OUTPUT_BYTES]).is_err());
    }

    #[test]
    fn secrets_are_redacted_from_results_and_messages() {
        let redacted = redact_known_values(
            "token=abcdef password: hunter2 token=second authorization: Bearer abcdef API secret=[known-value]",
            &["known-value".into()],
        );
        assert!(!redacted.contains("abcdef"));
        assert!(!redacted.contains("hunter2"));
        assert!(!redacted.contains("second"));
        assert!(!redacted.contains("Bearer"));
        assert!(!redacted.contains("known-value"));
    }

    #[test]
    fn command_rejects_group_writable_native_file() {
        let path = unique_temp_path("writable");
        fs::copy("/bin/true", &path).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o775)).unwrap();
        let command = CommandDefinition {
            id: "unsafe".into(),
            program: path.clone(),
            program_sha256: sha256_file(&path).unwrap(),
            args: Vec::new(),
            capabilities: vec![Capability::ExecuteProcess],
            timeout_seconds: None,
            result: NormalizedResultKind::Check,
        };
        assert!(validate_command(&command).is_err());
        fs::remove_file(path).unwrap();
    }
}
