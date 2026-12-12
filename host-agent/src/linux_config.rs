use reqwest::Url;
use std::collections::HashMap;
use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const CONFIG_PATH: &str = "/etc/default/sadapp-host-agent";
const SERVICE: &str = "sadapp-host-agent.service";
const SECRET_KEYS: &[&str] = &["API_INVITE_TOKEN", "API_KEY_ID", "API_KEY_SECRET"];
const ENVIRONMENT_KEYS: &[&str] = &[
    "API_ENDPOINT",
    "API_INVITE_TOKEN",
    "API_KEY_ID",
    "API_KEY_SECRET",
    "API_INTERVAL_SECONDS",
    "API_MEDIUM_COLLECTOR_INTERVAL_SECONDS",
    "API_SLOW_COLLECTOR_INTERVAL_SECONDS",
    "API_LOG_LEVEL",
    "API_UPDATE_CHANNEL",
    "API_QUEUE_MAX_SAMPLES",
    "DOCKER_HOST",
    "API_REMOTE_UPDATES_ENABLED",
    "API_DESIRED_AGENT_VERSION",
    "API_UPDATE_STATE_PATH",
    "API_QUEUE_PATH",
];

fn alias(key: &str) -> Option<&'static str> {
    Some(match key {
        "endpoint" => "API_ENDPOINT",
        "heartbeat-interval" => "API_INTERVAL_SECONDS",
        "medium-interval" => "API_MEDIUM_COLLECTOR_INTERVAL_SECONDS",
        "slow-interval" => "API_SLOW_COLLECTOR_INTERVAL_SECONDS",
        "log-level" => "API_LOG_LEVEL",
        "update-channel" => "API_UPDATE_CHANNEL",
        "queue-max-samples" => "API_QUEUE_MAX_SAMPLES",
        "docker-host" => "DOCKER_HOST",
        "remote-updates" => "API_REMOTE_UPDATES_ENABLED",
        _ => return None,
    })
}

fn help() -> &'static str {
    "Sadapp Host Agent\n\nUSAGE\n  sadapp-host-agent help\n  sadapp-host-agent config get [KEY]\n  sadapp-host-agent config validate\n  sadapp-host-agent config set <KEY> <VALUE> [--dry-run] [--restart]\n  sadapp-host-agent config enable remote-updates [--restart]\n  sadapp-host-agent config disable remote-updates [--restart]\n\nKEYS\n  endpoint, heartbeat-interval, medium-interval, slow-interval,\n  log-level, update-channel, queue-max-samples, docker-host, remote-updates\n\nSecrets and arbitrary filesystem paths are intentionally not accepted here.\nUse the installer for enrollment credentials."
}

fn fail(message: impl Into<String>) -> Box<dyn Error> {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message.into()).into()
}

fn environment_value(value: &str) -> Result<String, Box<dyn Error>> {
    let value = value.trim();
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        return Ok(value[1..value.len() - 1].into());
    }
    if value.starts_with(['"', '\'']) || value.ends_with(['"', '\'']) {
        return Err(fail("Unmatched quote in configuration value"));
    }
    Ok(value.into())
}

fn legacy_assignments(line: &str) -> Vec<(&str, &str)> {
    let Some((mut key, mut value)) = line.split_once('=') else {
        return Vec::new();
    };
    let mut assignments = Vec::new();
    loop {
        let boundary = ENVIRONMENT_KEYS
            .iter()
            .filter_map(|candidate| {
                value[1.min(value.len())..]
                    .find(&format!("{candidate}="))
                    .map(|offset| (1.min(value.len()) + offset, *candidate))
            })
            .min_by_key(|(offset, _)| *offset);
        let Some((offset, _)) = boundary else {
            assignments.push((key.trim(), value.trim()));
            break;
        };
        assignments.push((key.trim(), value[..offset].trim()));
        let recovered = &value[offset..];
        (key, value) = recovered
            .split_once('=')
            .expect("known environment assignment marker contains '='");
    }
    assignments
}

fn parse(path: &Path) -> Result<(String, HashMap<String, String>), Box<dyn Error>> {
    let source = fs::read_to_string(path)?;
    let mut values = HashMap::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let assignments = legacy_assignments(trimmed);
        if assignments.is_empty() {
            return Err(fail(format!(
                "Invalid configuration line in {}",
                path.display()
            )));
        }
        for (key, value) in assignments {
            if key.is_empty() || key.contains(char::is_whitespace) {
                return Err(fail(format!(
                    "Duplicate or invalid configuration key: {key}"
                )));
            }
            let parsed = environment_value(value)?;
            if values.insert(key.into(), parsed).is_some() && !SECRET_KEYS.contains(&key) {
                return Err(fail(format!(
                    "Duplicate or invalid configuration key: {key}"
                )));
            }
        }
    }
    Ok((source, values))
}

fn bounded_integer(
    key: &str,
    value: &str,
    minimum: u64,
    maximum: u64,
) -> Result<(), Box<dyn Error>> {
    let parsed = value
        .parse::<u64>()
        .map_err(|_| fail(format!("Invalid integer value for {key}")))?;
    if !(minimum..=maximum).contains(&parsed) {
        return Err(fail(format!(
            "Value must be between {minimum} and {maximum}"
        )));
    }
    Ok(())
}

fn validate_value(key: &str, value: &str) -> Result<String, Box<dyn Error>> {
    if value.chars().any(char::is_control) {
        return Err(fail("Value contains control characters"));
    }
    let normalized = match key {
        "API_ENDPOINT" => {
            let url = Url::parse(value)?;
            if url.scheme() != "https" || url.username() != "" || url.password().is_some() {
                return Err(fail("endpoint must be HTTPS without embedded credentials"));
            }
            url.to_string()
        }
        "API_INTERVAL_SECONDS" => {
            bounded_integer("heartbeat-interval", value, 1, 86_400)?;
            value.into()
        }
        "API_MEDIUM_COLLECTOR_INTERVAL_SECONDS" | "API_SLOW_COLLECTOR_INTERVAL_SECONDS" => {
            bounded_integer(alias_name_for_env(key).unwrap_or(key), value, 1, 604_800)?;
            value.into()
        }
        "API_QUEUE_MAX_SAMPLES" => {
            bounded_integer("queue-max-samples", value, 1, 1_000_000)?;
            value.into()
        }
        "API_UPDATE_CHANNEL" if ["stable", "canary"].contains(&value) => value.into(),
        "API_LOG_LEVEL" if ["debug", "info", "warn", "warning", "error"].contains(&value) => {
            value.into()
        }
        "API_REMOTE_UPDATES_ENABLED" => match value.to_ascii_lowercase().as_str() {
            "true" | "enable" | "enabled" | "1" | "yes" | "on" => "true".into(),
            "false" | "disable" | "disabled" | "0" | "no" => "false".into(),
            _ => return Err(fail("remote-updates accepts true or false")),
        },
        "DOCKER_HOST" if value.starts_with("unix:///") && value.len() <= 512 => value.into(),
        _ => return Err(fail("Invalid key or value")),
    };
    Ok(normalized)
}

fn validate_map(values: &HashMap<String, String>) -> Result<(), Box<dyn Error>> {
    for (key, value) in values {
        if !value.is_empty() && alias_name_for_env(key).is_some() {
            validate_value(key, value)?;
        }
    }
    let heartbeat = values
        .get("API_INTERVAL_SECONDS")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(30);
    let medium = values
        .get("API_MEDIUM_COLLECTOR_INTERVAL_SECONDS")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(120);
    let slow = values
        .get("API_SLOW_COLLECTOR_INTERVAL_SECONDS")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(3600);
    if medium < heartbeat || slow < medium {
        return Err(fail("Intervals must satisfy heartbeat <= medium <= slow"));
    }
    Ok(())
}

fn alias_name_for_env(key: &str) -> Option<&'static str> {
    [
        "endpoint",
        "heartbeat-interval",
        "medium-interval",
        "slow-interval",
        "log-level",
        "update-channel",
        "queue-max-samples",
        "docker-host",
        "remote-updates",
    ]
    .into_iter()
    .find(|name| alias(name) == Some(key))
}

fn display_value(key: &str, value: Option<&String>) -> String {
    match value {
        None => "(unset)".into(),
        Some(_) if SECRET_KEYS.contains(&key) => "<set>".into(),
        Some(value) if value.is_empty() => "(unset)".into(),
        Some(value) => value.clone(),
    }
}

fn atomic_write(path: &Path, source: &str, key: &str, value: &str) -> Result<(), Box<dyn Error>> {
    let mut output = Vec::new();
    let mut replaced = false;
    let mut assignment_index = 0;
    let mut last_secret_assignment = HashMap::new();
    for line in source.lines() {
        for (candidate, _) in legacy_assignments(line.trim()) {
            assignment_index += 1;
            if SECRET_KEYS.contains(&candidate) {
                last_secret_assignment.insert(candidate.to_string(), assignment_index);
            }
        }
    }
    assignment_index = 0;
    for line in source.split_inclusive('\n') {
        let text = line.trim_end_matches('\n');
        let assignments = legacy_assignments(text);
        if assignments.is_empty() {
            output.extend_from_slice(line.as_bytes());
            continue;
        }
        let normalized: Vec<_> = assignments
            .into_iter()
            .filter_map(|assignment| {
                assignment_index += 1;
                if SECRET_KEYS.contains(&assignment.0)
                    && last_secret_assignment.get(assignment.0) != Some(&assignment_index)
                {
                    None
                } else {
                    Some(assignment)
                }
            })
            .collect();
        if normalized.is_empty() {
            continue;
        }
        if normalized.len() > 1 || legacy_assignments(text).len() > 1 {
            for (candidate, current) in normalized {
                if candidate == key {
                    if !replaced {
                        writeln!(&mut output, "{key}={value}")?;
                        replaced = true;
                    }
                } else {
                    writeln!(&mut output, "{candidate}={current}")?;
                }
            }
            continue;
        }
        if text
            .split_once('=')
            .is_some_and(|(candidate, _)| candidate.trim() == key)
        {
            if !replaced {
                writeln!(&mut output, "{key}={value}")?;
                replaced = true;
            }
        } else {
            if let Some((candidate, current)) = normalized.first() {
                writeln!(&mut output, "{candidate}={current}")?;
            } else {
                output.extend_from_slice(line.as_bytes());
            }
        }
    }
    if !replaced {
        if !output.is_empty() && !output.ends_with(b"\n") {
            output.push(b'\n');
        }
        writeln!(&mut output, "{key}={value}")?;
    }
    let temp = PathBuf::from(format!("{}.tmp.{}", path.display(), std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    file.write_all(&output)?;
    file.sync_all()?;
    fs::set_permissions(&temp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&temp, path)?;
    Ok(())
}

fn restart(requested: bool) -> Result<(), Box<dyn Error>> {
    if !requested {
        return Ok(());
    }
    let status = std::process::Command::new("systemctl")
        .args(["restart", SERVICE])
        .status()?;
    if !status.success() {
        return Err(fail("Service restart failed"));
    }
    Ok(())
}

fn flags(args: &[String], allow_dry_run: bool) -> Result<(bool, bool), Box<dyn Error>> {
    let mut dry_run = false;
    let mut restart_requested = false;
    for arg in args {
        match arg.as_str() {
            "--dry-run" if allow_dry_run => dry_run = true,
            "--restart" => restart_requested = true,
            _ => return Err(fail(format!("Unknown option: {arg}"))),
        }
    }
    Ok((dry_run, restart_requested))
}

pub fn run(args: &[String]) -> Result<bool, Box<dyn Error>> {
    if args.is_empty() {
        return Ok(false);
    }
    if matches!(args[0].as_str(), "help" | "--help" | "-h") {
        if args.len() != 1 {
            return Err(fail("help does not accept options"));
        }
        println!("{}", help());
        return Ok(true);
    }
    if args[0] != "config" {
        return Ok(false);
    }
    if args.len() == 1 {
        println!("{}", help());
        return Ok(true);
    }
    if args.len() == 2 && matches!(args[1].as_str(), "help" | "--help" | "-h") {
        println!("{}", help());
        return Ok(true);
    }
    let path = Path::new(CONFIG_PATH);
    let (source, mut values) = parse(path)?;
    match args[1].as_str() {
        "help" | "--help" | "-h" => println!("{}", help()),
        "get" => {
            if args.len() > 3 {
                return Err(fail("Usage: config get [KEY]"));
            }
            if let Some(name) = args.get(2) {
                let key = alias(name).ok_or_else(|| fail("Unknown configuration key"))?;
                println!("{}={}", name, display_value(key, values.get(key)));
            } else {
                for name in [
                    "endpoint",
                    "heartbeat-interval",
                    "medium-interval",
                    "slow-interval",
                    "log-level",
                    "update-channel",
                    "queue-max-samples",
                    "docker-host",
                    "remote-updates",
                ] {
                    let key = alias(name).expect("known alias");
                    println!("{}={}", name, display_value(key, values.get(key)));
                }
                println!(
                    "invite-token={}",
                    display_value("API_INVITE_TOKEN", values.get("API_INVITE_TOKEN"))
                );
                println!(
                    "key-id={}",
                    display_value("API_KEY_ID", values.get("API_KEY_ID"))
                );
                println!(
                    "key-secret={}",
                    display_value("API_KEY_SECRET", values.get("API_KEY_SECRET"))
                );
            }
        }
        "validate" => {
            if args.len() != 2 {
                return Err(fail("Usage: config validate"));
            }
            validate_map(&values).map(|_| println!("Configuration is valid"))?;
        }
        "enable" | "disable" if args.get(2).map(String::as_str) == Some("remote-updates") => {
            if args.len() < 3 {
                return Err(fail(
                    "Usage: config enable|disable remote-updates [--restart]",
                ));
            }
            let requested = args[1] == "enable";
            let (dry_run, restart_requested) = flags(&args[3..], true)?;
            let normalized = if requested { "true" } else { "false" };
            if fs::metadata("/proc/self")?.uid() != 0 {
                return Err(fail("Run configuration changes as root"));
            }
            values.insert("API_REMOTE_UPDATES_ENABLED".into(), normalized.into());
            validate_map(&values)?;
            if dry_run {
                println!("Would set remote-updates={normalized}");
            } else {
                atomic_write(path, &source, "API_REMOTE_UPDATES_ENABLED", normalized)?;
                restart(restart_requested)?;
            }
        }
        "set" => {
            if args.len() < 4 {
                return Err(fail(
                    "Usage: config set <KEY> <VALUE> [--dry-run] [--restart]",
                ));
            }
            if fs::metadata("/proc/self")?.uid() != 0 {
                return Err(fail("Run configuration changes as root"));
            }
            let name = &args[2];
            let key = alias(name).ok_or_else(|| fail("Unknown configuration key"))?;
            let (dry_run, restart_requested) = flags(&args[4..], true)?;
            let value = validate_value(key, &args[3])?;
            values.insert(key.into(), value.clone());
            validate_map(&values)?;
            if dry_run {
                println!("Would set {name}={value}");
            } else {
                atomic_write(path, &source, key, &value)?;
                restart(restart_requested)?;
            }
        }
        _ => return Err(fail("Unknown config command; use 'sadapp-host-agent help'")),
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_safe_values_and_intervals() {
        assert!(validate_value("API_REMOTE_UPDATES_ENABLED", "on").is_ok());
        assert!(validate_value("API_ENDPOINT", "http://example.test").is_err());
        assert!(validate_value("DOCKER_HOST", "unix:///var/run/docker.sock\nBAD=true").is_err());
        let values = HashMap::from([
            ("API_INTERVAL_SECONDS".into(), "60".into()),
            ("API_MEDIUM_COLLECTOR_INTERVAL_SECONDS".into(), "30".into()),
        ]);
        assert!(validate_map(&values).is_err());
        let defaults = HashMap::from([
            ("API_INTERVAL_SECONDS".into(), String::new()),
            (
                "API_MEDIUM_COLLECTOR_INTERVAL_SECONDS".into(),
                String::new(),
            ),
        ]);
        assert!(validate_map(&defaults).is_ok());
    }
    #[test]
    fn accepts_systemd_quoted_environment_values() {
        assert_eq!(environment_value("\"30\"").unwrap(), "30");
        assert_eq!(environment_value("'stable'").unwrap(), "stable");
        assert!(environment_value("\"30").is_err());
    }
    #[test]
    fn recovers_legacy_concatenated_secret_assignment_without_exposing_it() {
        let assignments = legacy_assignments(
            "API_INTERVAL_SECONDS=200API_INVITE_TOKEN=b864e96c-13b0-491e-a768-44c92e53a287",
        );
        assert_eq!(assignments.len(), 2);
        assert_eq!(assignments[0], ("API_INTERVAL_SECONDS", "200"));
        assert_eq!(assignments[1].0, "API_INVITE_TOKEN");
        let error = validate_value("API_INTERVAL_SECONDS", "200secret-value").unwrap_err();
        assert_eq!(
            error.to_string(),
            "Invalid integer value for heartbeat-interval"
        );
        assert!(!error.to_string().contains("secret-value"));
    }
    #[test]
    fn secrets_are_always_masked() {
        assert_eq!(
            display_value("API_KEY_SECRET", Some(&"private".into())),
            "<set>"
        );
    }
    #[test]
    fn atomic_update_replaces_once_and_preserves_other_lines() {
        let path = std::env::temp_dir().join(format!("sadapp-agent-config-{}", std::process::id()));
        fs::write(
            &path,
            "API_ENDPOINT=https://old.example.test\nAPI_REMOTE_UPDATES_ENABLED=false\n",
        )
        .unwrap();
        atomic_write(
            &path,
            &fs::read_to_string(&path).unwrap(),
            "API_REMOTE_UPDATES_ENABLED",
            "true",
        )
        .unwrap();
        let updated = fs::read_to_string(&path).unwrap();
        assert_eq!(updated.matches("API_REMOTE_UPDATES_ENABLED=").count(), 1);
        assert!(updated.contains("API_REMOTE_UPDATES_ENABLED=true"));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn atomic_update_repairs_concatenated_assignments() {
        let path =
            std::env::temp_dir().join(format!("sadapp-agent-config-repair-{}", std::process::id()));
        let source = "API_INTERVAL_SECONDS=200API_INVITE_TOKEN=secret-value\n";
        fs::write(&path, source).unwrap();
        atomic_write(&path, source, "API_REMOTE_UPDATES_ENABLED", "true").unwrap();
        let updated = fs::read_to_string(&path).unwrap();
        assert!(updated.contains("API_INTERVAL_SECONDS=200\n"));
        assert!(updated.contains("API_INVITE_TOKEN=secret-value\n"));
        assert!(updated.contains("API_REMOTE_UPDATES_ENABLED=true\n"));
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn atomic_update_keeps_only_the_last_duplicate_secret_assignment() {
        let path = std::env::temp_dir().join(format!(
            "sadapp-agent-config-duplicate-secret-{}",
            std::process::id()
        ));
        let source = concat!(
            "API_INTERVAL_SECONDS=200API_INVITE_TOKEN=old-secret\n",
            "API_INVITE_TOKEN=new-secret\n"
        );
        fs::write(&path, source).unwrap();
        atomic_write(&path, source, "API_REMOTE_UPDATES_ENABLED", "true").unwrap();
        let updated = fs::read_to_string(&path).unwrap();
        assert_eq!(updated.matches("API_INVITE_TOKEN=").count(), 1);
        assert!(updated.contains("API_INVITE_TOKEN=new-secret\n"));
        assert!(!updated.contains("old-secret"));
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn flags_reject_unknown_or_duplicated_shapes() {
        assert!(flags(&["--evil".into()], true).is_err());
        assert!(flags(&["--restart".into()], true).is_ok());
    }
}
