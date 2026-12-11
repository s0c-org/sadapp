use anyhow::{anyhow, bail, Context, Result};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use url::Url;

const CONFIG_PATH: &str = "/etc/default/sadapp-local-network-collector";
const SERVICE: &str = "sadapp-local-network-collector.service";
const SECRET_KEYS: &[&str] = &["ENROLLMENT_TOKEN", "COLLECTOR_ID", "COLLECTOR_SECRET"];

fn alias(key: &str) -> Option<&'static str> {
    Some(match key {
        "control-plane-url" => "CONTROL_PLANE_URL",
        "heartbeat-interval" => "HEARTBEAT_INTERVAL_SECONDS",
        "max-concurrent-tasks" => "MAX_CONCURRENT_TASKS",
        "max-discovery-probes" => "MAX_DISCOVERY_PROBES",
        "spool-max-items" => "SPOOL_MAX_ITEMS",
        "spool-max-bytes" => "SPOOL_MAX_BYTES",
        "package-channel" => "PACKAGE_CHANNEL",
        "remote-updates" => "REMOTE_UPDATES_ENABLED",
        "health-port" => "HEALTH_PORT",
        "log-level" => "RUST_LOG",
        _ => return None,
    })
}

const ALIASES: &[&str] = &[
    "control-plane-url",
    "heartbeat-interval",
    "max-concurrent-tasks",
    "max-discovery-probes",
    "spool-max-items",
    "spool-max-bytes",
    "package-channel",
    "remote-updates",
    "health-port",
    "log-level",
];

fn help() -> &'static str {
    "Sadapp Local Network Collector\n\nUSAGE\n  sadapp-local-network-collector help\n  sadapp-local-network-collector config get [KEY]\n  sadapp-local-network-collector config validate\n  sadapp-local-network-collector config set <KEY> <VALUE> [--dry-run] [--restart]\n  sadapp-local-network-collector config enable remote-updates [--restart]\n  sadapp-local-network-collector config disable remote-updates [--restart]\n\nKEYS\n  control-plane-url, heartbeat-interval, max-concurrent-tasks,\n  max-discovery-probes, spool-max-items, spool-max-bytes,\n  package-channel, remote-updates, health-port, log-level\n\nEnrollment credentials and arbitrary filesystem paths are intentionally excluded."
}

fn parse(path: &Path) -> Result<(String, HashMap<String, String>)> {
    let source = fs::read_to_string(path).with_context(|| format!("Read {}", path.display()))?;
    let mut values = HashMap::new();
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (key, value) = trimmed
            .split_once('=')
            .ok_or_else(|| anyhow!("Invalid configuration line in {}", path.display()))?;
        if key.trim().is_empty()
            || key.contains(char::is_whitespace)
            || values
                .insert(key.trim().into(), value.trim().into())
                .is_some()
        {
            bail!("Duplicate or invalid configuration key: {}", key.trim());
        }
    }
    Ok((source, values))
}

fn integer(value: &str, minimum: u64, maximum: u64) -> Result<String> {
    let parsed = value.parse::<u64>()?;
    if !(minimum..=maximum).contains(&parsed) {
        bail!("Value must be between {minimum} and {maximum}");
    }
    Ok(value.into())
}

fn validate_value(key: &str, value: &str) -> Result<String> {
    if value.chars().any(char::is_control) {
        bail!("Value contains control characters");
    }
    Ok(match key {
        "CONTROL_PLANE_URL" => {
            let url = Url::parse(value)?;
            if url.scheme() != "https" || url.username() != "" || url.password().is_some() {
                bail!("control-plane-url must be HTTPS without embedded credentials");
            }
            url.to_string()
        }
        "HEARTBEAT_INTERVAL_SECONDS" => integer(value, 5, 300)?,
        "MAX_CONCURRENT_TASKS" => integer(value, 1, 32)?,
        "MAX_DISCOVERY_PROBES" => integer(value, 1, 64)?,
        "SPOOL_MAX_ITEMS" => integer(value, 1, 1_000_000)?,
        "SPOOL_MAX_BYTES" => integer(value, 1, 1 << 40)?,
        "HEALTH_PORT" => integer(value, 1, 65_535)?,
        "PACKAGE_CHANNEL" if ["stable", "canary"].contains(&value) => value.into(),
        "RUST_LOG" if ["trace", "debug", "info", "warn", "error"].contains(&value) => value.into(),
        "REMOTE_UPDATES_ENABLED" => match value.to_ascii_lowercase().as_str() {
            "true" | "enable" | "enabled" | "1" | "yes" | "on" => "true".into(),
            "false" | "disable" | "disabled" | "0" | "no" => "false".into(),
            _ => bail!("remote-updates accepts true or false"),
        },
        _ => bail!("Invalid key or value"),
    })
}

fn validate_map(values: &HashMap<String, String>) -> Result<()> {
    for (key, value) in values {
        if ALIASES.iter().any(|name| alias(name) == Some(key.as_str())) {
            validate_value(key, value)?;
        }
    }
    Ok(())
}

fn masked(key: &str, value: Option<&String>) -> String {
    match value {
        None => "(unset)".into(),
        Some(_) if SECRET_KEYS.contains(&key) => "<set>".into(),
        Some(value) => value.clone(),
    }
}

fn atomic_write(path: &Path, source: &str, key: &str, value: &str) -> Result<()> {
    let mut output = Vec::new();
    let mut replaced = false;
    for line in source.split_inclusive('\n') {
        let text = line.trim_end_matches('\n');
        if text
            .split_once('=')
            .is_some_and(|(candidate, _)| candidate.trim() == key)
        {
            if !replaced {
                writeln!(&mut output, "{key}={value}")?;
                replaced = true;
            }
        } else {
            output.extend_from_slice(line.as_bytes());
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

fn restart(requested: bool) -> Result<()> {
    if requested {
        let status = std::process::Command::new("systemctl")
            .args(["restart", SERVICE])
            .status()?;
        if !status.success() {
            bail!("Service restart failed");
        }
    }
    Ok(())
}

fn flags(args: &[String], allow_dry_run: bool) -> Result<(bool, bool)> {
    let mut dry_run = false;
    let mut restart_requested = false;
    for arg in args {
        match arg.as_str() {
            "--dry-run" if allow_dry_run => dry_run = true,
            "--restart" => restart_requested = true,
            _ => bail!("Unknown option: {arg}"),
        }
    }
    Ok((dry_run, restart_requested))
}

pub fn run(args: &[String]) -> Result<bool> {
    if args.is_empty() {
        return Ok(false);
    }
    if matches!(args[0].as_str(), "help" | "--help" | "-h") {
        if args.len() != 1 {
            bail!("help does not accept options");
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
                bail!("Usage: config get [KEY]");
            }
            if let Some(name) = args.get(2) {
                let key = alias(name).ok_or_else(|| anyhow!("Unknown configuration key"))?;
                println!("{}={}", name, masked(key, values.get(key)));
            } else {
                for name in ALIASES {
                    let key = alias(name).expect("known alias");
                    println!("{}={}", name, masked(key, values.get(key)));
                }
                for key in SECRET_KEYS {
                    println!("{}={}", key, masked(key, values.get(*key)));
                }
            }
        }
        "validate" => {
            if args.len() != 2 {
                bail!("Usage: config validate");
            }
            validate_map(&values)?;
            println!("Configuration is valid");
        }
        "enable" | "disable" if args.get(2).map(String::as_str) == Some("remote-updates") => {
            if args.len() < 3 {
                bail!("Usage: config enable|disable remote-updates [--restart]");
            }
            if fs::metadata("/proc/self")?.uid() != 0 {
                bail!("Run configuration changes as root");
            }
            let normalized = if args[1] == "enable" { "true" } else { "false" };
            let (dry_run, restart_requested) = flags(&args[3..], true)?;
            values.insert("REMOTE_UPDATES_ENABLED".into(), normalized.into());
            validate_map(&values)?;
            if dry_run {
                println!("Would set remote-updates={normalized}");
            } else {
                atomic_write(path, &source, "REMOTE_UPDATES_ENABLED", normalized)?;
                restart(restart_requested)?;
            }
        }
        "set" => {
            if fs::metadata("/proc/self")?.uid() != 0 {
                bail!("Run configuration changes as root");
            }
            if args.len() < 4 {
                bail!("Usage: config set <KEY> <VALUE> [--dry-run] [--restart]");
            }
            let name = &args[2];
            let key = alias(name).ok_or_else(|| anyhow!("Unknown configuration key"))?;
            let value = validate_value(key, &args[3])?;
            values.insert(key.into(), value.clone());
            validate_map(&values)?;
            let (dry_run, restart_requested) = flags(&args[4..], true)?;
            if dry_run {
                println!("Would set {name}={value}");
            } else {
                atomic_write(path, &source, key, &value)?;
                restart(restart_requested)?;
            }
        }
        _ => bail!("Unknown config command; use 'sadapp-local-network-collector help'"),
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_only_bounded_configuration() {
        assert!(validate_value("HEARTBEAT_INTERVAL_SECONDS", "30").is_ok());
        assert!(validate_value("HEARTBEAT_INTERVAL_SECONDS", "1").is_err());
        assert!(validate_value("CONTROL_PLANE_URL", "http://example.test").is_err());
        assert!(validate_value("REMOTE_UPDATES_ENABLED", "yes").is_ok());
        assert!(validate_value("RUST_LOG", "info\nBAD=true").is_err());
    }
    #[test]
    fn masks_credentials() {
        assert_eq!(masked("COLLECTOR_SECRET", Some(&"private".into())), "<set>");
    }
    #[test]
    fn atomic_update_is_private_and_preserves_other_lines() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("collector.env");
        fs::write(
            &path,
            "CONTROL_PLANE_URL=https://old.example.test\nREMOTE_UPDATES_ENABLED=false\n",
        )
        .unwrap();
        atomic_write(
            &path,
            &fs::read_to_string(&path).unwrap(),
            "REMOTE_UPDATES_ENABLED",
            "true",
        )
        .unwrap();
        let updated = fs::read_to_string(&path).unwrap();
        assert_eq!(updated.matches("REMOTE_UPDATES_ENABLED=").count(), 1);
        assert!(updated.contains("REMOTE_UPDATES_ENABLED=true"));
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    #[test]
    fn flags_reject_unknown_options() {
        assert!(flags(&["--evil".into()], true).is_err());
    }
}
