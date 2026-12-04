use anyhow::{bail, Result};
use serde_json::{json, Map, Value};

const MAX_TOPOLOGY_BYTES: usize = 1024 * 1024;
const MAX_TOPOLOGY_OBSERVATIONS: usize = 128;
const MAX_TOPOLOGY_TEXT: usize = 256;

#[derive(Debug, Default, PartialEq)]
pub struct TopologyDiscovery {
    pub evidence: Vec<Value>,
    pub diagnostics: Vec<String>,
}

fn bounded_text(value: &Value) -> Option<String> {
    let text = match value {
        Value::String(value) => value.trim(),
        Value::Number(value) => return Some(value.to_string()),
        _ => return None,
    };
    let text = text
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_TOPOLOGY_TEXT)
        .collect::<String>();
    (!text.is_empty()).then_some(text)
}

fn find_text_at(value: &Value, keys: &[&str], depth: usize) -> Option<String> {
    if depth == 0 {
        return None;
    }
    match value {
        Value::Object(object) => keys
            .iter()
            .filter_map(|key| object.get(*key))
            .find_map(bounded_text)
            .or_else(|| {
                object
                    .values()
                    .find_map(|child| find_text_at(child, keys, depth - 1))
            }),
        Value::Array(values) => values
            .iter()
            .find_map(|child| find_text_at(child, keys, depth)),
        _ => None,
    }
}

fn find_text(value: &Value, keys: &[&str]) -> Option<String> {
    find_text_at(value, keys, 8)
}

fn neighbor_name(value: &Value) -> Option<String> {
    find_text(value, &["system-name", "sysName", "name"])
}

fn parse_interface(
    protocol: &str,
    interface_name: Option<&str>,
    value: &Value,
    evidence: &mut Vec<Value>,
) {
    if evidence.len() >= MAX_TOPOLOGY_OBSERVATIONS {
        return;
    }
    let local_interface = find_text(value, &["local-interface", "localInterface"])
        .or_else(|| interface_name.and_then(|name| bounded_text(&Value::String(name.into()))));
    let chassis = value
        .as_object()
        .and_then(|object| object.get("chassis"))
        .unwrap_or(value);
    let port = value
        .as_object()
        .and_then(|object| object.get("port"))
        .unwrap_or(value);
    let chassis_id = find_text(chassis, &["id", "value"]);
    let system_name = neighbor_name(chassis);
    let port_id = find_text(port, &["id", "port-id", "portId"]);
    let port_description = find_text(port, &["descr", "description", "port-descr"]);
    if local_interface.is_none()
        && chassis_id.is_none()
        && system_name.is_none()
        && port_id.is_none()
        && port_description.is_none()
    {
        return;
    }
    evidence.push(json!({
        "protocol": protocol,
        "localInterface": local_interface,
        "neighbor": {
            "chassisId": chassis_id,
            "systemName": system_name,
            "systemDescription": find_text(chassis, &["descr", "description", "system-descr"]),
            "portId": port_id,
            "portDescription": port_description,
            "managementAddress": find_text(chassis, &["mgmt-ip", "management-address", "address"]),
        },
    }));
}

fn parse_interfaces(protocol: &str, value: &Value, evidence: &mut Vec<Value>, depth: usize) {
    if depth == 0 || evidence.len() >= MAX_TOPOLOGY_OBSERVATIONS {
        return;
    }
    match value {
        Value::Object(object) => {
            if let Some(interfaces) = object.get("interface") {
                match interfaces {
                    Value::Array(entries) => {
                        for entry in entries {
                            let interface_name = entry
                                .as_object()
                                .and_then(|entry| entry.get("name").and_then(bounded_text));
                            parse_interface(protocol, interface_name.as_deref(), entry, evidence);
                        }
                    }
                    Value::Object(entries) => {
                        for (name, entry) in entries {
                            if entry.as_object().is_some_and(|entry| {
                                entry.contains_key("chassis") || entry.contains_key("port")
                            }) {
                                parse_interface(protocol, Some(name), entry, evidence);
                            } else {
                                parse_interfaces(protocol, entry, evidence, depth - 1);
                            }
                        }
                    }
                    _ => {}
                }
            }
            for (key, child) in object {
                if key != "interface" {
                    parse_interfaces(protocol, child, evidence, depth - 1);
                }
            }
        }
        Value::Array(values) => {
            for value in values {
                parse_interfaces(protocol, value, evidence, depth - 1);
            }
        }
        _ => {}
    }
}

pub fn parse_lldpctl(output: &[u8]) -> Result<TopologyDiscovery> {
    if output.len() > MAX_TOPOLOGY_BYTES {
        bail!("LLDP/CDP command output exceeded the byte limit");
    }
    let document: Value = serde_json::from_slice(output)?;
    let Some(root) = document.as_object() else {
        bail!("LLDP/CDP command output must be a JSON object");
    };
    let mut result = TopologyDiscovery::default();
    for protocol in ["lldp", "cdp"] {
        if let Some(value) = root.get(protocol).or_else(|| {
            root.iter()
                .find_map(|(key, value)| key.eq_ignore_ascii_case(protocol).then_some(value))
        }) {
            parse_interfaces(
                &protocol.to_ascii_uppercase(),
                value,
                &mut result.evidence,
                12,
            );
        }
    }
    if result.evidence.is_empty() {
        result.diagnostics.push("TOPOLOGY_NO_NEIGHBORS".into());
    } else if result.evidence.len() == MAX_TOPOLOGY_OBSERVATIONS {
        result.diagnostics.push("TOPOLOGY_OBSERVATION_LIMIT".into());
    }
    Ok(result)
}

pub fn command_unavailable() -> TopologyDiscovery {
    TopologyDiscovery {
        evidence: Vec::new(),
        diagnostics: vec!["TOPOLOGY_EVIDENCE_UNAVAILABLE".into()],
    }
}

pub fn command_limit_exceeded() -> TopologyDiscovery {
    TopologyDiscovery {
        evidence: Vec::new(),
        diagnostics: vec!["TOPOLOGY_COMMAND_LIMIT_EXCEEDED".into()],
    }
}

pub fn parse_failure() -> TopologyDiscovery {
    TopologyDiscovery {
        evidence: Vec::new(),
        diagnostics: vec!["TOPOLOGY_PARSE_FAILED".into()],
    }
}

pub const MAX_COMMAND_BYTES: usize = MAX_TOPOLOGY_BYTES;

pub fn evidence_result(discovery: TopologyDiscovery) -> Map<String, Value> {
    Map::from_iter([
        ("schemaVersion".into(), json!(1)),
        ("source".into(), json!("lldpd")),
        ("observations".into(), Value::Array(discovery.evidence)),
        ("diagnostics".into(), json!(discovery.diagnostics)),
    ])
}

#[cfg(test)]
mod tests {
    use super::parse_lldpctl;

    #[test]
    fn parses_bounded_lldp_and_cdp_neighbor_evidence() {
        let discovery = parse_lldpctl(
            br#"{"lldp":{"interface":{"eth0":{"chassis":{"id":{"value":"00:11:22:33:44:55"},"name":"edge-switch","descr":"Office switch"},"port":{"id":"Gi1/0/1","descr":"uplink"}}}},"cdp":{"interface":[{"name":"eth1","chassis":{"id":"router-a","system-name":"router-a"},"port":{"id":"Gigabit0/1"}}]}}"#,
        )
        .unwrap();
        assert_eq!(discovery.evidence.len(), 2);
        assert_eq!(discovery.evidence[0]["protocol"], "LLDP");
        assert_eq!(discovery.evidence[0]["localInterface"], "eth0");
        assert_eq!(
            discovery.evidence[0]["neighbor"]["systemName"],
            "edge-switch"
        );
        assert_eq!(discovery.evidence[1]["protocol"], "CDP");
        assert_eq!(discovery.evidence[1]["neighbor"]["portId"], "Gigabit0/1");
    }

    #[test]
    fn reports_empty_and_invalid_outputs_without_uncaptured_content() {
        let empty = parse_lldpctl(br#"{"lldp":{}}"#).unwrap();
        assert_eq!(empty.diagnostics, vec!["TOPOLOGY_NO_NEIGHBORS"]);
        assert!(parse_lldpctl(b"not-json").is_err());
    }
}
