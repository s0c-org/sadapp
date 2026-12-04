use std::io::Cursor;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use quick_xml::{events::Event, Reader, XmlVersion};
use reqwest::header::SET_COOKIE;
use reqwest::redirect::Policy;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::{model::TaskLease, network_policy::NetworkPolicy};

const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const MQTT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const MQTT_SUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(5);
const MQTT_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MQTT_OPERATION_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_MQTT_SECRET_BYTES: usize = 64 * 1024;
const NETGEAR_SESSION_ID: &str = "A7D88AE69687E58D9A00";

fn text<'a>(payload: &'a Map<String, Value>, key: &str) -> Result<&'a str> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow!("{key} is required"))
}

fn target(task: &TaskLease, policy: &NetworkPolicy) -> Result<IpAddr> {
    let target = text(&task.payload, "target")?
        .parse::<IpAddr>()
        .context("target must be an IP address")?;
    policy.validate_target(target)?;
    Ok(target)
}

fn secret<'a>(task: &'a TaskLease, id: &str) -> Result<&'a str> {
    task.secrets
        .get(id)
        .map(String::as_str)
        .ok_or_else(|| anyhow!("protocol credential is unavailable"))
}

fn bounded_u16(payload: &Map<String, Value>, key: &str, default: u16) -> Result<u16> {
    let raw = payload
        .get(key)
        .and_then(Value::as_u64)
        .unwrap_or(u64::from(default));
    u16::try_from(raw).map_err(|_| anyhow!("{key} is invalid"))
}

async fn read_bounded(mut response: reqwest::Response) -> Result<Value> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        bail!("protocol response exceeds the response limit");
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("protocol response read failed")?
    {
        if bytes.len() + chunk.len() > MAX_RESPONSE_BYTES {
            bail!("protocol response exceeds the response limit");
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes).context("protocol response is not valid JSON")
}

async fn collect_redfish(task: &TaskLease, policy: &NetworkPolicy) -> Result<Map<String, Value>> {
    let target = target(task, policy)?;
    let port = bounded_u16(&task.payload, "port", 443)?;
    let system = task
        .payload
        .get("resourcePath")
        .and_then(Value::as_str)
        .unwrap_or("/redfish/v1/Systems/1");
    if !system.starts_with("/redfish/v1/") || system.contains('?') || system.contains('#') {
        bail!("Redfish resource path is not allowlisted");
    }
    let username = text(&task.payload, "usernameSecretId").and_then(|key| secret(task, key))?;
    let password = text(&task.payload, "passwordSecretId").and_then(|key| secret(task, key))?;
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(REQUEST_TIMEOUT)
        .danger_accept_invalid_certs(
            task.payload.get("allowSelfSigned").and_then(Value::as_bool) == Some(true),
        )
        .build()?;
    let address = std::net::SocketAddr::new(target, port);
    let url = format!("https://{address}{system}");
    let response = client
        .get(url)
        .basic_auth(username, Some(password))
        .send()
        .await
        .context("Redfish request failed")?;
    if !response.status().is_success() {
        bail!("Redfish request returned {}", response.status());
    }
    let value = read_bounded(response).await?;
    let Some(object) = value.as_object() else {
        bail!("Redfish response must be an object");
    };
    let allowed = [
        "Id",
        "Name",
        "Manufacturer",
        "Model",
        "SerialNumber",
        "SystemType",
        "PowerState",
        "Status",
        "ProcessorSummary",
        "MemorySummary",
        "BiosVersion",
    ];
    Ok(object
        .iter()
        .filter(|(key, _)| allowed.contains(&key.as_str()))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect())
}

async fn collect_modbus(task: &TaskLease, policy: &NetworkPolicy) -> Result<Map<String, Value>> {
    let target = target(task, policy)?;
    let port = bounded_u16(&task.payload, "port", 502)?;
    let unit_id = task
        .payload
        .get("unitId")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    let start = task.payload.get("startAddress").and_then(Value::as_u64);
    let quantity = task
        .payload
        .get("quantity")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    if unit_id > 255 || start.is_none_or(|value| value > 65_535) || !(1..=100).contains(&quantity) {
        bail!("Modbus unit, address or quantity is invalid");
    }
    let mut stream = tokio::time::timeout(REQUEST_TIMEOUT, TcpStream::connect((target, port)))
        .await
        .context("Modbus connect timed out")?
        .context("Modbus connect failed")?;
    let transaction = 1_u16;
    let start = u16::try_from(start.unwrap())?;
    let quantity = u16::try_from(quantity)?;
    let mut request = Vec::with_capacity(12);
    request.extend_from_slice(&transaction.to_be_bytes());
    request.extend_from_slice(&0_u16.to_be_bytes());
    request.extend_from_slice(&6_u16.to_be_bytes());
    request.push(u8::try_from(unit_id)?);
    request.push(3);
    request.extend_from_slice(&start.to_be_bytes());
    request.extend_from_slice(&quantity.to_be_bytes());
    stream.write_all(&request).await?;
    let mut header = [0_u8; 7];
    tokio::time::timeout(REQUEST_TIMEOUT, stream.read_exact(&mut header)).await??;
    if header[6] != u8::try_from(unit_id)? || header[5] != 3 {
        let function = header[5];
        bail!("Modbus rejected read request with function {function}");
    }
    let mut count = [0_u8; 1];
    tokio::time::timeout(REQUEST_TIMEOUT, stream.read_exact(&mut count)).await??;
    if count[0] as usize != usize::from(quantity) * 2 || count[0] > 200 {
        bail!("Modbus response length is invalid");
    }
    let mut data = vec![0_u8; count[0] as usize];
    tokio::time::timeout(REQUEST_TIMEOUT, stream.read_exact(&mut data)).await??;
    let registers = data
        .chunks_exact(2)
        .enumerate()
        .map(|(index, pair)| json!({ "address": u32::from(start) + index as u32, "value": u16::from_be_bytes([pair[0], pair[1]]) }))
        .collect::<Vec<_>>();
    Ok(Map::from_iter([(
        "registers".into(),
        Value::Array(registers),
    )]))
}

fn mqtt_remaining_length(mut value: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    loop {
        let mut digit = (value % 128) as u8;
        value /= 128;
        if value > 0 {
            digit |= 128;
        }
        bytes.push(digit);
        if value == 0 {
            break;
        }
    }
    bytes
}

fn mqtt_string(value: &str) -> Result<Vec<u8>> {
    let bytes = value.as_bytes();
    if bytes.len() > u16::MAX as usize || value.contains('\0') {
        bail!("MQTT string is invalid");
    }
    let mut encoded = Vec::with_capacity(2 + bytes.len());
    encoded.extend_from_slice(&u16::try_from(bytes.len())?.to_be_bytes());
    encoded.extend_from_slice(bytes);
    Ok(encoded)
}

fn mqtt_optional_string<'a>(payload: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>> {
    match payload.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) if value.is_empty() => Ok(None),
        Some(Value::String(value)) if value.len() <= 256 => Ok(Some(value)),
        _ => bail!("{key} is invalid"),
    }
}

fn mqtt_version(payload: &Map<String, Value>) -> Result<u8> {
    match payload.get("mqttVersion") {
        None => Ok(4),
        Some(value) if value.as_u64() == Some(4) => Ok(4),
        Some(value) if value.as_u64() == Some(5) => Ok(5),
        _ => bail!("mqttVersion must be 4 for MQTT 3.1.1 or 5 for MQTT 5"),
    }
}

fn mqtt_tls_enabled(payload: &Map<String, Value>) -> Result<bool> {
    if payload.get("tls").is_some_and(|value| !value.is_boolean()) {
        bail!("MQTT tls must be a boolean");
    }
    if payload
        .get("transport")
        .is_some_and(|value| !value.is_string())
    {
        bail!("MQTT transport must be a string");
    }
    match (
        payload.get("tls").and_then(Value::as_bool),
        payload.get("transport").and_then(Value::as_str),
    ) {
        (Some(true), Some("tcp")) | (Some(false), Some("tls")) => {
            bail!("MQTT tls and transport settings disagree")
        }
        (_, Some(transport)) if transport != "tcp" && transport != "tls" => {
            bail!("MQTT transport must be tcp or tls")
        }
        (Some(tls), _) => Ok(tls),
        (_, Some("tls")) => Ok(true),
        _ => Ok(false),
    }
}

fn mqtt_secret<'a>(task: &'a TaskLease, id: &'a str) -> Result<&'a str> {
    let value = secret(task, id)?;
    if value.len() > MAX_MQTT_SECRET_BYTES {
        bail!("MQTT secret exceeds the size limit");
    }
    Ok(value)
}

async fn mqtt_tls_stream(
    task: &TaskLease,
    target: IpAddr,
    port: u16,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let server_name = match mqtt_optional_string(&task.payload, "serverName")? {
        Some(server_name) => ServerName::try_from(server_name.to_owned())
            .map_err(|_| anyhow!("MQTT serverName is invalid"))?,
        None => ServerName::try_from(target.to_string())
            .map_err(|_| anyhow!("MQTT target cannot be used as a TLS server name"))?,
    };
    let ca_id = mqtt_optional_string(&task.payload, "caCertificateSecretId")?;
    let certificate_id = mqtt_optional_string(&task.payload, "clientCertificateSecretId")?;
    let key_id = mqtt_optional_string(&task.payload, "clientPrivateKeySecretId")?;
    if certificate_id.is_some() != key_id.is_some() {
        bail!("MQTT mTLS client certificate and private key must be configured together");
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca_id) = ca_id {
        let pem = mqtt_secret(task, ca_id)?;
        let certificates = rustls_pemfile::certs(&mut Cursor::new(pem.as_bytes()))
            .collect::<std::result::Result<Vec<_>, _>>()
            .context("MQTT CA certificate is invalid")?;
        if certificates.is_empty() {
            bail!("MQTT CA secret contains no certificates");
        }
        let (added, _) = roots.add_parsable_certificates(certificates);
        if added == 0 {
            bail!("MQTT CA secret contains no valid certificates");
        }
    }
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .context("MQTT TLS protocol versions are unavailable")?
    .with_root_certificates(roots);
    let config = if let (Some(certificate_id), Some(key_id)) = (certificate_id, key_id) {
        let certificate_pem = mqtt_secret(task, certificate_id)?;
        let key_pem = mqtt_secret(task, key_id)?;
        let certificates = rustls_pemfile::certs(&mut Cursor::new(certificate_pem.as_bytes()))
            .collect::<std::result::Result<Vec<CertificateDer<'static>>, _>>()
            .context("MQTT client certificate is invalid")?;
        if certificates.is_empty() {
            bail!("MQTT client certificate secret contains no certificates");
        }
        let key = rustls_pemfile::private_key(&mut Cursor::new(key_pem.as_bytes()))
            .context("MQTT client private key is invalid")?
            .ok_or_else(|| anyhow!("MQTT client private key is missing"))?;
        builder
            .with_client_auth_cert(certificates, key)
            .context("MQTT client certificate and key are incompatible")?
    } else {
        builder.with_no_client_auth()
    };
    let mut config = config;
    config.alpn_protocols = vec![b"mqtt".to_vec()];
    let tcp = tokio::time::timeout(MQTT_CONNECT_TIMEOUT, TcpStream::connect((target, port)))
        .await
        .context("MQTT TCP connect timed out")?
        .context("MQTT TCP connect failed")?;
    tokio::time::timeout(
        MQTT_CONNECT_TIMEOUT,
        TlsConnector::from(Arc::new(config)).connect(server_name, tcp),
    )
    .await
    .context("MQTT TLS handshake timed out")?
    .context("MQTT TLS handshake failed")
}

async fn mqtt_read_packet<S>(stream: &mut S, timeout_duration: Duration) -> Result<(u8, Vec<u8>)>
where
    S: AsyncRead + Unpin,
{
    let mut first = [0_u8; 1];
    tokio::time::timeout(timeout_duration, stream.read_exact(&mut first))
        .await
        .context("MQTT packet read timed out")??;
    let mut multiplier = 1_usize;
    let mut remaining = 0_usize;
    for byte_index in 0..4 {
        let mut digit = [0_u8; 1];
        tokio::time::timeout(timeout_duration, stream.read_exact(&mut digit))
            .await
            .context("MQTT remaining-length read timed out")??;
        remaining = remaining.saturating_add(
            usize::from(digit[0] & 0x7f)
                .checked_mul(multiplier)
                .ok_or_else(|| anyhow!("MQTT remaining length is invalid"))?,
        );
        if digit[0] & 0x80 == 0 {
            if byte_index == 3 && digit[0] > 1 {
                bail!("MQTT remaining length is invalid");
            }
            if remaining > MAX_RESPONSE_BYTES {
                bail!("MQTT packet exceeds the response limit");
            }
            let mut body = vec![0; remaining];
            tokio::time::timeout(timeout_duration, stream.read_exact(&mut body))
                .await
                .context("MQTT packet body read timed out")??;
            return Ok((first[0], body));
        }
        multiplier = multiplier
            .checked_mul(128)
            .ok_or_else(|| anyhow!("MQTT remaining length is invalid"))?;
    }
    bail!("MQTT remaining length is invalid")
}

fn mqtt_take_u16(body: &[u8], offset: &mut usize) -> Result<usize> {
    let bytes = body
        .get(*offset..*offset + 2)
        .ok_or_else(|| anyhow!("MQTT packet is truncated"))?;
    *offset += 2;
    Ok(usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
}

fn mqtt_properties_end(body: &[u8], offset: &mut usize) -> Result<usize> {
    let (length, consumed) = mqtt_decode_varint(body, *offset)?;
    *offset += consumed;
    let end = (*offset)
        .checked_add(length)
        .ok_or_else(|| anyhow!("MQTT properties length is invalid"))?;
    if end > body.len() {
        bail!("MQTT properties are truncated");
    }
    *offset = end;
    Ok(end)
}

fn mqtt_decode_varint(body: &[u8], mut offset: usize) -> Result<(usize, usize)> {
    let mut multiplier = 1_usize;
    let mut value = 0_usize;
    for index in 0..4 {
        let digit = *body
            .get(offset)
            .ok_or_else(|| anyhow!("MQTT variable integer is truncated"))?;
        offset += 1;
        value = value
            .checked_add(usize::from(digit & 0x7f).saturating_mul(multiplier))
            .ok_or_else(|| anyhow!("MQTT variable integer is invalid"))?;
        if digit & 0x80 == 0 {
            if index == 3 && digit > 1 {
                bail!("MQTT variable integer is invalid");
            }
            return Ok((value, index + 1));
        }
        multiplier *= 128;
    }
    bail!("MQTT variable integer is invalid")
}

fn mqtt_connect_packet(
    version: u8,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<Vec<u8>> {
    let client_id = format!(
        "sadapp-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..16]
    );
    let mut variable = mqtt_string("MQTT")?;
    let flags = 0x02
        | if username.is_some() { 0x80 } else { 0 }
        | if password.is_some() { 0x40 } else { 0 };
    variable.extend_from_slice(&[version, flags, 0, 30]);
    if version == 5 {
        variable.push(0);
    }
    variable.extend_from_slice(&mqtt_string(&client_id)?);
    if let Some(username) = username {
        variable.extend_from_slice(&mqtt_string(username)?);
    }
    if let Some(password) = password {
        variable.extend_from_slice(&mqtt_string(password)?);
    }
    let mut packet = vec![0x10];
    packet.extend(mqtt_remaining_length(variable.len()));
    packet.extend(variable);
    Ok(packet)
}

fn mqtt_subscribe_packet(version: u8, topic: &str) -> Result<Vec<u8>> {
    let mut subscribe = vec![0, 1];
    if version == 5 {
        subscribe.push(0);
    }
    subscribe.extend(mqtt_string(topic)?);
    subscribe.push(0);
    let mut packet = vec![0x82];
    packet.extend(mqtt_remaining_length(subscribe.len()));
    packet.extend(subscribe);
    Ok(packet)
}

async fn mqtt_collect_from<S>(
    stream: &mut S,
    version: u8,
    topic: &str,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<Map<String, Value>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::timeout(
        MQTT_CONNECT_TIMEOUT,
        stream.write_all(&mqtt_connect_packet(version, username, password)?),
    )
    .await
    .context("MQTT CONNECT write timed out")??;
    let (header, connack) = mqtt_read_packet(stream, MQTT_CONNECT_TIMEOUT).await?;
    if header != 0x20 || connack.len() < 2 || connack[1] != 0 {
        bail!("MQTT connection was not accepted");
    }
    if version == 5 {
        let mut offset = 2;
        mqtt_properties_end(&connack, &mut offset)?;
        if offset != connack.len() {
            bail!("MQTT CONNACK properties are invalid");
        }
    } else if connack.len() != 2 {
        bail!("MQTT 3.1.1 CONNACK is invalid");
    }
    tokio::time::timeout(
        MQTT_SUBSCRIBE_TIMEOUT,
        stream.write_all(&mqtt_subscribe_packet(version, topic)?),
    )
    .await
    .context("MQTT SUBSCRIBE write timed out")??;
    let (header, suback) = mqtt_read_packet(stream, MQTT_SUBSCRIBE_TIMEOUT).await?;
    if header >> 4 != 9 || suback.len() < 3 || suback[0..2] != [0, 1] {
        bail!("MQTT subscribe was not acknowledged");
    }
    let reason_offset = if version == 5 {
        let mut offset = 2;
        mqtt_properties_end(&suback, &mut offset)?;
        offset
    } else {
        2
    };
    if suback.get(reason_offset) != Some(&0) {
        bail!("MQTT subscription did not grant QoS 0");
    }
    let (header, publish) = mqtt_read_packet(stream, MQTT_READ_TIMEOUT).await?;
    if header >> 4 != 3 || header & 0x06 != 0 {
        bail!("MQTT subscription did not return a publish packet");
    }
    let mut offset = 0;
    let topic_len = mqtt_take_u16(&publish, &mut offset)?;
    if offset + topic_len > publish.len() {
        bail!("MQTT topic length is invalid");
    }
    let publish_topic = std::str::from_utf8(&publish[offset..offset + topic_len])
        .context("MQTT publish topic is not valid UTF-8")?;
    if publish_topic != topic {
        bail!("MQTT broker returned a different topic");
    }
    offset += topic_len;
    if version == 5 {
        mqtt_properties_end(&publish, &mut offset)?;
    }
    let payload = &publish[offset..];
    if payload.is_empty() {
        bail!("MQTT publish payload is empty");
    }
    let value = serde_json::from_slice::<Value>(payload)
        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(payload).into_owned()));
    Ok(Map::from_iter([
        ("topic".into(), Value::String(topic.into())),
        ("value".into(), value),
    ]))
}

async fn collect_mqtt(task: &TaskLease, policy: &NetworkPolicy) -> Result<Map<String, Value>> {
    let target = target(task, policy)?;
    let port = bounded_u16(&task.payload, "port", 1883)?;
    if port == 0 {
        bail!("MQTT port is invalid");
    }
    let topic = text(&task.payload, "topic")?;
    if !(1..=256).contains(&topic.len()) || topic.contains(['+', '#', '\0']) {
        bail!("MQTT task requires one bounded exact topic, not a wildcard");
    }
    if task.payload.get("qos").and_then(Value::as_u64) != Some(0)
        && task.payload.get("qos").is_some()
    {
        bail!("MQTT QoS must be 0");
    }
    let version = mqtt_version(&task.payload)?;
    let tls = mqtt_tls_enabled(&task.payload)?;
    let username_id = mqtt_optional_string(&task.payload, "usernameSecretId")?;
    let password_id = mqtt_optional_string(&task.payload, "passwordSecretId")?;
    let username = username_id.map(|key| mqtt_secret(task, key)).transpose()?;
    let password = password_id.map(|key| mqtt_secret(task, key)).transpose()?;
    let operation = async {
        if tls {
            let mut stream = mqtt_tls_stream(task, target, port).await?;
            mqtt_collect_from(&mut stream, version, topic, username, password).await
        } else {
            let mut stream =
                tokio::time::timeout(MQTT_CONNECT_TIMEOUT, TcpStream::connect((target, port)))
                    .await
                    .context("MQTT TCP connect timed out")?
                    .context("MQTT TCP connect failed")?;
            mqtt_collect_from(&mut stream, version, topic, username, password).await
        }
    };
    tokio::time::timeout(MQTT_OPERATION_TIMEOUT, operation)
        .await
        .context("MQTT operation timed out")?
}

async fn collect_unifi_or_bacula(
    task: &TaskLease,
    policy: &NetworkPolicy,
    unifi: bool,
) -> Result<Map<String, Value>> {
    let target = target(task, policy)?;
    let port = bounded_u16(&task.payload, "port", 443)?;
    let username = text(&task.payload, "usernameSecretId").and_then(|key| secret(task, key))?;
    let password = text(&task.payload, "passwordSecretId").and_then(|key| secret(task, key))?;
    let base = format!("https://{}", std::net::SocketAddr::new(target, port));
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(REQUEST_TIMEOUT)
        .danger_accept_invalid_certs(
            task.payload.get("allowSelfSigned").and_then(Value::as_bool) == Some(true),
        )
        .build()?;
    let login_path = if unifi {
        "/api/auth/login"
    } else {
        "/api/auth"
    };
    let login = client
        .post(format!("{base}{login_path}"))
        .json(&json!({ "username": username, "password": password }))
        .send()
        .await
        .context("controller login failed")?;
    if !login.status().is_success() {
        bail!("controller login returned {}", login.status());
    }
    let cookie = login
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");
    let resource = if unifi {
        "/proxy/network/api/s/default/stat/device"
    } else {
        text(&task.payload, "resourcePath")?
    };
    if !resource.starts_with('/') || resource.contains('?') || resource.contains('#') {
        bail!("controller resource path is invalid");
    }
    let response = client
        .get(format!("{base}{resource}"))
        .header("cookie", cookie)
        .send()
        .await
        .context("controller request failed")?;
    if !response.status().is_success() {
        bail!("controller request returned {}", response.status());
    }
    let value = read_bounded(response).await?;
    let Some(object) = value.as_object() else {
        bail!("controller response must be an object");
    };
    let mut result = Map::new();
    if let Some(data) = object.get("data") {
        result.insert("data".into(), data.clone());
    }
    for key in ["meta", "count"] {
        if let Some(value) = object.get(key) {
            result.insert((*key).into(), value.clone());
        }
    }
    Ok(result)
}

async fn collect_restconf(task: &TaskLease, policy: &NetworkPolicy) -> Result<Map<String, Value>> {
    let target = target(task, policy)?;
    let port = bounded_u16(&task.payload, "port", 443)?;
    let resource_path = text(&task.payload, "resourcePath")?;
    if !resource_path.starts_with("/restconf/data/")
        || resource_path.contains('?')
        || resource_path.contains('#')
        || resource_path.len() > 512
    {
        bail!("RESTCONF path must select one allowlisted data resource below /restconf/data/");
    }

    let username = text(&task.payload, "usernameSecretId").and_then(|key| secret(task, key))?;
    let password = text(&task.payload, "passwordSecretId").and_then(|key| secret(task, key))?;
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(REQUEST_TIMEOUT)
        .danger_accept_invalid_certs(
            task.payload.get("allowSelfSigned").and_then(Value::as_bool) == Some(true),
        )
        .build()?;
    let response = client
        .get(format!(
            "https://{}{}",
            std::net::SocketAddr::new(target, port),
            resource_path
        ))
        .basic_auth(username, Some(password))
        .header(
            "accept",
            "application/yang-data+json, application/json;q=0.9",
        )
        .send()
        .await
        .context("RESTCONF request failed")?;
    if !response.status().is_success() {
        bail!("RESTCONF request returned {}", response.status());
    }
    let value = read_bounded(response).await?;
    value
        .as_object()
        .cloned()
        .ok_or_else(|| anyhow!("RESTCONF response must be a JSON object"))
}

fn local_xml_name(name: &str) -> String {
    name.rsplit(':').next().unwrap_or("").to_owned()
}

fn decode_xml_entities(value: &str) -> String {
    value
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn parse_netgear_delimited_devices(attached: &str) -> Result<Vec<Value>> {
    let decoded = decode_xml_entities(attached).trim().to_owned();
    if decoded.is_empty() || decoded == "0" {
        bail!("Netgear SOAP returned an empty attached-device inventory");
    }
    let mut entries = decoded.split('@');
    let first = entries.next().unwrap_or("");
    let records = if first.trim().parse::<usize>().is_ok() {
        entries.collect::<Vec<_>>()
    } else {
        decoded.split('@').collect::<Vec<_>>()
    };
    let mut devices = Vec::new();
    for record in records {
        let fields = record.split(';').collect::<Vec<_>>();
        if fields.len() < 4 {
            continue;
        }
        let value = |index: usize| {
            fields.get(index).map(|field| field.trim()).filter(|value| {
                !value.is_empty() && !["unknown", "--", "<unknown>"].contains(value)
            })
        };
        let mut device = Map::new();
        if let Some(address) = value(1) {
            device.insert("IP".into(), Value::String(address.into()));
        }
        if let Some(name) = value(2) {
            device.insert("Name".into(), Value::String(name.into()));
        }
        if let Some(mac) = value(3) {
            device.insert("MAC".into(), Value::String(mac.into()));
        }
        if let Some(kind) = value(4) {
            device.insert("Type".into(), Value::String(kind.into()));
        }
        if device.contains_key("IP") && device.contains_key("MAC") {
            devices.push(Value::Object(device));
        }
        if devices.len() > 512 {
            bail!("Netgear SOAP returned too many attached devices");
        }
    }
    if devices.is_empty() {
        bail!("Netgear SOAP attached-device inventory was empty");
    }
    Ok(devices)
}

fn parse_netgear_attach_devices(xml: &str) -> Result<Vec<Value>> {
    if xml.len() > MAX_RESPONSE_BYTES {
        bail!("Netgear SOAP response exceeded the response limit");
    }
    let mut envelope = Reader::from_str(xml);
    envelope.config_mut().trim_text(true);
    let mut field = String::new();
    loop {
        match envelope
            .read_event()
            .context("invalid Netgear SOAP response")?
        {
            Event::Start(element) => field = local_xml_name(element.name().as_ref()),
            Event::Text(text) if field == "ResponseCode" => {
                let code = text.xml_content(XmlVersion::Implicit1_0);
                if code.as_ref() == "401" {
                    bail!("Netgear SOAP authentication failed");
                }
                if code.as_ref() != "000" {
                    bail!("Netgear SOAP returned response code {code}");
                }
            }
            Event::End(_) => field.clear(),
            Event::Eof => break,
            _ => {}
        }
    }
    let marker = xml
        .find("NewAttachDevice")
        .ok_or_else(|| anyhow!("Netgear SOAP returned no attached-device inventory"))?;
    let start = xml[marker..]
        .find('>')
        .map(|offset| marker + offset + 1)
        .ok_or_else(|| anyhow!("Netgear SOAP attached-device element is malformed"))?;
    let end = xml[start..]
        .find("</")
        .map(|offset| start + offset)
        .ok_or_else(|| anyhow!("Netgear SOAP attached-device element is incomplete"))?;
    let attached = decode_xml_entities(&xml[start..end]);
    if !attached.contains('<') {
        return parse_netgear_delimited_devices(&attached);
    }
    let mut list = Reader::from_str(&attached);
    list.config_mut().trim_text(true);
    let mut field = String::new();
    let mut device = Map::new();
    let mut devices = Vec::new();
    loop {
        match list
            .read_event()
            .context("invalid Netgear attached-device list")?
        {
            Event::Start(element) => field = local_xml_name(element.name().as_ref()),
            Event::Text(text) => {
                if [
                    "IP",
                    "IPAddress",
                    "MAC",
                    "MACAddress",
                    "Name",
                    "DeviceName",
                    "Type",
                    "DeviceType",
                ]
                .contains(&field.as_str())
                {
                    device.insert(
                        field.clone(),
                        Value::String(text.xml_content(XmlVersion::Implicit1_0).into_owned()),
                    );
                }
            }
            Event::End(element) => {
                field.clear();
                if ["Item", "Device"].contains(&local_xml_name(element.name().as_ref()).as_str())
                    && !device.is_empty()
                {
                    devices.push(Value::Object(std::mem::take(&mut device)));
                }
            }
            Event::Eof => break,
            _ => {}
        }
        if devices.len() > 512 {
            bail!("Netgear SOAP returned too many attached devices");
        }
    }
    if devices.is_empty() {
        bail!("Netgear SOAP attached-device inventory was empty");
    }
    Ok(devices)
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn netgear_soap_envelope(service: &str, action: &str, parameters: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="utf-8" standalone="no"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">
<SOAP-ENV:Header><SessionID>{NETGEAR_SESSION_ID}</SessionID></SOAP-ENV:Header>
<SOAP-ENV:Body><M1:{action} xmlns:M1="urn:NETGEAR-ROUTER:service:{service}">{parameters}</M1:{action}></SOAP-ENV:Body>
</SOAP-ENV:Envelope>"#
    )
}

fn netgear_response_code(xml: &str) -> Result<String> {
    if xml.len() > MAX_RESPONSE_BYTES {
        bail!("Netgear SOAP response exceeded the response limit");
    }
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut response_code = false;
    loop {
        match reader
            .read_event()
            .context("invalid Netgear SOAP response")?
        {
            Event::Start(element) => {
                response_code = local_xml_name(element.name().as_ref()) == "ResponseCode";
            }
            Event::Text(text) if response_code => {
                return Ok(text.xml_content(XmlVersion::Implicit1_0).into_owned());
            }
            Event::End(_) => response_code = false,
            Event::Eof => break,
            _ => {}
        }
    }
    bail!("Netgear SOAP response omitted its response code")
}

fn netgear_code_succeeded(code: &str) -> bool {
    ["0", "00", "000", "0000", "1", "001", "2", "002", "3", "003"].contains(&code)
}

async fn read_netgear_response(
    response: reqwest::Response,
) -> Result<(reqwest::StatusCode, String)> {
    let status = response.status();
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        bail!("Netgear SOAP response exceeded the response limit");
    }
    let mut bytes = Vec::new();
    let mut response = response;
    while let Some(chunk) = response
        .chunk()
        .await
        .context("Netgear SOAP response failed")?
    {
        if bytes.len() + chunk.len() > MAX_RESPONSE_BYTES {
            bail!("Netgear SOAP response exceeded the response limit");
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok((status, String::from_utf8_lossy(&bytes).into_owned()))
}

fn netgear_request(
    client: &reqwest::Client,
    endpoint: &str,
    service: &str,
    action: &str,
    body: String,
) -> reqwest::RequestBuilder {
    client
        .post(endpoint)
        .header("cache-control", "no-cache")
        .header("user-agent", "SadApp Local Network Collector")
        .header("content-type", "multipart/form-data")
        .header(
            "soapaction",
            format!("urn:NETGEAR-ROUTER:service:{service}#{action}"),
        )
        .body(body)
}

async fn netgear_login(
    client: &reqwest::Client,
    endpoint: &str,
    username: &str,
    password: &str,
) -> Result<Option<String>> {
    let body = netgear_soap_envelope(
        "DeviceConfig:1",
        "SOAPLogin",
        &format!(
            "<Username>{}</Username><Password>{}</Password>",
            xml_escape(username),
            xml_escape(password),
        ),
    );
    let response = netgear_request(client, endpoint, "DeviceConfig:1", "SOAPLogin", body)
        .send()
        .await
        .context("Netgear SOAP login request failed")?;
    let cookie = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .filter_map(|value| value.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");
    let (status, body) = read_netgear_response(response).await?;
    if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::NOT_IMPLEMENTED {
        return Ok(None);
    }
    if !status.is_success() {
        if status == reqwest::StatusCode::UNAUTHORIZED {
            bail!("Netgear SOAP authentication failed");
        }
        bail!("Netgear SOAP login returned {status}");
    }
    let code = netgear_response_code(&body)?;
    if code == "401" {
        bail!("Netgear SOAP authentication failed");
    }
    if !netgear_code_succeeded(&code) {
        if ["404", "501"].contains(&code.as_str()) {
            return Ok(None);
        }
        bail!("Netgear SOAP login returned response code {code}");
    }
    if cookie.is_empty() {
        return Ok(None);
    }
    Ok(Some(cookie))
}

async fn collect_netgear_soap(
    task: &TaskLease,
    policy: &NetworkPolicy,
) -> Result<Map<String, Value>> {
    let target = target(task, policy)?;
    let port = bounded_u16(&task.payload, "port", 5000)?;
    let endpoint_url = text(&task.payload, "url").unwrap_or("");
    let use_tls = endpoint_url
        .parse::<reqwest::Url>()
        .is_ok_and(|url| url.scheme() == "https");
    let allow_self_signed =
        task.payload.get("allowSelfSigned").and_then(Value::as_bool) == Some(true);
    let username = text(&task.payload, "usernameSecretId").and_then(|key| secret(task, key))?;
    let password = text(&task.payload, "passwordSecretId").and_then(|key| secret(task, key))?;
    let service = "DeviceInfo:1";
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .danger_accept_invalid_certs(use_tls && allow_self_signed)
        .timeout(REQUEST_TIMEOUT)
        .build()?;
    let scheme = if use_tls { "https" } else { "http" };
    let endpoint = format!(
        "{scheme}://{}/soap/server_sa/",
        std::net::SocketAddr::new(target, port)
    );
    let cookie = netgear_login(&client, &endpoint, username, password).await?;
    let body = netgear_soap_envelope(service, "GetAttachDevice", "");
    let request = netgear_request(&client, &endpoint, service, "GetAttachDevice", body);
    let response = if let Some(cookie) = cookie {
        request.header("cookie", cookie)
    } else {
        request.basic_auth(username, Some(password))
    }
    .send()
    .await
    .context("Netgear SOAP request failed")?;
    let (status, body) = read_netgear_response(response).await?;
    if !status.is_success() {
        if status == reqwest::StatusCode::UNAUTHORIZED {
            bail!("Netgear SOAP authentication failed");
        }
        bail!("Netgear SOAP request returned {status}");
    }
    Ok(Map::from_iter([(
        "devices".into(),
        Value::Array(parse_netgear_attach_devices(&body)?),
    )]))
}

pub async fn collect(task: &TaskLease, policy: &NetworkPolicy) -> Result<Map<String, Value>> {
    let protocol = text(&task.payload, "protocol")?.to_ascii_uppercase();
    match protocol.as_str() {
        "REDFISH" => collect_redfish(task, policy).await,
        "MODBUS" => collect_modbus(task, policy).await,
        "MQTT" => collect_mqtt(task, policy).await,
        "UNIFI" => collect_unifi_or_bacula(task, policy, true).await,
        "BACULA" => collect_unifi_or_bacula(task, policy, false).await,
        "RESTCONF" => collect_restconf(task, policy).await,
        "NETGEAR_SOAP" => collect_netgear_soap(task, policy).await,
        _ => bail!("protocol is not supported"),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::{
        collect_mqtt, collect_netgear_soap, mqtt_read_packet, mqtt_string, netgear_soap_envelope,
        parse_netgear_attach_devices, xml_escape,
    };
    use crate::{
        model::{TaskLease, TaskType},
        network_policy::NetworkPolicy,
    };

    fn mqtt_task(payload: serde_json::Map<String, serde_json::Value>) -> TaskLease {
        TaskLease {
            id: "task-mqtt".into(),
            task_type: TaskType::CollectProtocol,
            lease_token: "lease".into(),
            payload,
            secrets: HashMap::new(),
        }
    }

    async fn mqtt_fixture() -> (TcpListener, std::net::SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        (listener, address)
    }

    #[tokio::test]
    async fn reads_mqtt5_over_verified_tls() {
        use rcgen::{generate_simple_self_signed, CertifiedKey};
        use rustls::pki_types::PrivatePkcs8KeyDer;

        let CertifiedKey { cert, signing_key } =
            generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let certificate_pem = cert.pem();
        let config = rustls::ServerConfig::builder_with_provider(std::sync::Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(config));
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = acceptor.accept(socket).await.unwrap();
            let (header, connect) = mqtt_read_packet(&mut socket, super::REQUEST_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(header, 0x10);
            assert_eq!(&connect[0..7], b"\0\x04MQTT\x05");
            socket.write_all(&[0x20, 3, 0, 0, 0]).await.unwrap();
            let (header, _) = mqtt_read_packet(&mut socket, super::REQUEST_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(header, 0x82);
            socket.write_all(&[0x90, 4, 0, 1, 0, 0]).await.unwrap();
            let mut publish = mqtt_string("site/tls").unwrap();
            publish.push(0);
            publish.extend_from_slice(b"secure");
            let mut packet = vec![0x30, publish.len() as u8];
            packet.append(&mut publish);
            socket.write_all(&packet).await.unwrap();
        });
        let mut task = mqtt_task(
            json!({
                "protocol": "MQTT",
                "target": "127.0.0.1",
                "port": address.port(),
                "topic": "site/tls",
                "mqttVersion": 5,
                "tls": true,
                "serverName": "localhost",
                "caCertificateSecretId": "mqtt-ca"
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        task.secrets.insert("mqtt-ca".into(), certificate_pem);
        let result = collect_mqtt(&task, &NetworkPolicy::new(&["127.0.0.0/8".into()]).unwrap())
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(result["value"], "secure");
    }

    #[tokio::test]
    async fn reads_mqtt5_over_verified_mtls() {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        };
        use rustls::{pki_types::PrivatePkcs8KeyDer, server::WebPkiClientVerifier};
        use std::sync::Arc;

        let mut ca_parameters = CertificateParams::new(Vec::new()).unwrap();
        ca_parameters.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca = ca_parameters.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_parameters, ca_key);

        let server_key = KeyPair::generate().unwrap();
        let mut server_parameters = CertificateParams::new(vec!["localhost".into()]).unwrap();
        server_parameters
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let server_certificate = server_parameters.signed_by(&server_key, &issuer).unwrap();

        let client_key = KeyPair::generate().unwrap();
        let mut client_parameters = CertificateParams::new(Vec::new()).unwrap();
        client_parameters
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ClientAuth);
        let client_certificate = client_parameters.signed_by(&client_key, &issuer).unwrap();

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ca.der().clone()).unwrap();
        let verifier = WebPkiClientVerifier::builder_with_provider(roots.into(), provider.clone())
            .build()
            .unwrap();
        let server_config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![server_certificate.der().clone()],
                PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
            )
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = acceptor.accept(socket).await.unwrap();
            let (header, _) = mqtt_read_packet(&mut socket, super::REQUEST_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(header, 0x10);
            socket.write_all(&[0x20, 3, 0, 0, 0]).await.unwrap();
            let (header, _) = mqtt_read_packet(&mut socket, super::REQUEST_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(header, 0x82);
            socket.write_all(&[0x90, 4, 0, 1, 0, 0]).await.unwrap();
            let mut publish = mqtt_string("site/mtls").unwrap();
            publish.push(0);
            publish.extend_from_slice(b"mutual");
            let mut packet = vec![0x30, publish.len() as u8];
            packet.append(&mut publish);
            socket.write_all(&packet).await.unwrap();
        });
        let mut task = mqtt_task(
            json!({
                "protocol": "MQTT",
                "target": "127.0.0.1",
                "port": address.port(),
                "topic": "site/mtls",
                "mqttVersion": 5,
                "tls": true,
                "serverName": "localhost",
                "caCertificateSecretId": "mqtt-ca",
                "clientCertificateSecretId": "mqtt-client-cert",
                "clientPrivateKeySecretId": "mqtt-client-key"
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        task.secrets.insert("mqtt-ca".into(), ca.pem());
        task.secrets
            .insert("mqtt-client-cert".into(), client_certificate.pem());
        task.secrets
            .insert("mqtt-client-key".into(), client_key.serialize_pem());
        let result = collect_mqtt(&task, &NetworkPolicy::new(&["127.0.0.0/8".into()]).unwrap())
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(result["value"], "mutual");
    }

    #[test]
    fn rejects_partial_mtls_configuration_before_connecting() {
        let task = mqtt_task(
            json!({
                "protocol": "MQTT",
                "target": "127.0.0.1",
                "topic": "site/tls",
                "tls": true,
                "clientCertificateSecretId": "client-cert"
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        let error = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(collect_mqtt(
                &task,
                &NetworkPolicy::new(&["127.0.0.0/8".into()]).unwrap(),
            ))
            .unwrap_err();
        assert!(error.to_string().contains("configured together"));
    }

    #[tokio::test]
    async fn reads_qos_zero_publish_with_mqtt_311_defaults() {
        let (listener, address) = mqtt_fixture().await;
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (header, connect) = mqtt_read_packet(&mut socket, super::REQUEST_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(header, 0x10);
            assert_eq!(&connect[0..7], b"\0\x04MQTT\x04");
            socket.write_all(&[0x20, 2, 0, 0]).await.unwrap();

            let (header, subscribe) = mqtt_read_packet(&mut socket, super::REQUEST_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(header, 0x82);
            assert_eq!(subscribe.last(), Some(&0));
            socket.write_all(&[0x90, 3, 0, 1, 0]).await.unwrap();

            let mut publish = mqtt_string("site/temperature").unwrap();
            publish.extend_from_slice(br#"{"value":21.5}"#);
            let mut packet = vec![0x30, publish.len() as u8];
            packet.append(&mut publish);
            socket.write_all(&packet).await.unwrap();
        });
        let task = mqtt_task(
            json!({
                "protocol": "MQTT",
                "target": "127.0.0.1",
                "port": address.port(),
                "topic": "site/temperature"
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        let result = collect_mqtt(&task, &NetworkPolicy::new(&["127.0.0.0/8".into()]).unwrap())
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(result["topic"], "site/temperature");
        assert_eq!(result["value"]["value"], 21.5);
    }

    #[tokio::test]
    async fn reads_mqtt5_connect_subscribe_and_publish_properties() {
        let (listener, address) = mqtt_fixture().await;
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let (header, connect) = mqtt_read_packet(&mut socket, super::REQUEST_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(header, 0x10);
            assert_eq!(&connect[0..7], b"\0\x04MQTT\x05");
            assert_eq!(connect[10], 0, "CONNECT properties length");
            socket.write_all(&[0x20, 3, 0, 0, 0]).await.unwrap();

            let (header, subscribe) = mqtt_read_packet(&mut socket, super::REQUEST_TIMEOUT)
                .await
                .unwrap();
            assert_eq!(header, 0x82);
            assert_eq!(subscribe[2], 0, "SUBSCRIBE properties length");
            socket.write_all(&[0x90, 4, 0, 1, 0, 0]).await.unwrap();

            let mut publish = mqtt_string("site/state").unwrap();
            publish.push(0);
            publish.extend_from_slice(b"online");
            let mut packet = vec![0x30, publish.len() as u8];
            packet.append(&mut publish);
            socket.write_all(&packet).await.unwrap();
        });
        let task = mqtt_task(
            json!({
                "protocol": "MQTT",
                "target": "127.0.0.1",
                "port": address.port(),
                "topic": "site/state",
                "mqttVersion": 5,
                "qos": 0
            })
            .as_object()
            .unwrap()
            .clone(),
        );
        let result = collect_mqtt(&task, &NetworkPolicy::new(&["127.0.0.0/8".into()]).unwrap())
            .await
            .unwrap();
        server.await.unwrap();
        assert_eq!(result["value"], "online");
    }

    #[test]
    fn rejects_nonzero_qos_and_wildcard_or_ambiguous_mqtt_configuration() {
        let policy = NetworkPolicy::new(&["127.0.0.0/8".into()]).unwrap();
        for payload in [
            json!({"protocol":"MQTT","target":"127.0.0.1","topic":"site/+/state"}),
            json!({"protocol":"MQTT","target":"127.0.0.1","topic":"site/state","qos":1}),
            json!({"protocol":"MQTT","target":"127.0.0.1","topic":"site/state","mqttVersion":3}),
            json!({"protocol":"MQTT","target":"127.0.0.1","topic":"site/state","tls":1}),
            json!({"protocol":"MQTT","target":"127.0.0.1","topic":"site/state","transport":1}),
            json!({"protocol":"MQTT","target":"127.0.0.1","topic":"site/state","tls":true,"transport":"tcp"}),
        ] {
            let task = mqtt_task(payload.as_object().unwrap().clone());
            let error = tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(collect_mqtt(&task, &policy))
                .unwrap_err();
            assert!(!error.to_string().is_empty());
        }
    }

    #[test]
    fn parses_bounded_netgear_attached_device_soap_inventory() {
        let xml = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><GetAttachDeviceResponse><NewAttachDevice>&lt;Devices&gt;&lt;Device&gt;&lt;IP&gt;10.0.0.44&lt;/IP&gt;&lt;MAC&gt;00:11:22:33:44:55&lt;/MAC&gt;&lt;Name&gt;NAS&lt;/Name&gt;&lt;Type&gt;computer&lt;/Type&gt;&lt;/Device&gt;&lt;/Devices&gt;</NewAttachDevice></GetAttachDeviceResponse></s:Body></s:Envelope>"#;
        let devices = parse_netgear_attach_devices(xml).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0]["IP"], "10.0.0.44");
        assert_eq!(devices[0]["MAC"], "00:11:22:33:44:55");
        assert_eq!(devices[0]["Name"], "NAS");
    }

    #[test]
    fn rejects_empty_netgear_attached_device_inventory() {
        let error = parse_netgear_attach_devices(
            "<Envelope><Body><NewAttachDevice>none</NewAttachDevice></Body></Envelope>",
        )
        .unwrap_err();
        assert!(error.to_string().contains("inventory"));
    }

    #[test]
    fn parses_legacy_netgear_semicolon_attached_device_inventory() {
        let xml = "<Envelope><Body><GetAttachDeviceResponse><ResponseCode>000</ResponseCode><NewAttachDevice>2@0;10.0.0.44;NAS;00:11:22:33:44:55;computer;1000;70;Allow@1;10.0.0.45;Phone;AA:BB:CC:DD:EE:FF;wireless;300;62;Allow</NewAttachDevice></GetAttachDeviceResponse></Body></Envelope>";
        let devices = parse_netgear_attach_devices(xml).unwrap();
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0]["IP"], "10.0.0.44");
        assert_eq!(devices[0]["MAC"], "00:11:22:33:44:55");
        assert_eq!(devices[1]["Name"], "Phone");
    }

    #[test]
    fn distinguishes_netgear_soap_authentication_failure() {
        let xml = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><m:GetAttachDeviceResponse xmlns:m="urn:NETGEAR-ROUTER:service:DeviceInfo:1"/></s:Body><ResponseCode>401</ResponseCode></s:Envelope>"#;
        let error = parse_netgear_attach_devices(xml).unwrap_err().to_string();
        assert!(error.contains("authentication failed"));
    }

    #[test]
    fn builds_session_aware_netgear_login_without_injecting_xml() {
        let body = netgear_soap_envelope(
            "DeviceConfig:1",
            "SOAPLogin",
            &format!(
                "<Username>{}</Username><Password>{}</Password>",
                xml_escape("ad&min"),
                xml_escape("p<ss")
            ),
        );
        assert!(body.contains("<SessionID>A7D88AE69687E58D9A00</SessionID>"));
        assert!(
            body.contains("<M1:SOAPLogin xmlns:M1=\"urn:NETGEAR-ROUTER:service:DeviceConfig:1\">")
        );
        assert!(body.contains("<Username>ad&amp;min</Username>"));
        assert!(body.contains("<Password>p&lt;ss</Password>"));
    }

    #[tokio::test]
    async fn authenticates_before_reading_netgear_attached_devices() {
        async fn read_request(socket: &mut tokio::net::TcpStream) -> String {
            let mut bytes = Vec::new();
            let mut buffer = [0; 1024];
            loop {
                let count = socket.read(&mut buffer).await.unwrap();
                assert_ne!(count, 0, "client closed before sending its request");
                bytes.extend_from_slice(&buffer[..count]);
                let Some(header_end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") else {
                    continue;
                };
                let headers = String::from_utf8_lossy(&bytes[..header_end]);
                let content_length = headers
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(str::trim)?
                            .parse::<usize>()
                            .ok()
                    })
                    .unwrap_or(0);
                if bytes.len() >= header_end + 4 + content_length {
                    return String::from_utf8_lossy(&bytes).into_owned();
                }
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let router = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let login = read_request(&mut socket).await;
            assert!(login.contains("#SOAPLogin"));
            assert!(login.contains("<Username>admin</Username>"));
            assert!(login.contains("<Password>router-pass</Password>"));
            let body = "<Envelope><Body><SOAPLoginResponse><ResponseCode>000</ResponseCode></SOAPLoginResponse></Body></Envelope>";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nSet-Cookie: sadapp=router-session; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();

            let (mut socket, _) = listener.accept().await.unwrap();
            let read = read_request(&mut socket).await;
            assert!(read.contains("#GetAttachDevice"));
            assert!(read
                .to_ascii_lowercase()
                .contains("cookie: sadapp=router-session"));
            let body = "<Envelope><Body><GetAttachDeviceResponse><ResponseCode>000</ResponseCode><NewAttachDevice>&lt;Devices&gt;&lt;Device&gt;&lt;IP&gt;10.0.0.44&lt;/IP&gt;&lt;MAC&gt;00:11:22:33:44:55&lt;/MAC&gt;&lt;Name&gt;NAS&lt;/Name&gt;&lt;/Device&gt;&lt;/Devices&gt;</NewAttachDevice></GetAttachDeviceResponse></Body></Envelope>";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        });
        let task = TaskLease {
            id: "netgear-task".into(),
            task_type: TaskType::CollectProtocol,
            lease_token: "lease".into(),
            payload: json!({
                "protocol": "NETGEAR_SOAP",
                "target": "127.0.0.1",
                "port": address.port(),
                "url": format!("http://127.0.0.1:{}/", address.port()),
                "usernameSecretId": "netgear-user",
                "passwordSecretId": "netgear-pass"
            })
            .as_object()
            .unwrap()
            .clone(),
            secrets: HashMap::from([
                ("netgear-user".into(), "admin".into()),
                ("netgear-pass".into(), "router-pass".into()),
            ]),
        };

        let result = collect_netgear_soap(
            &task,
            &NetworkPolicy::new(&["127.0.0.1/32".into()]).unwrap(),
        )
        .await
        .unwrap();

        assert_eq!(result["devices"][0]["IP"], "10.0.0.44");
        router.await.unwrap();
    }
}
