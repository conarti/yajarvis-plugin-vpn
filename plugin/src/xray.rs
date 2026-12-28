//! Xray-core engine: Remnawave/v2rayNG Xray JSON configs, VLESS and Hysteria2 links
//! with full split-routing (geosite/geoip) over a local authenticated SOCKS5 inbound.

use serde_json::{Map, Value, json};
use std::{
    collections::VecDeque,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    process::{Child, Command},
    task::JoinHandle,
    time::timeout,
};
use zeroize::Zeroizing;

const MAX_CONFIG_BYTES: usize = 512 * 1024;
const STARTUP_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_HOST: &str = "www.gstatic.com";
const PROBE_PORT: u16 = 80;

/// Locate the `xray` binary via `JARVIS_XRAY_BIN` or next to the current `plugin` executable.
pub fn xray_binary() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("JARVIS_XRAY_BIN") {
        let trimmed = path.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    let exe = std::env::current_exe().ok()?;
    let candidate = exe.parent()?.join("xray");
    candidate.is_file().then_some(candidate)
}

/// Returns `Some(raw)` when `params["link"]` should be handled by Xray.
///
/// - Raw Xray JSON configs (`{...}`) are always handled by Xray.
/// - `hysteria2://` and `hy2://` links are always handled by Xray.
/// - `vless://` links are handled by Xray when the `xray` binary is available;
///   otherwise returns `None` so `main.rs` falls back to `jarvis_vpn::Vpn`.
pub fn profile(params: &Value) -> Option<&str> {
    let raw = params
        .get("link")?
        .as_str()?
        .trim()
        .trim_start_matches('\u{feff}');
    if raw.is_empty() {
        return None;
    }
    if raw.starts_with('{') {
        return Some(raw);
    }
    let lower_prefix = raw.get(..12).unwrap_or(raw).to_ascii_lowercase();
    if lower_prefix.starts_with("hysteria2://") || lower_prefix.starts_with("hy2://") {
        return Some(raw);
    }
    if lower_prefix.starts_with("vless://") && xray_binary().is_some() {
        return Some(raw);
    }
    None
}

#[derive(Debug, Clone)]
pub struct ParsedConfig {
    pub config: Value,
    pub proxy_outbound: Value,
    pub info: Value,
    pub mode: String,
    pub secrets: Vec<String>,
}

/// Parse a Remnawave/v2rayNG Xray JSON config or `vless://` / `hysteria2://` / `hy2://` URL.
pub fn parse(raw: &str) -> Result<ParsedConfig, String> {
    let trimmed = raw.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return Err("VPN: пустая ссылка".into());
    }
    if trimmed.len() > MAX_CONFIG_BYTES {
        return Err("Конфигурация Xray больше 512 КиБ.".into());
    }
    if trimmed.starts_with('{') {
        parse_json_config(trimmed)
    } else {
        let lower = trimmed.get(..12).unwrap_or(trimmed).to_ascii_lowercase();
        if lower.starts_with("vless://") {
            parse_vless_url(trimmed)
        } else if lower.starts_with("hysteria2://") || lower.starts_with("hy2://") {
            parse_hysteria2_url(trimmed)
        } else {
            Err("Неподдерживаемый формат ссылки для Xray.".into())
        }
    }
}

fn is_builtin_protocol(proto: &str) -> bool {
    matches!(proto, "freedom" | "blackhole" | "dns" | "loopback")
}

fn find_primary_outbound(outbounds: &[Value]) -> Option<&Value> {
    if let Some(ob) = outbounds.iter().find(|o| {
        o.get("tag").and_then(Value::as_str) == Some("proxy")
            && o.get("protocol")
                .and_then(Value::as_str)
                .map(|p| !is_builtin_protocol(&p.to_ascii_lowercase()))
                .unwrap_or(false)
    }) {
        return Some(ob);
    }
    outbounds.iter().find(|o| {
        o.get("protocol")
            .and_then(Value::as_str)
            .map(|p| !is_builtin_protocol(&p.to_ascii_lowercase()))
            .unwrap_or(false)
    })
}

fn normalize_network(net: Option<&str>, protocol: &str) -> String {
    match net.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("") | None => {
            if protocol == "hysteria" || protocol == "hysteria2" {
                "hysteria".to_string()
            } else {
                "tcp".to_string()
            }
        }
        Some("raw") => "tcp".to_string(),
        Some("splithttp") => "xhttp".to_string(),
        Some(other) => other.to_string(),
    }
}

fn extract_host_port(outbound: &Value, protocol: &str) -> Result<(String, u16), String> {
    let settings = outbound.get("settings");
    let stream = outbound.get("streamSettings");

    // 1. vnext[0] (vless / vmess)
    if let Some(vnext0) = settings
        .and_then(|s| s.get("vnext"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    {
        let host = vnext0
            .get("address")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let port = vnext0
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);
        if !host.is_empty() && port > 0 {
            return Ok((host.to_string(), port));
        }
    }

    // 2. servers[0] (trojan / shadowsocks / socks)
    if let Some(srv0) = settings
        .and_then(|s| s.get("servers"))
        .and_then(Value::as_array)
        .and_then(|a| a.first())
    {
        let host = srv0
            .get("address")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let port = srv0
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);
        if !host.is_empty() && port > 0 {
            return Ok((host.to_string(), port));
        }
    }

    // 3. Flat settings (hysteria / flat vless)
    if let Some(s) = settings {
        let host = s.get("address").and_then(Value::as_str).unwrap_or("").trim();
        let port = s
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(if protocol == "hysteria" || protocol == "hysteria2" {
                443
            } else {
                0
            });
        if !host.is_empty() && port > 0 {
            return Ok((host.to_string(), port));
        }
    }

    // 4. streamSettings.hysteriaSettings fallback
    if let Some(hs) = stream.and_then(|s| s.get("hysteriaSettings")) {
        let host = hs
            .get("address")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        let port = hs
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(443);
        if !host.is_empty() && port > 0 {
            return Ok((host.to_string(), port));
        }
    }

    Err("В конфиге Xray не указан корректный адрес или порт сервера.".into())
}

fn extract_sni(outbound: &Value) -> String {
    let Some(stream) = outbound.get("streamSettings") else {
        return String::new();
    };
    let candidates = [
        stream
            .get("realitySettings")
            .and_then(|r| r.get("serverName"))
            .and_then(Value::as_str),
        stream
            .get("tlsSettings")
            .and_then(|t| t.get("serverName"))
            .and_then(Value::as_str),
        stream
            .get("xhttpSettings")
            .and_then(|x| x.get("host"))
            .and_then(Value::as_str),
        stream
            .get("wsSettings")
            .and_then(|w| w.get("host"))
            .and_then(Value::as_str),
        stream
            .get("wsSettings")
            .and_then(|w| w.get("headers"))
            .and_then(|h| h.get("Host"))
            .and_then(Value::as_str),
    ];
    for c in candidates.into_iter().flatten() {
        let t = c.trim();
        if !t.is_empty() {
            return t.to_string();
        }
    }
    String::new()
}

fn collect_secrets(val: &Value, out: &mut Vec<String>) {
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if matches!(
                    kl.as_str(),
                    "id" | "password" | "auth" | "privatekey" | "pass" | "secret"
                ) {
                    if let Some(s) = v.as_str() {
                        if s.len() >= 4 {
                            out.push(s.to_string());
                        }
                    }
                } else {
                    collect_secrets(v, out);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_secrets(item, out);
            }
        }
        _ => {}
    }
}

fn parse_json_config(raw: &str) -> Result<ParsedConfig, String> {
    // Never echo serde_json error details, as they may include secret substrings.
    let config: Value =
        serde_json::from_str(raw).map_err(|_| "Некорректный JSON-конфиг Xray.".to_string())?;
    let obj = config
        .as_object()
        .ok_or_else(|| "Конфиг Xray должен быть JSON-объектом.".to_string())?;
    let outbounds = obj
        .get("outbounds")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| "В конфиге Xray отсутствует непустой массив outbounds.".to_string())?;

    let proxy = find_primary_outbound(outbounds)
        .ok_or_else(|| "В конфиге Xray нет прокси-подключения.".to_string())?;
    let protocol = proxy
        .get("protocol")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if protocol.is_empty() {
        return Err("В конфиге Xray не указан протокол прокси.".into());
    }

    let (host, port) = extract_host_port(proxy, &protocol)?;
    let name = obj
        .get("remarks")
        .and_then(Value::as_str)
        .or_else(|| obj.get("name").and_then(Value::as_str))
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    let stream = proxy.get("streamSettings");
    let network = normalize_network(
        stream.and_then(|s| s.get("network")).and_then(Value::as_str),
        &protocol,
    );
    let security = stream
        .and_then(|s| s.get("security"))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if protocol == "hysteria" || protocol == "hysteria2" {
                "tls".to_string()
            } else {
                "none".to_string()
            }
        });
    let sni = extract_sni(proxy);

    let mode = if protocol == "hysteria" {
        "hysteria2".to_string()
    } else {
        protocol
    };

    let info = json!({
        "name": name,
        "host": host,
        "port": port,
        "network": network,
        "security": security,
        "sni": sni,
    });

    let proxy_outbound = proxy.clone();
    let mut secrets = Vec::new();
    collect_secrets(&config, &mut secrets);
    secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    secrets.dedup();

    Ok(ParsedConfig {
        config,
        proxy_outbound,
        info,
        mode,
        secrets,
    })
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

struct ParsedUrl {
    userinfo: String,
    host: String,
    port: u16,
    query: Vec<(String, String)>,
    fragment: String,
}

impl ParsedUrl {
    fn param(&self, key: &str) -> Option<&str> {
        let key_lower = key.to_ascii_lowercase();
        self.query
            .iter()
            .find(|(k, _)| k == &key_lower)
            .map(|(_, v)| v.as_str())
            .filter(|v| !v.is_empty())
    }
}

fn parse_generic_url(raw: &str, default_port: Option<u16>) -> Result<ParsedUrl, String> {
    let Some((_, rest)) = raw.split_once("://") else {
        return Err("Некорректный формат VPN-ссылки.".into());
    };
    let (before_frag, frag) = match rest.split_once('#') {
        Some((a, b)) => (a, percent_decode(b).trim().to_string()),
        None => (rest, String::new()),
    };
    let (authority_path, query_str) = match before_frag.split_once('?') {
        Some((a, q)) => (a, q),
        None => (before_frag, ""),
    };
    let (userinfo_raw, hostport_path) = authority_path
        .rsplit_once('@')
        .ok_or_else(|| "В VPN-ссылке отсутствуют учетные данные.".to_string())?;
    let userinfo = percent_decode(userinfo_raw);
    if userinfo.is_empty() {
        return Err("В VPN-ссылке пустой идентификатор или пароль.".into());
    }

    let hostport = hostport_path.split('/').next().unwrap_or("").trim();
    let (host, port) = parse_host_port(hostport, default_port)?;

    let mut query = Vec::new();
    if !query_str.is_empty() {
        for pair in query_str.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = match pair.split_once('=') {
                Some((k, v)) => (k, v),
                None => (pair, ""),
            };
            query.push((
                percent_decode(k).trim().to_ascii_lowercase(),
                percent_decode(v),
            ));
        }
    }

    Ok(ParsedUrl {
        userinfo,
        host,
        port,
        query,
        fragment: frag,
    })
}

fn parse_host_port(hostport: &str, default_port: Option<u16>) -> Result<(String, u16), String> {
    if hostport.is_empty() {
        return Err("В VPN-ссылке не указан адрес сервера.".into());
    }
    if let Some(rest) = hostport.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| "Некорректный IPv6-адрес сервера.".to_string())?;
        if host.is_empty() {
            return Err("Пустой адрес сервера.".into());
        }
        let port = if let Some(port_str) = after.strip_prefix(':') {
            port_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| "Некорректный порт сервера.".to_string())?
        } else if after.is_empty() {
            default_port.ok_or_else(|| "В VPN-ссылке не указан порт сервера.".to_string())?
        } else {
            return Err("Некорректный адрес сервера.".into());
        };
        return Ok((host.to_string(), port));
    }

    match hostport.rsplit_once(':') {
        Some((host, port_str)) => {
            if host.is_empty() {
                return Err("Пустой адрес сервера.".into());
            }
            let port = port_str
                .parse::<u16>()
                .ok()
                .filter(|&p| p > 0)
                .ok_or_else(|| "Некорректный порт сервера.".to_string())?;
            Ok((host.to_string(), port))
        }
        None => {
            let port =
                default_port.ok_or_else(|| "В VPN-ссылке не указан порт сервера.".to_string())?;
            Ok((hostport.to_string(), port))
        }
    }
}

fn default_ru_direct_config(proxy_outbound: Value) -> Value {
    json!({
        "log": {
            "loglevel": "warning"
        },
        "dns": {
            "queryStrategy": "UseIPv4",
            "servers": [
                {
                    "address": "77.88.8.8",
                    "domains": ["geosite:category-ru"]
                },
                {
                    "address": "localhost",
                    "domains": ["geosite:private"]
                },
                "https://1.1.1.1/dns-query",
                "8.8.8.8"
            ]
        },
        "routing": {
            "domainMatcher": "hybrid",
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {
                    "type": "field",
                    "port": 53,
                    "outboundTag": "dns-out"
                },
                {
                    "type": "field",
                    "domain": ["geosite:category-ads"],
                    "outboundTag": "block"
                },
                {
                    "type": "field",
                    "domain": ["geosite:google"],
                    "outboundTag": "proxy"
                },
                {
                    "type": "field",
                    "domain": [
                        "geosite:category-ru",
                        "regexp:.*\\.ru$",
                        "regexp:.*\\.su$",
                        "regexp:.*\\.xn--p1ai$",
                        "regexp:.*\\.xn--p1acf$"
                    ],
                    "outboundTag": "direct"
                },
                {
                    "type": "field",
                    "ip": ["geoip:private", "geoip:ru"],
                    "outboundTag": "direct"
                },
                {
                    "type": "field",
                    "domain": ["geosite:private"],
                    "outboundTag": "direct"
                },
                {
                    "type": "field",
                    "network": "tcp,udp",
                    "outboundTag": "proxy"
                }
            ]
        },
        "outbounds": [
            proxy_outbound,
            {
                "tag": "direct",
                "protocol": "freedom",
                "settings": {
                    "domainStrategy": "UseIPv4"
                }
            },
            {
                "tag": "block",
                "protocol": "blackhole"
            },
            {
                "tag": "dns-out",
                "protocol": "dns"
            }
        ]
    })
}

fn parse_vless_url(raw: &str) -> Result<ParsedConfig, String> {
    let url = parse_generic_url(raw, None)?;
    let uuid = url.userinfo.clone();
    let encryption = url.param("encryption").unwrap_or("none");
    let flow = url.param("flow").unwrap_or("");

    let mut user_obj = Map::new();
    user_obj.insert("id".into(), Value::String(uuid.clone()));
    user_obj.insert("encryption".into(), Value::String(encryption.to_string()));
    if !flow.is_empty() {
        user_obj.insert("flow".into(), Value::String(flow.to_string()));
    }

    let raw_type = url.param("type").unwrap_or("tcp").to_ascii_lowercase();
    let network = normalize_network(Some(&raw_type), "vless");

    let mut stream = Map::new();
    stream.insert("network".into(), Value::String(network.clone()));

    match network.as_str() {
        "xhttp" => {
            let mut xhttp = Map::new();
            if let Some(path) = url.param("path") {
                xhttp.insert("path".into(), Value::String(path.to_string()));
            }
            if let Some(host) = url.param("host") {
                xhttp.insert("host".into(), Value::String(host.to_string()));
            }
            if let Some(mode) = url.param("mode") {
                xhttp.insert("mode".into(), Value::String(mode.to_string()));
            }
            if let Some(extra_raw) = url.param("extra") {
                let extra_val: Value = serde_json::from_str(extra_raw)
                    .map_err(|_| "Некорректный JSON в параметре extra ссылки VLESS.".to_string())?;
                xhttp.insert("extra".into(), extra_val);
            }
            stream.insert("xhttpSettings".into(), Value::Object(xhttp));
        }
        "ws" => {
            let mut ws = Map::new();
            if let Some(path) = url.param("path") {
                ws.insert("path".into(), Value::String(path.to_string()));
            }
            if let Some(host) = url.param("host") {
                ws.insert("host".into(), Value::String(host.to_string()));
            }
            stream.insert("wsSettings".into(), Value::Object(ws));
        }
        "grpc" => {
            let mut grpc = Map::new();
            if let Some(svc) = url.param("servicename").or_else(|| url.param("path")) {
                grpc.insert("serviceName".into(), Value::String(svc.to_string()));
            }
            if let Some(auth) = url.param("authority").or_else(|| url.param("host")) {
                grpc.insert("authority".into(), Value::String(auth.to_string()));
            }
            if url.param("mode") == Some("multi") {
                grpc.insert("multiMode".into(), Value::Bool(true));
            }
            stream.insert("grpcSettings".into(), Value::Object(grpc));
        }
        "httpupgrade" => {
            let mut hu = Map::new();
            if let Some(path) = url.param("path") {
                hu.insert("path".into(), Value::String(path.to_string()));
            }
            if let Some(host) = url.param("host") {
                hu.insert("host".into(), Value::String(host.to_string()));
            }
            stream.insert("httpupgradeSettings".into(), Value::Object(hu));
        }
        _ => {}
    }

    let security = url.param("security").unwrap_or("none").to_ascii_lowercase();
    let sni = url.param("sni").unwrap_or("");
    let fp = url.param("fp").unwrap_or("");

    stream.insert("security".into(), Value::String(security.clone()));
    match security.as_str() {
        "reality" => {
            let pbk = url
                .param("pbk")
                .ok_or_else(|| "В ссылке VLESS Reality отсутствует параметр pbk.".to_string())?;
            let sid = url.param("sid").unwrap_or("");
            let mut reality = Map::new();
            reality.insert("serverName".into(), Value::String(sni.to_string()));
            reality.insert("publicKey".into(), Value::String(pbk.to_string()));
            reality.insert("shortId".into(), Value::String(sid.to_string()));
            reality.insert(
                "fingerprint".into(),
                Value::String(if fp.is_empty() { "chrome" } else { fp }.to_string()),
            );
            if let Some(spx) = url.param("spx") {
                reality.insert("spiderX".into(), Value::String(spx.to_string()));
            }
            stream.insert("realitySettings".into(), Value::Object(reality));
        }
        "tls" => {
            let mut tls = Map::new();
            let effective_sni = if sni.is_empty() { &url.host } else { sni };
            tls.insert("serverName".into(), Value::String(effective_sni.to_string()));
            if !fp.is_empty() {
                tls.insert("fingerprint".into(), Value::String(fp.to_string()));
            }
            if let Some(alpn) = url.param("alpn") {
                let items: Vec<Value> = alpn
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| Value::String(s.to_string()))
                    .collect();
                if !items.is_empty() {
                    tls.insert("alpn".into(), Value::Array(items));
                }
            }
            if is_truthy(url.param("insecure").or_else(|| url.param("allowinsecure"))) {
                tls.insert("allowInsecure".into(), Value::Bool(true));
            }
            stream.insert("tlsSettings".into(), Value::Object(tls));
        }
        "none" => {}
        _ => {
            return Err("Неподдерживаемый тип security в ссылке VLESS.".into());
        }
    }

    let proxy_outbound = json!({
        "tag": "proxy",
        "protocol": "vless",
        "settings": {
            "vnext": [{
                "address": url.host,
                "port": url.port,
                "users": [Value::Object(user_obj)]
            }]
        },
        "streamSettings": Value::Object(stream)
    });

    let config = default_ru_direct_config(proxy_outbound.clone());
    let info_sni = if !sni.is_empty() {
        sni.to_string()
    } else if network == "xhttp" {
        url.param("host").unwrap_or("").to_string()
    } else {
        String::new()
    };

    let info = json!({
        "name": url.fragment,
        "host": url.host,
        "port": url.port,
        "network": network,
        "security": security,
        "sni": info_sni,
    });

    Ok(ParsedConfig {
        config,
        proxy_outbound,
        info,
        mode: "vless".to_string(),
        secrets: vec![uuid],
    })
}

fn parse_hysteria2_url(raw: &str) -> Result<ParsedConfig, String> {
    let url = parse_generic_url(raw, Some(443))?;
    let auth = url.userinfo.clone();
    let sni = url.param("sni").unwrap_or(&url.host).to_string();

    let alpn: Vec<Value> = match url.param("alpn") {
        Some(a) => {
            let list: Vec<Value> = a
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| Value::String(s.to_string()))
                .collect();
            if list.is_empty() {
                vec![Value::String("h3".into())]
            } else {
                list
            }
        }
        None => vec![Value::String("h3".into())],
    };

    let mut tls_settings = Map::new();
    tls_settings.insert("serverName".into(), Value::String(sni.clone()));
    tls_settings.insert("alpn".into(), Value::Array(alpn));
    if is_truthy(url.param("insecure").or_else(|| url.param("allowinsecure"))) {
        tls_settings.insert("allowInsecure".into(), Value::Bool(true));
    }

    let mut stream = Map::new();
    stream.insert("network".into(), Value::String("hysteria".into()));
    stream.insert(
        "hysteriaSettings".into(),
        json!({
            "version": 2,
            "auth": auth
        }),
    );
    stream.insert("security".into(), Value::String("tls".into()));
    stream.insert("tlsSettings".into(), Value::Object(tls_settings));

    let mut secrets = vec![auth];
    if let Some(obfs) = url.param("obfs") {
        if obfs.eq_ignore_ascii_case("salamander") {
            if let Some(obfs_pw) = url.param("obfs-password") {
                stream.insert(
                    "finalmask".into(),
                    json!({
                        "udp": [{
                            "type": "salamander",
                            "settings": {
                                "password": obfs_pw
                            }
                        }]
                    }),
                );
                secrets.push(obfs_pw.to_string());
            }
        }
    }

    let proxy_outbound = json!({
        "tag": "proxy",
        "protocol": "hysteria",
        "settings": {
            "address": url.host,
            "port": url.port,
            "version": 2
        },
        "streamSettings": Value::Object(stream)
    });

    let config = default_ru_direct_config(proxy_outbound.clone());
    let info = json!({
        "name": url.fragment,
        "host": url.host,
        "port": url.port,
        "network": "hysteria",
        "security": "tls",
        "sni": sni,
    });

    Ok(ParsedConfig {
        config,
        proxy_outbound,
        info,
        mode: "hysteria2".to_string(),
        secrets,
    })
}

fn is_truthy(v: Option<&str>) -> bool {
    matches!(
        v.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes")
    )
}

/// Prepare the runtime Xray JSON config: strip unsupported/noisy top-level keys and
/// replace `inbounds` with a single local authenticated SOCKS5 inbound with `routeOnly: true`.
pub fn build_runtime_config(parsed: &ParsedConfig, port: u16, user: &str, pass: &str) -> Value {
    let mut cfg = parsed.config.clone();
    if let Some(obj) = cfg.as_object_mut() {
        for key in [
            "remnawave",
            "burstObservatory",
            "observatory",
            "remarks",
            "name",
        ] {
            obj.remove(key);
        }
        // Avoid broken file-based log paths from external configs.
        obj.insert("log".into(), json!({ "loglevel": "warning" }));
        obj.insert(
            "inbounds".into(),
            json!([{
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {
                    "auth": "password",
                    "accounts": [{ "user": user, "pass": pass }],
                    "udp": true
                },
                "sniffing": {
                    "enabled": true,
                    "routeOnly": true,
                    "destOverride": ["http", "tls", "quic"]
                }
            }]),
        );
    }
    cfg
}

/// Build a minimal probe-only config containing only the primary proxy outbound (no routing overrides).
pub fn build_probe_config(parsed: &ParsedConfig, port: u16, user: &str, pass: &str) -> Value {
    json!({
        "log": { "loglevel": "warning" },
        "inbounds": [{
            "tag": "socks",
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {
                "auth": "password",
                "accounts": [{ "user": user, "pass": pass }],
                "udp": false
            }
        }],
        "outbounds": [parsed.proxy_outbound.clone()]
    })
}

fn credential() -> Result<String, String> {
    let mut bytes = [0u8; 20];
    getrandom::fill(&mut bytes).map_err(|_| "Не удалось создать пароль локального туннеля.")?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn allocate_loopback_port() -> Result<u16, String> {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|_| "Не удалось выделить локальный порт для Xray.")?;
    let port = listener
        .local_addr()
        .map_err(|_| "Не удалось получить локальный порт для Xray.")?
        .port();
    drop(listener);
    Ok(port)
}

struct TempConfigFile(PathBuf);

impl TempConfigFile {
    fn write(config: &Value) -> Result<Self, String> {
        let mut rand_bytes = [0u8; 8];
        getrandom::fill(&mut rand_bytes).map_err(|_| "Не удалось создать временный файл Xray.")?;
        let suffix: String = rand_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let path = std::env::temp_dir()
            .join(format!("jarvis-xray-{}-{}.json", std::process::id(), suffix));
        let data = serde_json::to_vec(config)
            .map_err(|_| "Не удалось сериализовать конфиг Xray.".to_string())?;

        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
                .map_err(|_| "Не удалось создать временный конфиг Xray.")?;
            file.write_all(&data)
                .map_err(|_| "Не удалось записать временный конфиг Xray.")?;
        }
        #[cfg(not(unix))]
        {
            std::fs::write(&path, &data)
                .map_err(|_| "Не удалось записать временный конфиг Xray.")?;
        }

        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempConfigFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn ensure_executable(bin: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(bin, std::fs::Permissions::from_mode(0o755));
    }
    #[cfg(not(unix))]
    {
        let _ = bin;
    }
}

fn sanitize_text(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for s in secrets {
        if !s.is_empty() {
            out = out.replace(s, "[redacted]");
        }
    }
    out
}

fn spawn_xray_command(bin: &Path, config_path: &Path) -> Result<(Child, Arc<Mutex<VecDeque<String>>>), String> {
    ensure_executable(bin);
    let asset_dir = bin.parent().unwrap_or_else(|| Path::new("."));

    let mut cmd = Command::new(bin);
    cmd.arg("run")
        .arg("-c")
        .arg(config_path)
        .env("XRAY_LOCATION_ASSET", asset_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(target_os = "linux")]
    unsafe {
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|_| "Не удалось запустить процесс Xray.".to_string())?;

    let stderr_lines = Arc::new(Mutex::new(VecDeque::with_capacity(20)));
    if let Some(stderr) = child.stderr.take() {
        let buf = stderr_lines.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let mut guard = buf.lock().unwrap();
                if guard.len() >= 20 {
                    guard.pop_front();
                }
                guard.push_back(line);
            }
        });
    }

    Ok((child, stderr_lines))
}

async fn wait_for_listener(
    child: &mut Child,
    addr: SocketAddr,
    stderr_lines: &Arc<Mutex<VecDeque<String>>>,
    secrets: &[String],
) -> Result<(), String> {
    let deadline = Instant::now() + STARTUP_TIMEOUT;
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            // Brief yield so stderr drain task can capture the final line.
            tokio::time::sleep(Duration::from_millis(20)).await;
            let detail = stderr_lines
                .lock()
                .unwrap()
                .back()
                .map(|s| sanitize_text(s.trim(), secrets))
                .filter(|s| !s.is_empty());
            return Err(match detail {
                Some(line) => format!("Xray завершился при запуске ({status}): {line}"),
                None => format!("Xray завершился при запуске ({status})."),
            });
        }
        if TcpStream::connect(addr).await.is_ok() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            let _ = child.kill().await;
            let _ = child.wait().await;
            return Err("Таймаут запуска локального туннеля Xray.".into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Connect through local authenticated SOCKS5 and perform `GET /generate_204` on `www.gstatic.com:80`.
async fn socks5_http_check(
    addr: SocketAddr,
    user: &str,
    pass: &str,
    timeout_dur: Duration,
) -> Result<u16, (&'static str, String)> {
    let fut = async move {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|_| ("setup_failed", "не удалось подключиться к локальному Xray".to_string()))?;

        // SOCKS5 greeting: version 5, 1 method: username/password (0x02)
        stream
            .write_all(&[0x05, 0x01, 0x02])
            .await
            .map_err(|_| ("setup_failed", "ошибка рукопожатия SOCKS5".to_string()))?;
        let mut resp = [0u8; 2];
        stream
            .read_exact(&mut resp)
            .await
            .map_err(|_| ("setup_failed", "ошибка ответа SOCKS5".to_string()))?;
        if resp != [0x05, 0x02] {
            return Err(("setup_failed", "локальный Xray отклонил авторизацию SOCKS5".to_string()));
        }

        // RFC 1929 username/password auth
        let u = user.as_bytes();
        let p = pass.as_bytes();
        let mut auth_req = Vec::with_capacity(3 + u.len() + p.len());
        auth_req.push(0x01);
        auth_req.push(u.len() as u8);
        auth_req.extend_from_slice(u);
        auth_req.push(p.len() as u8);
        auth_req.extend_from_slice(p);
        stream
            .write_all(&auth_req)
            .await
            .map_err(|_| ("setup_failed", "ошибка авторизации SOCKS5".to_string()))?;
        stream
            .read_exact(&mut resp)
            .await
            .map_err(|_| ("setup_failed", "ошибка ответа авторизации SOCKS5".to_string()))?;
        if resp[1] != 0x00 {
            return Err(("setup_failed", "неверный пароль локального SOCKS5".to_string()));
        }

        // SOCKS5 CONNECT to domain www.gstatic.com:80
        let host = PROBE_HOST.as_bytes();
        let mut connect_req = Vec::with_capacity(7 + host.len());
        connect_req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host.len() as u8]);
        connect_req.extend_from_slice(host);
        connect_req.extend_from_slice(&PROBE_PORT.to_be_bytes());
        stream
            .write_all(&connect_req)
            .await
            .map_err(|_| ("setup_failed", "ошибка запроса CONNECT".to_string()))?;

        let mut head = [0u8; 4];
        stream
            .read_exact(&mut head)
            .await
            .map_err(|_| ("setup_failed", "нет ответа на CONNECT через прокси".to_string()))?;
        if head[0] != 0x05 || head[1] != 0x00 {
            return Err(("setup_failed", format!("прокси отклонил соединение (код {})", head[1])));
        }
        // Drain bound address in SOCKS5 reply
        match head[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                stream.read_exact(&mut skip).await.map_err(|_| ("setup_failed", "ошибка ответа SOCKS5".to_string()))?;
            }
            0x03 => {
                let mut len = [0u8; 1];
                stream.read_exact(&mut len).await.map_err(|_| ("setup_failed", "ошибка ответа SOCKS5".to_string()))?;
                let mut skip = vec![0u8; len[0] as usize + 2];
                stream.read_exact(&mut skip).await.map_err(|_| ("setup_failed", "ошибка ответа SOCKS5".to_string()))?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                stream.read_exact(&mut skip).await.map_err(|_| ("setup_failed", "ошибка ответа SOCKS5".to_string()))?;
            }
            _ => return Err(("setup_failed", "некорректный ответ SOCKS5".to_string())),
        }

        // HTTP/1.1 GET /generate_204
        stream
            .write_all(
                b"GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .map_err(|_| ("setup_ok", "ошибка отправки HTTP-запроса через VPN".to_string()))?;
        stream
            .flush()
            .await
            .map_err(|_| ("setup_ok", "ошибка отправки HTTP-запроса через VPN".to_string()))?;

        let mut buf = [0u8; 64];
        let mut n = 0usize;
        while n < buf.len() {
            let k = stream
                .read(&mut buf[n..])
                .await
                .map_err(|_| ("setup_ok", "ошибка чтения HTTP-ответа через VPN".to_string()))?;
            if k == 0 {
                break;
            }
            n += k;
            if buf[..n].windows(2).any(|w| w == b"\r\n") {
                break;
            }
        }
        let line = std::str::from_utf8(&buf[..n])
            .unwrap_or("")
            .lines()
            .next()
            .unwrap_or("");
        line.strip_prefix("HTTP/1.")
            .and_then(|s| s.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| ("setup_ok", "неверный HTTP-ответ через VPN".to_string()))
    };

    match timeout(timeout_dur, fut).await {
        Ok(res) => res,
        Err(_) => Err(("setup_timeout", "таймаут проверки".to_string())),
    }
}

#[derive(Default)]
struct TunnelHealth {
    last: Option<(Instant, &'static str)>,
}

impl TunnelHealth {
    fn record(&mut self, status: &'static str) {
        self.last = Some((Instant::now(), status));
    }

    fn view(&self) -> Value {
        match self.last {
            Some((at, status)) => {
                json!({ "status": status, "age_ms": at.elapsed().as_millis() as u64 })
            }
            None => json!({ "status": "untested" }),
        }
    }
}

pub struct Tunnel {
    raw: Zeroizing<String>,
    child: Child,
    addr: SocketAddr,
    user: String,
    pass: Zeroizing<String>,
    info: Value,
    health: Arc<Mutex<TunnelHealth>>,
    health_task: JoinHandle<()>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.health_task.abort();
        let _ = self.child.start_kill();
    }
}

impl Tunnel {
    pub fn matches(&mut self, raw: &str) -> bool {
        self.raw.as_str() == raw && self.is_alive()
    }

    pub fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn snapshot(&mut self) -> Value {
        let mut info = self.info.clone();
        if self.is_alive() {
            info["tcp_tunnel_health"] = self.health.lock().unwrap().view();
        } else {
            info["tcp_tunnel_health"] = json!({ "status": "setup_failed", "age_ms": 0 });
        }
        json!({
            "socks": self.addr.to_string(),
            "user": self.user,
            "pass": self.pass.as_str(),
            "udp": true,
            "info": info,
        })
    }

    pub async fn open(raw: &str) -> Result<Self, String> {
        let bin = xray_binary().ok_or_else(|| {
            "Xray недоступен на этом устройстве. Используйте VLESS-ссылку или WireGuard.".to_string()
        })?;
        let parsed = parse(raw)?;
        let user = credential()?;
        let pass = Zeroizing::new(credential()?);

        // Retry once in case of ephemeral port race.
        let mut last_err = String::new();
        for _ in 0..2 {
            let port = allocate_loopback_port()?;
            let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
            let runtime_cfg = build_runtime_config(&parsed, port, &user, &pass);
            let temp_file = TempConfigFile::write(&runtime_cfg)?;
            let (mut child, stderr_lines) = spawn_xray_command(&bin, temp_file.path())?;
            match wait_for_listener(&mut child, addr, &stderr_lines, &parsed.secrets).await {
                Ok(()) => {
                    // Xray has already loaded the config; remove the temp file immediately.
                    drop(temp_file);

                    let health = Arc::new(Mutex::new(TunnelHealth::default()));
                    let health_clone = health.clone();
                    let check_user = user.clone();
                    let check_pass = pass.as_str().to_string();
                    let health_task = tokio::spawn(async move {
                        let status = match socks5_http_check(
                            addr,
                            &check_user,
                            &check_pass,
                            Duration::from_secs(8),
                        )
                        .await
                        {
                            Ok(code) if (200..400).contains(&code) => "traffic_ok",
                            Ok(_) => "setup_ok",
                            Err((s, _)) => s,
                        };
                        health_clone.lock().unwrap().record(status);
                    });

                    return Ok(Self {
                        raw: Zeroizing::new(raw.to_string()),
                        child,
                        addr,
                        user,
                        pass,
                        info: parsed.info,
                        health,
                        health_task,
                    });
                }
                Err(e) => {
                    let _ = child.kill().await;
                    let _ = child.wait().await;
                    last_err = e;
                }
            }
        }

        Err(last_err)
    }

    pub async fn stop(mut self) {
        self.health_task.abort();
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

/// Validate an Xray JSON config or VLESS/Hysteria2 URL without modifying the active tunnel.
pub async fn validate(raw: &str) -> Result<Value, String> {
    let parsed = parse(raw)?;

    #[cfg(target_os = "linux")]
    if let Some(bin) = xray_binary() {
        ensure_executable(&bin);
        let runtime_cfg = build_runtime_config(&parsed, 10808, "test", "test");
        let temp_file = TempConfigFile::write(&runtime_cfg)?;
        let asset_dir = bin.parent().unwrap_or_else(|| Path::new("."));
        let output = timeout(
            Duration::from_secs(3),
            Command::new(&bin)
                .arg("run")
                .arg("-test")
                .arg("-c")
                .arg(temp_file.path())
                .env("XRAY_LOCATION_ASSET", asset_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .output(),
        )
        .await
        .map_err(|_| "Таймаут проверки конфига Xray.".to_string())?
        .map_err(|_| "Не удалось запустить проверку Xray.".to_string())?;

        if !output.status.success() {
            let err_text = String::from_utf8_lossy(&output.stderr);
            let last_line = err_text
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .map(|l| sanitize_text(l.trim(), &parsed.secrets))
                .unwrap_or_else(|| "некорректная конфигурация Xray".to_string());
            return Err(format!("Ошибка проверки Xray: {last_line}"));
        }
    }

    Ok(parsed.info)
}

/// Probe reachability and latency through the proxy outbound without altering the active tunnel.
pub async fn probe(params: Value) -> Result<Value, String> {
    let raw = params
        .get("link")
        .and_then(Value::as_str)
        .ok_or("VPN: нужен параметр link")?
        .trim()
        .trim_start_matches('\u{feff}');
    if raw.is_empty() {
        return Err("VPN: пустая ссылка".into());
    }
    let timeout_ms = params
        .get("timeout_ms")
        .and_then(Value::as_u64)
        .unwrap_or(5000)
        .clamp(1000, 15000);

    let parsed = parse(raw)?;
    let mode = parsed.mode.clone();

    let Some(bin) = xray_binary() else {
        return Ok(json!({
            "ok": false,
            "mode": mode,
            "error": "Xray недоступен на этом устройстве"
        }));
    };

    let user = credential()?;
    let pass = Zeroizing::new(credential()?);
    let port = allocate_loopback_port()?;
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let probe_cfg = build_probe_config(&parsed, port, &user, &pass);
    let temp_file = TempConfigFile::write(&probe_cfg)?;

    let (mut child, stderr_lines) = spawn_xray_command(&bin, temp_file.path())?;
    if let Err(err) = wait_for_listener(&mut child, addr, &stderr_lines, &parsed.secrets).await {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Ok(json!({
            "ok": false,
            "mode": mode,
            "error": sanitize_text(&err, &parsed.secrets)
        }));
    }
    drop(temp_file);

    // Measure only the proxy round-trip after local listener is ready.
    let started = Instant::now();
    let result = socks5_http_check(addr, &user, &pass, Duration::from_millis(timeout_ms)).await;
    let ms = started.elapsed().as_millis() as u64;

    let _ = child.kill().await;
    let _ = child.wait().await;

    match result {
        Ok(code) if (200..400).contains(&code) => {
            Ok(json!({ "ok": true, "code": code, "ms": ms, "mode": mode }))
        }
        Ok(code) => Ok(json!({
            "ok": false,
            "code": code,
            "ms": ms,
            "mode": mode,
            "error": format!("ответ HTTP {code}")
        })),
        Err((_, error)) => Ok(json!({
            "ok": false,
            "ms": ms,
            "mode": mode,
            "error": sanitize_text(&error, &parsed.secrets)
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_remnawave_vless_reality_json_and_replaces_inbound() {
        let raw = r#"{
            "remarks": "DE Frankfurt Reality",
            "remnawave": { "node": "de-1" },
            "burstObservatory": { "subjectSelector": ["proxy"] },
            "inbounds": [
                { "tag": "tun", "protocol": "tun", "port": 1080 }
            ],
            "outbounds": [
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "de.example.com",
                            "port": 443,
                            "users": [{
                                "id": "11111111-2222-3333-4444-555555555555",
                                "encryption": "none",
                                "flow": "xtls-rprx-vision"
                            }]
                        }]
                    },
                    "streamSettings": {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "serverName": "www.microsoft.com",
                            "publicKey": "pubkey123",
                            "shortId": "abcd"
                        }
                    }
                },
                { "tag": "direct", "protocol": "freedom" }
            ],
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": [
                    { "type": "field", "domain": ["geosite:category-ru"], "outboundTag": "direct" }
                ]
            }
        }"#;

        let parsed = parse(raw).expect("should parse vless reality json");
        assert_eq!(parsed.info["name"], "DE Frankfurt Reality");
        assert_eq!(parsed.info["host"], "de.example.com");
        assert_eq!(parsed.info["port"], 443);
        assert_eq!(parsed.info["network"], "tcp"); // normalized from "raw"
        assert_eq!(parsed.info["security"], "reality");
        assert_eq!(parsed.info["sni"], "www.microsoft.com");
        assert_eq!(parsed.mode, "vless");

        // Secrets must never appear in info
        let info_str = parsed.info.to_string();
        assert!(!info_str.contains("11111111-2222-3333-4444-555555555555"));
        assert!(!info_str.contains("pubkey123"));

        // Runtime config strips noisy keys and replaces inbounds with routeOnly: true
        let runtime = build_runtime_config(&parsed, 12345, "u1", "p1");
        assert!(runtime.get("remnawave").is_none());
        assert!(runtime.get("burstObservatory").is_none());
        assert!(runtime.get("remarks").is_none());
        let inbounds = runtime["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 1);
        assert_eq!(inbounds[0]["protocol"], "socks");
        assert_eq!(inbounds[0]["port"], 12345);
        assert_eq!(inbounds[0]["settings"]["accounts"][0]["user"], "u1");
        assert_eq!(inbounds[0]["settings"]["accounts"][0]["pass"], "p1");
        assert_eq!(inbounds[0]["sniffing"]["enabled"], true);
        assert_eq!(inbounds[0]["sniffing"]["routeOnly"], true);

        // Secret redaction works
        let msg = sanitize_text(
            "failed auth for 11111111-2222-3333-4444-555555555555",
            &parsed.secrets,
        );
        assert!(!msg.contains("11111111-2222-3333-4444-555555555555"));
        assert!(msg.contains("[redacted]"));
    }

    #[test]
    fn parses_remnawave_vless_xhttp_and_hysteria2_json() {
        let xhttp_raw = r#"{
            "name": "NL XHTTP",
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" },
                {
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "nl.example.com",
                            "port": 8443,
                            "users": [{ "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee" }]
                        }]
                    },
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "tls",
                        "xhttpSettings": { "host": "cdn.example.com", "path": "/xhttp" }
                    }
                }
            ]
        }"#;
        let parsed = parse(xhttp_raw).expect("should parse xhttp json");
        assert_eq!(parsed.info["name"], "NL XHTTP");
        assert_eq!(parsed.info["host"], "nl.example.com");
        assert_eq!(parsed.info["port"], 8443);
        assert_eq!(parsed.info["network"], "xhttp");
        assert_eq!(parsed.info["security"], "tls");
        assert_eq!(parsed.info["sni"], "cdn.example.com");

        let hy2_raw = r#"{
            "remarks": "FI Hysteria2",
            "outbounds": [{
                "tag": "proxy",
                "protocol": "hysteria",
                "settings": {
                    "address": "fi.example.com",
                    "port": 443,
                    "version": 2
                },
                "streamSettings": {
                    "network": "hysteria",
                    "hysteriaSettings": {
                        "version": 2,
                        "auth": "super-secret-hy2-pass"
                    },
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "fi.example.com",
                        "alpn": ["h3"]
                    }
                }
            }]
        }"#;
        let hy2 = parse(hy2_raw).expect("should parse hysteria2 json");
        assert_eq!(hy2.info["name"], "FI Hysteria2");
        assert_eq!(hy2.info["host"], "fi.example.com");
        assert_eq!(hy2.info["port"], 443);
        assert_eq!(hy2.info["network"], "hysteria");
        assert_eq!(hy2.info["security"], "tls");
        assert_eq!(hy2.info["sni"], "fi.example.com");
        assert_eq!(hy2.mode, "hysteria2");
        assert!(!hy2.info.to_string().contains("super-secret-hy2-pass"));
        assert!(hy2.secrets.iter().any(|s| s == "super-secret-hy2-pass"));
    }

    #[test]
    fn parses_vless_reality_and_xhttp_urls_with_ru_direct_routing() {
        let reality_url = "vless://11111111-2222-3333-4444-555555555555@198.51.100.10:443?type=tcp&security=reality&pbk=PUBKEY_VAL&sid=1a2b&fp=chrome&sni=www.apple.com&flow=xtls-rprx-vision#Germany%201";
        let parsed = parse(reality_url).expect("should parse vless reality url");
        assert_eq!(parsed.info["name"], "Germany 1");
        assert_eq!(parsed.info["host"], "198.51.100.10");
        assert_eq!(parsed.info["port"], 443);
        assert_eq!(parsed.info["network"], "tcp");
        assert_eq!(parsed.info["security"], "reality");
        assert_eq!(parsed.info["sni"], "www.apple.com");
        assert_eq!(
            parsed.proxy_outbound["streamSettings"]["realitySettings"]["publicKey"],
            "PUBKEY_VAL"
        );
        assert_eq!(
            parsed.proxy_outbound["settings"]["vnext"][0]["users"][0]["flow"],
            "xtls-rprx-vision"
        );

        // Verify RU-direct routing rules are present
        let rules = parsed.config["routing"]["rules"].as_array().unwrap();
        let rules_str = serde_json::to_string(rules).unwrap();
        assert!(rules_str.contains("geosite:category-ru"));
        assert!(rules_str.contains("geoip:ru"));
        assert!(rules[3]["domain"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some(r"regexp:.*\.ru$")));
        assert!(rules_str.contains("geosite:google"));
        assert!(rules_str.contains("geosite:category-ads"));

        let xhttp_url = "vless://22222222-2222-3333-4444-555555555555@example.org:443?type=xhttp&security=tls&sni=example.org&path=%2Fapi&host=cdn.example.org&mode=auto&extra=%7B%22scMaxEachPostBytes%22%3A1000000%7D#XHTTP%20Node";
        let xhttp = parse(xhttp_url).expect("should parse vless xhttp url");
        assert_eq!(xhttp.info["name"], "XHTTP Node");
        assert_eq!(xhttp.info["network"], "xhttp");
        assert_eq!(xhttp.info["security"], "tls");
        assert_eq!(xhttp.proxy_outbound["streamSettings"]["xhttpSettings"]["path"], "/api");
        assert_eq!(
            xhttp.proxy_outbound["streamSettings"]["xhttpSettings"]["extra"]["scMaxEachPostBytes"],
            1000000
        );
    }

    #[test]
    fn parses_hysteria2_and_hy2_urls_with_ru_direct_routing() {
        let hy2_url = "hysteria2://my-secret-auth@hy.example.com?sni=hy.example.com&insecure=1&obfs=salamander&obfs-password=obfs-secret#Finland%20HY2";
        let parsed = parse(hy2_url).expect("should parse hysteria2 url");
        assert_eq!(parsed.info["name"], "Finland HY2");
        assert_eq!(parsed.info["host"], "hy.example.com");
        assert_eq!(parsed.info["port"], 443); // default port
        assert_eq!(parsed.info["network"], "hysteria");
        assert_eq!(parsed.info["security"], "tls");
        assert_eq!(parsed.info["sni"], "hy.example.com");
        assert_eq!(parsed.mode, "hysteria2");

        // Check Xray 26.11.9 hysteria outbound schema
        assert_eq!(parsed.proxy_outbound["protocol"], "hysteria");
        assert_eq!(parsed.proxy_outbound["settings"]["version"], 2);
        assert_eq!(parsed.proxy_outbound["streamSettings"]["network"], "hysteria");
        assert_eq!(
            parsed.proxy_outbound["streamSettings"]["hysteriaSettings"]["auth"],
            "my-secret-auth"
        );
        assert_eq!(
            parsed.proxy_outbound["streamSettings"]["tlsSettings"]["alpn"],
            json!(["h3"])
        );
        assert_eq!(
            parsed.proxy_outbound["streamSettings"]["tlsSettings"]["allowInsecure"],
            true
        );
        assert_eq!(
            parsed.proxy_outbound["streamSettings"]["finalmask"]["udp"][0]["type"],
            "salamander"
        );
        assert!(!parsed.info.to_string().contains("my-secret-auth"));
        assert!(!parsed.info.to_string().contains("obfs-secret"));

        // Short hy2:// scheme with explicit port
        let short_url = "hy2://pass123@203.0.113.5:8443/?sni=sni.test#Short";
        let short = parse(short_url).expect("should parse hy2:// url");
        assert_eq!(short.info["host"], "203.0.113.5");
        assert_eq!(short.info["port"], 8443);
        assert_eq!(short.info["sni"], "sni.test");
        assert_eq!(short.info["name"], "Short");
        let rules_str = short.config["routing"]["rules"].to_string();
        assert!(rules_str.contains("geosite:category-ru"));
        assert!(rules_str.contains("geoip:ru"));
    }

    #[test]
    fn rejects_invalid_json_without_leaking_secrets() {
        let bad = r#"{"secret":"do-not-leak-me", broken"#;
        let err = parse(bad).unwrap_err();
        assert!(!err.contains("do-not-leak-me"));
    }
}
