//! 订阅内容归一化：把任意常见订阅形态转换成**只含节点定义**的 Clash YAML。
//!
//! 支持的输入：
//!   · Clash / Mihomo YAML（顶层有 `proxies` 列表）—— **只取节点**，订阅里的
//!     `proxy-groups` / `rules` / `rule-providers` / `dns` / `tun` 等全局配置全部丢弃；
//!   · sing-box JSON（顶层 `outbounds`）—— 转成 Clash 节点定义；
//!   · base64 包裹的订阅（v2ray 系常见）—— 解开再按其形态分发；
//!   · 纯节点分享链接列表（vless / vmess / trojan / ss / hysteria2 / hy2 /
//!     hysteria / tuic / anytls / socks5 / http）。
//!
//! 输出统一为 `{proxies: [...]}` 的 YAML —— mihomo 的 provider 只认这个形态，
//! 而内核的配置由我们自己生成（`runtime::build_config`），所以「只用节点」
//! 是结构性的：策略组 / 规则 / DNS 在这里就已经被丢掉，不会进内核。
//!
//! 节点名去重：重名会让 mihomo 整个 provider 加载失败，这里加后缀消歧。

use base64::Engine;
use serde_json::{json, Map as JsonMap, Value};
use serde_yaml::Value as Yaml;
use std::collections::HashSet;

/// 不是真实出口的条目类型（策略组 / 逻辑节点混进 proxies 的情况）
const NON_NODE_TYPES: &[&str] = &[
    "direct", "reject", "reject-drop", "dns", "relay", "fallback", "load-balance", "url-test",
    "select", "pass", "compatible", "reject-drop", "direct-out",
];

// ─── 入口 ────────────────────────────────────────────────

/// 把订阅原文归一成只含节点的 Clash YAML。
pub fn normalize(raw: &str) -> Result<String, String> {
    let text = raw.trim_start_matches('\u{feff}').trim();
    if text.is_empty() {
        return Err("订阅内容为空".to_string());
    }

    // ① Clash / Mihomo YAML（顶层 proxies）
    if let Some(yaml) = clash_yaml(text) {
        return Ok(yaml);
    }

    // ② sing-box JSON
    if text.starts_with('{') || text.starts_with('[') {
        if let Ok(value) = serde_json::from_str::<Value>(text) {
            let nodes = from_singbox(&value)?;
            return finish(nodes);
        }
    }

    // ③ base64 包裹（v2ray 系订阅）
    if let Some(decoded) = decode_base64_text(text) {
        let inner = decoded.trim();
        if let Some(yaml) = clash_yaml(inner) {
            return Ok(yaml);
        }
        if inner.starts_with('{') {
            if let Ok(value) = serde_json::from_str::<Value>(inner) {
                if let Ok(nodes) = from_singbox(&value) {
                    return finish(nodes);
                }
            }
        }
        if let Some(nodes) = uri_list(inner) {
            return finish(nodes);
        }
    }

    // ④ 纯节点分享链接
    if let Some(nodes) = uri_list(text) {
        return finish(nodes);
    }

    Err("无法识别的订阅格式（支持 Clash / Mihomo YAML、sing-box JSON、base64 订阅与节点分享链接）"
        .to_string())
}

/// Clash YAML → 只保留 proxies 的精简 YAML；不是这个形态返回 None。
fn clash_yaml(text: &str) -> Option<String> {
    let parsed: Yaml = serde_yaml::from_str(text).ok()?;
    let items = parsed.get("proxies")?.as_sequence()?;
    let nodes: Vec<Value> = items.iter().filter_map(node_from_yaml).collect();
    if nodes.is_empty() {
        // 语法上是 YAML 但一个可识别节点都没有：交给后续分支再试（base64 等），
        // 失败时由调用方给出统一错误
        return None;
    }
    let mut out = JsonMap::new();
    out.insert("proxies".to_string(), Value::Array(nodes));
    finish_nodes(Value::Object(out)).ok()
}

/// YAML 节点条目 → JSON 值（过滤掉策略组 / 缺字段的条目）
fn node_from_yaml(item: &Yaml) -> Option<Value> {
    let name = item.get("name").and_then(Yaml::as_str)?.trim().to_string();
    if name.is_empty() {
        return None;
    }
    let kind = item
        .get("type")
        .and_then(Yaml::as_str)
        .unwrap_or("")
        .to_ascii_lowercase();
    if kind.is_empty() || NON_NODE_TYPES.contains(&kind.as_str()) {
        return None;
    }
    // 节点必须有 server：没有的条目（信息节点 / 转发占位）不要
    if item.get("server").and_then(Yaml::as_str).map(str::trim).unwrap_or("").is_empty() {
        return None;
    }
    let value: Value = serde_json::to_value(item).ok()?;
    Some(value)
}

// ─── sing-box ────────────────────────────────────────────

fn from_singbox(value: &Value) -> Result<Vec<Value>, String> {
    let outs = value
        .get("outbounds")
        .and_then(Value::as_array)
        .ok_or_else(|| "sing-box JSON 里没有 outbounds 列表".to_string())?;
    let mut nodes = Vec::new();
    for out in outs {
        if let Some(node) = singbox_node(out) {
            nodes.push(node);
        }
    }
    if nodes.is_empty() {
        return Err("sing-box JSON 的 outbounds 里没有可识别的代理节点".to_string());
    }
    Ok(nodes)
}

fn singbox_node(out: &Value) -> Option<Value> {
    let kind = out.get("type").and_then(Value::as_str)?.to_ascii_lowercase();
    let server = out.get("server").and_then(Value::as_str)?.to_string();
    let port = out.get("server_port").and_then(Value::as_u64)? as u16;
    let tag = out
        .get("tag")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    if tag.is_empty() || !is_real_singbox_type(&kind) {
        return None;
    }
    let name = tag;
    let tls = out.get("tls");
    let transport = out.get("transport");

    let base = |ty: &str| -> JsonMap<String, Value> {
        let mut map = JsonMap::new();
        map.insert("name".into(), json!(name));
        map.insert("type".into(), json!(ty));
        map.insert("server".into(), json!(server));
        map.insert("port".into(), json!(port));
        map
    };

    let node = match kind.as_str() {
        "vless" => {
            let mut map = base("vless");
            map.insert("uuid".into(), out.get("uuid").cloned().unwrap_or(json!("")));
            map.insert("network".into(), json!(transport_kind(transport)));
            if let Some(flow) = out.get("flow").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                map.insert("flow".into(), json!(flow));
            }
            apply_tls(&mut map, tls);
            apply_transport(&mut map, transport);
            map
        }
        "vmess" => {
            let mut map = base("vmess");
            map.insert("uuid".into(), out.get("uuid").cloned().unwrap_or(json!("")));
            map.insert(
                "alterId".into(),
                out.get("alter_id").and_then(Value::as_u64).map(|v| json!(v)).unwrap_or(json!(0)),
            );
            map.insert(
                "cipher".into(),
                json!(out.get("security").and_then(Value::as_str).unwrap_or("auto")),
            );
            map.insert("network".into(), json!(transport_kind(transport)));
            apply_tls(&mut map, tls);
            apply_transport(&mut map, transport);
            map
        }
        "trojan" => {
            let mut map = base("trojan");
            map.insert("password".into(), out.get("password").cloned().unwrap_or(json!("")));
            map.insert("network".into(), json!(transport_kind(transport)));
            apply_tls(&mut map, tls);
            apply_transport(&mut map, transport);
            map
        }
        "shadowsocks" => {
            let mut map = base("ss");
            map.insert("cipher".into(), out.get("method").cloned().unwrap_or(json!("")));
            map.insert("password".into(), out.get("password").cloned().unwrap_or(json!("")));
            map.insert("udp".into(), json!(true));
            map
        }
        "hysteria2" => {
            let mut map = base("hysteria2");
            map.insert("password".into(), out.get("password").cloned().unwrap_or(json!("")));
            if let Some(obfs) = out.get("obfs") {
                if let Some(kind) = obfs.get("type").and_then(Value::as_str) {
                    map.insert("obfs".into(), json!(kind));
                }
                if let Some(pwd) = obfs.get("password").and_then(Value::as_str) {
                    map.insert("obfs-password".into(), json!(pwd));
                }
            }
            apply_tls(&mut map, tls);
            map
        }
        "anytls" => {
            let mut map = base("anytls");
            map.insert("password".into(), out.get("password").cloned().unwrap_or(json!("")));
            apply_tls(&mut map, tls);
            map
        }
        "tuic" => {
            let mut map = base("tuic");
            map.insert("uuid".into(), out.get("uuid").cloned().unwrap_or(json!("")));
            map.insert("password".into(), out.get("password").cloned().unwrap_or(json!("")));
            if let Some(cc) = out.get("congestion_control").and_then(Value::as_str) {
                map.insert("congestion-controller".into(), json!(cc));
            }
            apply_tls(&mut map, tls);
            map
        }
        "socks" => {
            let mut map = base("socks5");
            if let Some(user) = out.get("username").and_then(Value::as_str) {
                map.insert("username".into(), json!(user));
            }
            if let Some(pass) = out.get("password").and_then(Value::as_str) {
                map.insert("password".into(), json!(pass));
            }
            map
        }
        "http" => {
            let mut map = base("http");
            if let Some(user) = out.get("username").and_then(Value::as_str) {
                map.insert("username".into(), json!(user));
            }
            if let Some(pass) = out.get("password").and_then(Value::as_str) {
                map.insert("password".into(), json!(pass));
            }
            apply_tls(&mut map, tls);
            map
        }
        _ => return None,
    };
    Some(Value::Object(node))
}

fn is_real_singbox_type(kind: &str) -> bool {
    matches!(
        kind,
        "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria2" | "anytls" | "tuic" | "socks" | "http"
    )
}

fn transport_kind(transport: Option<&Value>) -> String {
    match transport.and_then(|t| t.get("type")).and_then(Value::as_str) {
        Some("ws") => "ws".to_string(),
        Some("grpc") => "grpc".to_string(),
        Some("http") | Some("h2") => "h2".to_string(),
        _ => "tcp".to_string(),
    }
}

fn apply_tls(map: &mut JsonMap<String, Value>, tls: Option<&Value>) {
    let Some(tls) = tls else { return };
    if tls.get("enabled").and_then(Value::as_bool) != Some(true) {
        return;
    }
    map.insert("tls".into(), json!(true));
    if let Some(sni) = tls.get("server_name").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        if map.get("type").and_then(Value::as_str) == Some("vless") {
            map.insert("servername".into(), json!(sni));
        } else {
            map.insert("sni".into(), json!(sni));
        }
    }
    if tls.get("insecure").and_then(Value::as_bool) == Some(true) {
        map.insert("skip-cert-verify".into(), json!(true));
    }
    if let Some(fingerprint) = tls
        .get("utls")
        .and_then(|u| u.get("fingerprint"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        map.insert("client-fingerprint".into(), json!(fingerprint));
    }
    if let Some(reality) = tls.get("reality") {
        if reality.get("enabled").and_then(Value::as_bool) == Some(true) {
            let mut opts = JsonMap::new();
            if let Some(public_key) = reality.get("public_key").and_then(Value::as_str) {
                opts.insert("public-key".into(), json!(public_key));
            }
            if let Some(short_id) = reality.get("short_id").and_then(Value::as_str) {
                opts.insert("short-id".into(), json!(short_id));
            }
            map.insert("reality-opts".into(), Value::Object(opts));
        }
    }
}

fn apply_transport(map: &mut JsonMap<String, Value>, transport: Option<&Value>) {
    let Some(transport) = transport else { return };
    match transport.get("type").and_then(Value::as_str) {
        Some("ws") => {
            let mut opts = JsonMap::new();
            if let Some(path) = transport.get("path").and_then(Value::as_str) {
                opts.insert("path".into(), json!(path));
            }
            if let Some(host) = transport
                .get("headers")
                .and_then(|h| h.get("Host").or_else(|| h.get("host")))
                .and_then(Value::as_str)
            {
                let mut headers = JsonMap::new();
                headers.insert("Host".into(), json!(host));
                opts.insert("headers".into(), Value::Object(headers));
            }
            map.insert("ws-opts".into(), Value::Object(opts));
        }
        Some("grpc") => {
            let mut opts = JsonMap::new();
            if let Some(service) = transport.get("service_name").and_then(Value::as_str) {
                opts.insert("grpc-service-name".into(), json!(service));
            }
            map.insert("grpc-opts".into(), Value::Object(opts));
        }
        _ => {}
    }
}

// ─── 节点分享链接 ─────────────────────────────────────────

fn uri_list(text: &str) -> Option<Vec<Value>> {
    let mut nodes = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
            continue;
        }
        if !line.contains("://") {
            return None;
        }
        if let Some(node) = parse_uri(line) {
            nodes.push(node);
        }
    }
    (!nodes.is_empty()).then_some(nodes)
}

fn decode_base64_text(text: &str) -> Option<String> {
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty() || compact.contains("://") || compact.contains(':') && compact.starts_with('{')
    {
        return None;
    }
    let engines: [&dyn Fn(&str) -> Option<Vec<u8>>; 4] = [
        &|s| base64::engine::general_purpose::STANDARD.decode(s).ok(),
        &|s| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s).ok(),
        &|s| base64::engine::general_purpose::URL_SAFE.decode(s).ok(),
        &|s| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).ok(),
    ];
    for engine in engines {
        if let Some(bytes) = engine(&compact) {
            if let Ok(decoded) = String::from_utf8(bytes) {
                if !decoded.trim().is_empty() {
                    return Some(decoded);
                }
            }
        }
    }
    None
}

fn parse_uri(line: &str) -> Option<Value> {
    let (scheme, rest) = line.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    match scheme.as_str() {
        "vmess" => parse_vmess(rest),
        "ss" => parse_ss(rest),
        "vless" | "trojan" | "hysteria2" | "hy2" | "hysteria" | "tuic" | "anytls" | "socks5"
        | "socks" | "http" | "https" => parse_standard(&scheme, line),
        _ => None,
    }
}

/// url 里百分号编码的片段（节点名、路径）
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let Ok(byte) = u8::from_str_radix(&text[index + 1..index + 3], 16) {
                out.push(byte);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| text.to_string())
}

/// 拆分 `link#name`：返回 (主体, 节点名)
fn split_fragment(line: &str) -> (&str, Option<String>) {
    match line.split_once('#') {
        Some((head, tail)) => (head, Some(percent_decode(tail))),
        None => (line, None),
    }
}

fn query_of(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if name == key && !value.is_empty() {
            return Some(percent_decode(value));
        }
    }
    None
}

fn truthy(value: Option<String>) -> bool {
    matches!(
        value.as_deref(),
        Some("1") | Some("true") | Some("True") | Some("yes")
    )
}

fn parse_vmess(rest: &str) -> Option<Value> {
    let decoded = decode_base64_text(rest.split('#').next().unwrap_or(rest))?;
    let info: Value = serde_json::from_str(decoded.trim()).ok()?;
    let server = info.get("add").and_then(Value::as_str)?.trim().to_string();
    let port = info
        .get("port")
        .map(|port| match port {
            Value::String(text) => text.trim().parse::<u16>().ok(),
            other => other.as_u64().map(|number| number as u16),
        })
        .flatten()?;
    let name = info
        .get("ps")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or("vmess")
        .to_string();
    let uuid = info.get("id").and_then(Value::as_str).unwrap_or("").to_string();
    let aid = match info.get("aid") {
        Some(Value::String(text)) => text.trim().parse::<i64>().unwrap_or(0),
        Some(Value::Number(number)) => number.as_i64().unwrap_or(0),
        _ => 0,
    };
    let cipher = info
        .get("scy")
        .or_else(|| info.get("security"))
        .and_then(Value::as_str)
        .filter(|cipher| !cipher.is_empty())
        .unwrap_or("auto");
    let network = info
        .get("net")
        .and_then(Value::as_str)
        .unwrap_or("tcp")
        .to_ascii_lowercase();
    let header_type = info.get("type").and_then(Value::as_str).unwrap_or("none");
    let host = info.get("host").and_then(Value::as_str).unwrap_or("");
    let path = info.get("path").and_then(Value::as_str).unwrap_or("");
    let tls = info
        .get("tls")
        .and_then(Value::as_str)
        .map(|value| matches!(value, "tls" | "reality" | "1" | "true"))
        .unwrap_or(false);
    let sni = info.get("sni").and_then(Value::as_str).unwrap_or("");
    let fingerprint = info
        .get("fp")
        .or_else(|| info.get("fingerprint"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let mut node = JsonMap::new();
    node.insert("name".into(), json!(name));
    node.insert("type".into(), json!("vmess"));
    node.insert("server".into(), json!(server));
    node.insert("port".into(), json!(port));
    node.insert("uuid".into(), json!(uuid));
    node.insert("alterId".into(), json!(aid));
    node.insert("cipher".into(), json!(cipher));
    node.insert("udp".into(), json!(true));
    if tls {
        node.insert("tls".into(), json!(true));
        let servername = if !sni.is_empty() { sni } else { host };
        if !servername.is_empty() {
            node.insert("servername".into(), json!(servername));
        }
        if !fingerprint.is_empty() {
            node.insert("client-fingerprint".into(), json!(fingerprint));
        }
    }
    match network.as_str() {
        "ws" => {
            node.insert("network".into(), json!("ws"));
            let mut opts = JsonMap::new();
            if !path.is_empty() {
                opts.insert("path".into(), json!(path));
            }
            if !host.is_empty() {
                let mut headers = JsonMap::new();
                headers.insert("Host".into(), json!(host));
                opts.insert("headers".into(), Value::Object(headers));
            }
            node.insert("ws-opts".into(), Value::Object(opts));
        }
        "grpc" => {
            node.insert("network".into(), json!("grpc"));
            let mut opts = JsonMap::new();
            let service = if !path.is_empty() { path } else { host };
            if !service.is_empty() {
                opts.insert("grpc-service-name".into(), json!(service));
            }
            node.insert("grpc-opts".into(), Value::Object(opts));
        }
        "h2" | "http" => {
            node.insert("network".into(), json!("h2"));
            let mut opts = JsonMap::new();
            if !path.is_empty() {
                opts.insert("path".into(), json!(path));
            }
            if !host.is_empty() {
                let mut hosts = Vec::new();
                for item in host.split(',') {
                    if !item.trim().is_empty() {
                        hosts.push(json!(item.trim()));
                    }
                }
                if !hosts.is_empty() {
                    opts.insert("host".into(), Value::Array(hosts));
                }
            }
            node.insert("h2-opts".into(), Value::Object(opts));
        }
        "tcp" if header_type == "http" => {
            node.insert("network".into(), json!("http"));
            let mut opts = JsonMap::new();
            if !path.is_empty() {
                opts.insert("path".into(), json!([path]));
            }
            if !host.is_empty() {
                let mut headers = JsonMap::new();
                headers.insert("Host".into(), json!([host]));
                opts.insert("headers".into(), Value::Object(headers));
            }
            node.insert("http-opts".into(), Value::Object(opts));
        }
        _ => {
            node.insert("network".into(), json!("tcp"));
        }
    }
    Some(Value::Object(node))
}

fn parse_ss(rest: &str) -> Option<Value> {
    let body = rest.split('#').next().unwrap_or(rest);
    let (head, query) = match body.split_once('?') {
        Some((head, query)) => (head, Some(query)),
        None => (body, None),
    };
    let (name, credentials, hostport) = if let Some((userinfo, hostport)) = head.rsplit_once('@') {
        // SIP002：userinfo 可能是 base64(method:password) 或明文 method:password
        let decoded = match decode_base64_text(userinfo) {
            Some(decoded) if decoded.contains(':') => decoded,
            _ => percent_decode(userinfo),
        };
        let suffix = rest.split_once('#').map(|(_, name)| percent_decode(name));
        (suffix, decoded, hostport.to_string())
    } else {
        // 旧格式：整段 base64(method:password@host:port)
        let decoded = decode_base64_text(head)?;
        let (credentials, hostport) = decoded.rsplit_once('@')?;
        let suffix = rest.split_once('#').map(|(_, name)| percent_decode(name));
        (suffix, credentials.to_string(), hostport.to_string())
    };
    let (method, password) = credentials.split_once(':')?;
    let (server, port) = hostport.rsplit_once(':')?;
    let port: u16 = port.trim().parse().ok()?;

    let mut node = JsonMap::new();
    node.insert("name".into(), json!(name.unwrap_or_else(|| "ss".to_string())));
    node.insert("type".into(), json!("ss"));
    node.insert("server".into(), json!(server.trim().trim_matches(|c| c == '[' || c == ']')));
    node.insert("port".into(), json!(port));
    node.insert("cipher".into(), json!(method.trim()));
    node.insert("password".into(), json!(password));
    node.insert("udp".into(), json!(true));
    if let Some(plugin) = query.and_then(|query| query_of(query, "plugin")) {
        apply_ss_plugin(&mut node, &plugin);
    }
    Some(Value::Object(node))
}

/// ss 的 `plugin=obfs-local;obfs=http;obfs-host=xx` → Clash `plugin` / `plugin-opts`
fn apply_ss_plugin(node: &mut JsonMap<String, Value>, raw: &str) {
    let mut parts = raw.split(';');
    let Some(name) = parts.next().map(str::trim).filter(|name| !name.is_empty()) else {
        return;
    };
    let mut opts = JsonMap::new();
    let mut mode = String::new();
    let mut host = String::new();
    let mut tls = false;
    for part in parts {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match part.split_once('=') {
            Some((key, value)) => match key.trim() {
                "obfs" | "mode" => mode = value.trim().to_string(),
                "obfs-host" | "host" => host = value.trim().to_string(),
                "tls" => tls = truthy(Some(value.trim().to_string())),
                _ => {}
            },
            None => {
                if part == "tls" {
                    tls = true;
                }
            }
        }
    }
    match name {
        "obfs-local" | "simple-obfs" => {
            node.insert("plugin".into(), json!("obfs"));
            if !mode.is_empty() {
                opts.insert("mode".into(), json!(mode));
            }
            if !host.is_empty() {
                opts.insert("host".into(), json!(host));
            }
        }
        "v2ray-plugin" => {
            node.insert("plugin".into(), json!("v2ray-plugin"));
            opts.insert(
                "mode".into(),
                json!(if mode.is_empty() { "websocket".to_string() } else { mode }),
            );
            if tls {
                opts.insert("tls".into(), json!(true));
            }
            if !host.is_empty() {
                opts.insert("host".into(), json!(host));
            }
        }
        other => {
            node.insert("plugin".into(), json!(other));
            if !mode.is_empty() {
                opts.insert("mode".into(), json!(mode));
            }
            if !host.is_empty() {
                opts.insert("host".into(), json!(host));
            }
        }
    }
    if !opts.is_empty() {
        node.insert("plugin-opts".into(), Value::Object(opts));
    }
}

/// vless / trojan / hysteria2 / hysteria / tuic / anytls / socks5 / http
fn parse_standard(scheme: &str, line: &str) -> Option<Value> {
    let (head, fragment) = split_fragment(line);
    let body = head.split_once("://")?.1;
    let (authority, query) = match body.split_once('?') {
        Some((authority, query)) => (authority, query),
        None => (body, ""),
    };
    // authority 里可能带 path（trojan/vless 的 ws 变体少见，这里只取 host:port）
    let authority = authority.split_once('/').map(|(left, _)| left).unwrap_or(authority);
    let (credentials, hostport) = match authority.rsplit_once('@') {
        Some((credentials, hostport)) => (Some(credentials), hostport),
        None => (None, authority),
    };
    let (server, port) = split_host_port(hostport)?;
    let name = fragment
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| format!("{scheme}-{server}"));

    let mut node = JsonMap::new();
    node.insert("name".into(), json!(name));
    node.insert("server".into(), json!(server));
    node.insert("port".into(), json!(port));

    macro_rules! param {
        ($key:expr) => {
            query_of(query, $key)
        };
    }

    match scheme {
        "vless" => {
            let uuid = percent_decode(credentials?);
            node.insert("type".into(), json!("vless"));
            node.insert("uuid".into(), json!(uuid));
            node.insert("udp".into(), json!(true));
            let security = param!("security").unwrap_or_else(|| "none".to_string());
            if security == "tls" || security == "reality" {
                node.insert("tls".into(), json!(true));
            }
            if let Some(sni) = param!("sni").or_else(|| param!("peer")) {
                node.insert("servername".into(), json!(sni));
            }
            if let Some(fingerprint) = param!("fp") {
                node.insert("client-fingerprint".into(), json!(fingerprint));
            }
            if security == "reality" {
                let mut opts = JsonMap::new();
                if let Some(public_key) = param!("pbk") {
                    opts.insert("public-key".into(), json!(public_key));
                }
                if let Some(short_id) = param!("sid") {
                    opts.insert("short-id".into(), json!(short_id));
                }
                node.insert("reality-opts".into(), Value::Object(opts));
            }
            if truthy(param!("allowInsecure")) || truthy(param!("insecure")) {
                node.insert("skip-cert-verify".into(), json!(true));
            }
            if let Some(flow) = param!("flow") {
                node.insert("flow".into(), json!(flow));
            }
            let network = param!("type").unwrap_or_else(|| "tcp".to_string());
            match network.as_str() {
                "ws" => {
                    node.insert("network".into(), json!("ws"));
                    let mut opts = JsonMap::new();
                    if let Some(path) = param!("path") {
                        opts.insert("path".into(), json!(path));
                    }
                    if let Some(host) = param!("host") {
                        let mut headers = JsonMap::new();
                        headers.insert("Host".into(), json!(host));
                        opts.insert("headers".into(), Value::Object(headers));
                    }
                    node.insert("ws-opts".into(), Value::Object(opts));
                }
                "grpc" => {
                    node.insert("network".into(), json!("grpc"));
                    let mut opts = JsonMap::new();
                    if let Some(service) = param!("serviceName") {
                        opts.insert("grpc-service-name".into(), json!(service));
                    }
                    node.insert("grpc-opts".into(), Value::Object(opts));
                }
                "http" | "h2" => {
                    node.insert("network".into(), json!("h2"));
                    let mut opts = JsonMap::new();
                    if let Some(path) = param!("path") {
                        opts.insert("path".into(), json!(path));
                    }
                    if let Some(host) = param!("host") {
                        opts.insert("host".into(), json!(vec![host]));
                    }
                    node.insert("h2-opts".into(), Value::Object(opts));
                }
                _ => {
                    node.insert("network".into(), json!("tcp"));
                }
            }
        }
        "trojan" => {
            node.insert("type".into(), json!("trojan"));
            node.insert("password".into(), json!(percent_decode(credentials?)));
            node.insert("udp".into(), json!(true));
            if let Some(sni) = param!("sni").or_else(|| param!("peer")) {
                node.insert("sni".into(), json!(sni));
            }
            if truthy(param!("allowInsecure")) || truthy(param!("insecure")) {
                node.insert("skip-cert-verify".into(), json!(true));
            }
            if let Some(fingerprint) = param!("fp") {
                node.insert("client-fingerprint".into(), json!(fingerprint));
            }
            let network = param!("type").unwrap_or_else(|| "tcp".to_string());
            if network == "ws" {
                node.insert("network".into(), json!("ws"));
                let mut opts = JsonMap::new();
                if let Some(path) = param!("path") {
                    opts.insert("path".into(), json!(path));
                }
                if let Some(host) = param!("host") {
                    let mut headers = JsonMap::new();
                    headers.insert("Host".into(), json!(host));
                    opts.insert("headers".into(), Value::Object(headers));
                }
                node.insert("ws-opts".into(), Value::Object(opts));
            } else if network == "grpc" {
                node.insert("network".into(), json!("grpc"));
                let mut opts = JsonMap::new();
                if let Some(service) = param!("serviceName") {
                    opts.insert("grpc-service-name".into(), json!(service));
                }
                node.insert("grpc-opts".into(), Value::Object(opts));
            }
        }
        "hysteria2" | "hy2" => {
            node.insert("type".into(), json!("hysteria2"));
            let password = credentials.map(percent_decode).unwrap_or_default();
            node.insert("password".into(), json!(password));
            if let Some(sni) = param!("sni").or_else(|| param!("peer")) {
                node.insert("sni".into(), json!(sni));
            }
            if truthy(param!("insecure")) || truthy(param!("allowInsecure")) {
                node.insert("skip-cert-verify".into(), json!(true));
            }
            if let Some(obfs) = param!("obfs") {
                node.insert("obfs".into(), json!(obfs));
                if let Some(password) = param!("obfs-password") {
                    node.insert("obfs-password".into(), json!(password));
                }
            }
            if let Some(up) = param!("up") {
                node.insert("up".into(), json!(up));
            }
            if let Some(down) = param!("down") {
                node.insert("down".into(), json!(down));
            }
            // 端口跳跃（`mport=5000-6000` 或 host:port 上的多端口）→ mihomo 的 ports
            if let Some(mport) = param!("mport") {
                let ports: Vec<String> = mport
                    .split(|c| c == ',' || c == '/')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_string)
                    .collect();
                if !ports.is_empty() {
                    node.insert("ports".into(), json!(ports.join(",")));
                    if let Some(first) = ports[0].split('-').next().and_then(|p| p.parse::<u16>().ok())
                    {
                        node.insert("port".into(), json!(first));
                    }
                }
            }
        }
        "hysteria" => {
            node.insert("type".into(), json!("hysteria"));
            if let Some(auth) = param!("auth").or_else(|| credentials.map(percent_decode)) {
                node.insert("auth-str".into(), json!(auth));
            }
            if let Some(peer) = param!("peer").or_else(|| param!("sni")) {
                node.insert("sni".into(), json!(peer));
            }
            if let Some(up) = param!("upmbps") {
                node.insert("up".into(), json!(up));
            }
            if let Some(down) = param!("downmbps") {
                node.insert("down".into(), json!(down));
            }
            if let Some(protocol) = param!("protocol") {
                node.insert("protocol".into(), json!(protocol));
            }
            if let Some(obfs) = param!("obfsParam").or_else(|| param!("obfs")) {
                node.insert("obfs".into(), json!(obfs));
            }
            if truthy(param!("insecure")) {
                node.insert("skip-cert-verify".into(), json!(true));
            }
        }
        "tuic" => {
            node.insert("type".into(), json!("tuic"));
            let credentials = credentials?;
            let (uuid, password) = credentials
                .split_once(':')
                .map(|(uuid, password)| (percent_decode(uuid), percent_decode(password)))?;
            node.insert("uuid".into(), json!(uuid));
            node.insert("password".into(), json!(password));
            if let Some(sni) = param!("sni") {
                node.insert("sni".into(), json!(sni));
            }
            if truthy(param!("allow_insecure")) || truthy(param!("insecure")) {
                node.insert("skip-cert-verify".into(), json!(true));
            }
            if let Some(alpn) = param!("alpn") {
                let items: Vec<Value> = alpn
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(|item| json!(item))
                    .collect();
                node.insert("alpn".into(), Value::Array(items));
            }
            if let Some(cc) = param!("congestion_control") {
                node.insert("congestion-controller".into(), json!(cc));
            }
            if let Some(mode) = param!("udp_relay_mode") {
                node.insert("udp-relay-mode".into(), json!(mode));
            }
        }
        "anytls" => {
            node.insert("type".into(), json!("anytls"));
            node.insert("password".into(), json!(percent_decode(credentials?)));
            node.insert("udp".into(), json!(true));
            if let Some(sni) = param!("sni").or_else(|| param!("peer")) {
                node.insert("sni".into(), json!(sni));
            }
            if truthy(param!("insecure")) || truthy(param!("allowInsecure")) {
                node.insert("skip-cert-verify".into(), json!(true));
            }
            if let Some(fingerprint) = param!("fp") {
                node.insert("client-fingerprint".into(), json!(fingerprint));
            }
        }
        "socks5" | "socks" | "http" | "https" => {
            let kind = if scheme.starts_with("socks") { "socks5" } else { "http" };
            node.insert("type".into(), json!(kind));
            if let Some(credentials) = credentials {
                let (username, password) = match credentials.split_once(':') {
                    Some((username, password)) => (percent_decode(username), percent_decode(password)),
                    None => (percent_decode(credentials), String::new()),
                };
                if !username.is_empty() {
                    node.insert("username".into(), json!(username));
                }
                if !password.is_empty() {
                    node.insert("password".into(), json!(password));
                }
            }
            if scheme == "https" || truthy(param!("tls")) {
                node.insert("tls".into(), json!(true));
            }
        }
        _ => return None,
    }
    Some(Value::Object(node))
}

fn split_host_port(hostport: &str) -> Option<(String, u16)> {
    let hostport = hostport.trim();
    if let Some(rest) = hostport.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.trim_start_matches(':').parse::<u16>().ok()?;
        return Some((host.to_string(), port));
    }
    let (host, port) = hostport.rsplit_once(':')?;
    Some((host.trim().to_string(), port.trim().parse::<u16>().ok()?))
}

// ─── 输出 ────────────────────────────────────────────────

fn finish(nodes: Vec<Value>) -> Result<String, String> {
    let mut map = JsonMap::new();
    map.insert("proxies".to_string(), Value::Array(nodes));
    finish_nodes(Value::Object(map))
}

/// 去重命名 + 序列化成 YAML（只含 proxies 键）。
fn finish_nodes(mut value: Value) -> Result<String, String> {
    let Some(items) = value.get_mut("proxies").and_then(Value::as_array_mut) else {
        return Err("没有可导出的节点".to_string());
    };
    if items.is_empty() {
        return Err("没有可导出的节点".to_string());
    }
    let mut seen: HashSet<String> = HashSet::new();
    for item in items.iter_mut() {
        let Some(object) = item.as_object_mut() else { continue };
        let base = object
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .unwrap_or("node")
            .to_string();
        let mut name = base.clone();
        let mut index = 2;
        while !seen.insert(name.clone()) {
            name = format!("{base} {index}");
            index += 1;
        }
        object.insert("name".to_string(), Value::String(name));
    }
    let yaml = serde_yaml::to_string(&value).map_err(|error| format!("编码订阅节点失败: {error}"))?;
    Ok(yaml)
}

/// 归一化后的节点名清单（校验 / 计数用）。
pub fn node_names(yaml_text: &str) -> Vec<String> {
    serde_yaml::from_str::<Yaml>(yaml_text)
        .ok()
        .and_then(|parsed| parsed.get("proxies").and_then(Yaml::as_sequence).cloned())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.get("name").and_then(Yaml::as_str).map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(yaml: &str) -> Vec<String> {
        node_names(yaml)
    }

    #[test]
    fn clash_yaml_只保留节点丢弃规则与策略组() {
        let raw = r#"
mixed-port: 7890
proxies:
  - name: 香港 01
    type: vless
    server: hk.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    network: ws
    ws-opts:
      path: /ws
  - name: 日本 HY2
    type: hysteria2
    server: jp.example.com
    port: 8443
    password: secret
    sni: jp.example.com
proxy-groups:
  - name: PROXY
    type: select
    proxies: [香港 01, 日本 HY2]
rules:
  - DOMAIN-SUFFIX,example.com,PROXY
dns:
  enable: true
"#;
        let out = normalize(raw).unwrap();
        assert_eq!(names(&out), vec!["香港 01", "日本 HY2"]);
        assert!(!out.contains("proxy-groups"));
        assert!(!out.contains("rules"));
        assert!(!out.contains("DOMAIN-SUFFIX"));
        assert!(!out.contains("dns:"));
        assert!(!out.contains("mixed-port"));
    }

    #[test]
    fn vless_reality_链接转换() {
        let link = "vless://11111111-2222-3333-4444-555555555555@r.example.com:443?encryption=none&security=reality&sni=www.apple.com&fp=chrome&pbk=PUBKEY&sid=ab12&type=tcp&flow=xtls-rprx-vision#节点%20A";
        let out = normalize(link).unwrap();
        let parsed: Yaml = serde_yaml::from_str(&out).unwrap();
        let node = &parsed["proxies"][0];
        assert_eq!(node["name"].as_str(), Some("节点 A"));
        assert_eq!(node["type"].as_str(), Some("vless"));
        assert_eq!(node["server"].as_str(), Some("r.example.com"));
        assert_eq!(node["port"].as_u64(), Some(443));
        assert_eq!(node["tls"].as_bool(), Some(true));
        assert_eq!(node["servername"].as_str(), Some("www.apple.com"));
        assert_eq!(node["client-fingerprint"].as_str(), Some("chrome"));
        assert_eq!(node["reality-opts"]["public-key"].as_str(), Some("PUBKEY"));
        assert_eq!(node["flow"].as_str(), Some("xtls-rprx-vision"));
    }

    #[test]
    fn hysteria2_与_anytls_链接转换() {
        let hy2 = "hy2://pw123@jp.example.com:8443?sni=jp.example.com&insecure=1&obfs=salamander&obfs-password=xyz#日本 HY2";
        let out = normalize(hy2).unwrap();
        let parsed: Yaml = serde_yaml::from_str(&out).unwrap();
        let node = &parsed["proxies"][0];
        assert_eq!(node["type"].as_str(), Some("hysteria2"));
        assert_eq!(node["password"].as_str(), Some("pw123"));
        assert_eq!(node["obfs"].as_str(), Some("salamander"));
        assert_eq!(node["skip-cert-verify"].as_bool(), Some(true));

        let anytls = "anytls://pass%40word@hk.example.com:443?sni=hk.example.com#HK AnyTLS";
        let out = normalize(anytls).unwrap();
        let parsed: Yaml = serde_yaml::from_str(&out).unwrap();
        let node = &parsed["proxies"][0];
        assert_eq!(node["type"].as_str(), Some("anytls"));
        assert_eq!(node["password"].as_str(), Some("pass@word"));
        assert_eq!(node["sni"].as_str(), Some("hk.example.com"));
    }

    #[test]
    fn vmess_base64_链接转换() {
        // {"v":"2","ps":"VM 节点","add":"vm.example.com","port":"443","id":"uuid-x","aid":"0","scy":"auto","net":"ws","type":"none","host":"vm.example.com","path":"/path","tls":"tls"}
        let payload = "eyJ2IjoiMiIsInBzIjoiVk0g6IqC54K5IiwiYWRkIjoidm0uZXhhbXBsZS5jb20iLCJwb3J0IjoiNDQzIiwiaWQiOiJ1dWlkLXgiLCJhaWQiOiIwIiwic2N5IjoiYXV0byIsIm5ldCI6IndzIiwidHlwZSI6Im5vbmUiLCJob3N0Ijoidm0uZXhhbXBsZS5jb20iLCJwYXRoIjoiL3BhdGgiLCJ0bHMiOiJ0bHMifQ==";
        let link = format!("vmess://{payload}");
        let out = normalize(&link).unwrap();
        let parsed: Yaml = serde_yaml::from_str(&out).unwrap();
        let node = &parsed["proxies"][0];
        assert_eq!(node["type"].as_str(), Some("vmess"));
        assert_eq!(node["server"].as_str(), Some("vm.example.com"));
        assert_eq!(node["port"].as_u64(), Some(443));
        assert_eq!(node["uuid"].as_str(), Some("uuid-x"));
        assert_eq!(node["network"].as_str(), Some("ws"));
        assert_eq!(node["tls"].as_bool(), Some(true));
        assert_eq!(node["ws-opts"]["path"].as_str(), Some("/path"));
    }

    #[test]
    fn base64_订阅解开成节点列表() {
        let links = "vless://aaaa@a.example.com:443?security=tls&sni=a.example.com#A\ntrojan://pw@b.example.com:443?sni=b.example.com#B\n";
        let encoded = base64::engine::general_purpose::STANDARD.encode(links);
        let out = normalize(&encoded).unwrap();
        assert_eq!(names(&out), vec!["A", "B"]);
    }

    #[test]
    fn singbox_json_转成_clash_节点() {
        let raw = r#"{"outbounds":[
          {"type":"vless","tag":"SG VLESS","server":"sg.example.com","server_port":443,"uuid":"u-1",
           "tls":{"enabled":true,"server_name":"sg.example.com","utls":{"enabled":true,"fingerprint":"chrome"}},
           "transport":{"type":"ws","path":"/ws","headers":{"Host":"cdn.example.com"}}},
          {"type":"anytls","tag":"SG AnyTLS","server":"sg2.example.com","server_port":443,"password":"pw",
           "tls":{"enabled":true,"server_name":"sg2.example.com"}},
          {"type":"selector","tag":"select","outbounds":["SG VLESS"]},
          {"type":"direct","tag":"direct"}
        ]}"#;
        let out = normalize(raw).unwrap();
        assert_eq!(names(&out), vec!["SG VLESS", "SG AnyTLS"]);
        let parsed: Yaml = serde_yaml::from_str(&out).unwrap();
        assert_eq!(parsed["proxies"][0]["network"].as_str(), Some("ws"));
        assert_eq!(parsed["proxies"][0]["ws-opts"]["headers"]["Host"].as_str(), Some("cdn.example.com"));
        assert_eq!(parsed["proxies"][1]["type"].as_str(), Some("anytls"));
    }

    #[test]
    fn 重名节点自动消歧() {
        let raw = "proxies:\n  - {name: 同名, type: ss, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p}\n  - {name: 同名, type: ss, server: b.example.com, port: 2, cipher: aes-128-gcm, password: p}\n";
        let out = normalize(raw).unwrap();
        assert_eq!(names(&out), vec!["同名", "同名 2"]);
    }

    #[test]
    fn 无法识别时给出明确错误() {
        let error = normalize("<html>not a subscription</html>").unwrap_err();
        assert!(error.contains("无法识别的订阅格式"));
    }
}
