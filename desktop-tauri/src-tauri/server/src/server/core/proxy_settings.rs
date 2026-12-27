//! 网络代理的全局设置：订阅节点监听端口范围 + 出口连通性测试网址。
//! 存于 kv 的 `proxySettings` 保留键（`db::schema::RESERVED_KV_KEYS` 里登记过，
//! 否则配置写入会把这条键清掉）。
//!
//!   · `listenerPortBase` / `listenerPortEnd`：`sub_kernel::runtime` 给订阅节点
//!     分配本地监听端口时用。默认 19101-19200，节点多的大订阅会把区间用尽，
//!     所以范围可调、改完重启内核生效（已注册端口即使超出新范围也沿用）。
//!   · `testUrl`：出口连通性测试的目标网址；空串 = 用默认目标。

use std::sync::OnceLock;

use serde_json::{json, Value};

use crate::server::db::Db;

pub const KV_KEY: &str = "proxySettings";
/// 节点监听端口范围的默认值（mihomo 给订阅节点分配本地监听器时用）
pub const DEFAULT_LISTENER_PORT_BASE: u16 = 19101;
pub const DEFAULT_LISTENER_PORT_END: u16 = 19200;
pub const DEFAULT_TEST_URL: &str = "https://www.google.com/generate_204";
const MAX_URL_LENGTH: usize = 2048;
static DB: OnceLock<Option<Db>> = OnceLock::new();

pub fn install(db: Option<Db>) {
    let _ = DB.set(db);
}

fn read_raw() -> Value {
    let Some(db) = DB.get().and_then(Option::as_ref) else {
        return json!({});
    };
    db.with(|conn| {
        conn.query_row("SELECT value FROM kv WHERE key = ?1", [KV_KEY], |row| {
            row.get::<_, String>(0)
        }).ok()
    })
    .flatten()
    .and_then(|text| serde_json::from_str::<Value>(&text).ok())
    .filter(Value::is_object)
    .unwrap_or_else(|| json!({}))
}

fn write_raw(value: &Value) -> Result<(), String> {
    let Some(db) = DB.get().and_then(Option::as_ref) else {
        return Err("设置数据库不可用".to_string());
    };
    let text = serde_json::to_string(value).map_err(|error| format!("编码代理设置失败: {error}"))?;
    db.with(|conn| {
        conn.execute(
            "INSERT INTO kv (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            rusqlite::params![KV_KEY, text],
        )
        .map(|_| ())
        .map_err(|error| format!("保存代理设置失败: {error}"))
    })
    .ok_or_else(|| "设置数据库不可用".to_string())??;
    crate::server::core::cloud_sync::auto_sync::notify_change();
    Ok(())
}

/// 端口字段 → 合法的 u16（数字或数字字符串）。
fn port_of(value: Option<&Value>) -> Option<u16> {
    let number = match value {
        Some(Value::Number(number)) => number.as_f64()?,
        Some(Value::String(text)) => text.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    if !number.is_finite() || number.fract() != 0.0 || !(1.0..=65535.0).contains(&number) {
        return None;
    }
    Some(number as u16)
}

/// 节点监听端口的分配范围 `(base, end)`（含端点）。存量非法时回落默认。
pub fn listener_port_range() -> (u16, u16) {
    let raw = read_raw();
    let base = port_of(raw.get("listenerPortBase"));
    let end = port_of(raw.get("listenerPortEnd"));
    match (base, end) {
        (Some(base), Some(end)) if base <= end => (base, end),
        _ => (DEFAULT_LISTENER_PORT_BASE, DEFAULT_LISTENER_PORT_END),
    }
}

pub fn test_url() -> Option<String> {
    let text = read_raw().get("testUrl").and_then(Value::as_str)
        .unwrap_or("").trim().to_string();
    (!text.is_empty()).then_some(text)
}

pub fn get() -> Value {
    let (base, end) = listener_port_range();
    let raw = read_raw();
    json!({
        "listenerPortBase": base,
        "listenerPortEnd": end,
        "testUrl": raw.get("testUrl").and_then(Value::as_str).unwrap_or(""),
        "defaults": {
            "listenerPortBase": DEFAULT_LISTENER_PORT_BASE,
            "listenerPortEnd": DEFAULT_LISTENER_PORT_END,
            "testUrl": DEFAULT_TEST_URL,
        },
    })
}

pub fn save(input: &Value) -> Result<Value, String> {
    if !input.is_object() {
        return Err("代理设置必须是对象".to_string());
    }
    let mut next = read_raw();
    // 端口范围：1..=65535 的整数，且 base <= end；两个字段按「与已存值合成后
    // 再校验」的顺序处理，只改其中一个也不会把范围写成倒挂的。
    if let Some(value) = input.get("listenerPortBase") {
        let base = port_of(Some(value)).ok_or_else(|| "端口范围必须是 1-65535 的整数".to_string())?;
        let end = port_of(next.get("listenerPortEnd")).unwrap_or(DEFAULT_LISTENER_PORT_END);
        if base > end {
            return Err("起始端口不能大于结束端口".to_string());
        }
        next["listenerPortBase"] = json!(base);
    }
    if let Some(value) = input.get("listenerPortEnd") {
        let end = port_of(Some(value)).ok_or_else(|| "端口范围必须是 1-65535 的整数".to_string())?;
        let base = port_of(next.get("listenerPortBase")).unwrap_or(DEFAULT_LISTENER_PORT_BASE);
        if base > end {
            return Err("起始端口不能大于结束端口".to_string());
        }
        next["listenerPortEnd"] = json!(end);
    }
    if let Some(value) = input.get("testUrl") {
        let text = value.as_str().ok_or_else(|| "测试网址必须是字符串".to_string())?.trim();
        if !text.is_empty() {
            let url = url::Url::parse(text).map_err(|_| "测试网址无效".to_string())?;
            if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
                return Err("测试网址要以 http:// 或 https:// 开头".to_string());
            }
            if text.chars().count() > MAX_URL_LENGTH {
                return Err("测试网址过长".to_string());
            }
        }
        next["testUrl"] = json!(text);
    }
    write_raw(&next)?;
    let (base, end) = listener_port_range();
    crate::server::logging::log(
        "[Proxies]",
        &format!(
            "✅ 已更新代理设置（节点端口范围 {}-{}，测试网址「{}」）",
            base,
            end,
            next.get("testUrl").and_then(Value::as_str).filter(|text| !text.is_empty()).unwrap_or("默认"),
        ),
    );
    Ok(get())
}
