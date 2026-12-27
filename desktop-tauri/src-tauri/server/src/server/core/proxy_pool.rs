//! 命名代理池：手动地址与 EasyClash 端点按 `{source:'pool', proxyId}` 引用。
//! 条目与最近一次测试结果存于 kv 的 `proxyPool` 保留键。
//! 旧订阅镜像只保留原始记录，不再列出、解析或参与轮询。

use std::sync::{Mutex, MutexGuard, OnceLock};

use serde_json::{json, Value};

use crate::server::core::proxies::{resolve_account_proxy, ProxyResolution};
use crate::server::db::Db;
use crate::server::logging;

pub mod usage;
mod import;

pub const KV_KEY: &str = "proxyPool";
pub const RETIRED_HINT: &str = "代理订阅与内置代理内核功能已下线，请在「网络代理」页添加 HTTP / SOCKS5 地址或同步 EasyClash，并重新选择代理";

const CLASH_READONLY_HINT: &str = "该代理来自 EasyClash 同步，请到 EasyClash 中修改名称或端口；本页可启停和测试";
/// 订阅节点是内核镜像进来的只读条目：名称 / 端口 / 启用都跟随订阅与内核。
const SUBSCRIPTION_READONLY_HINT: &str =
    "该节点来自订阅（名称 / 端口 / 启用跟随订阅与内核），请在「订阅管理」修改";
const CLASH_SYNCING_REMOVE_HINT: &str = "该代理正在与 EasyClash 同步，不能删除（请到 EasyClash 里删；也可在本页关闭启用）";

const MAX_NAME_LENGTH: usize = 60;
const MAX_LABEL_LENGTH: usize = 100;

static DB: OnceLock<Option<Db>> = OnceLock::new();
static MUTATIONS: Mutex<()> = Mutex::new(());

fn mutation_lock() -> MutexGuard<'static, ()> {
    MUTATIONS.lock().unwrap_or_else(|error| error.into_inner())
}

pub fn install(db: Option<Db>) {
    let _ = DB.set(db);
}

fn database() -> Result<&'static Db, String> {
    DB.get()
        .and_then(Option::as_ref)
        .ok_or_else(|| "代理池数据库不可用".to_string())
}

fn read_items() -> Vec<Value> {
    let Some(db) = DB.get().and_then(Option::as_ref) else {
        return Vec::new();
    };
    db.with(|conn| {
        conn.query_row("SELECT value FROM kv WHERE key = ?1", [KV_KEY], |row| {
            row.get::<_, String>(0)
        })
        .ok()
    })
    .flatten()
    .and_then(|text| serde_json::from_str::<Value>(&text).ok())
    .and_then(|value| value.get("items").and_then(Value::as_array).cloned())
    .unwrap_or_default()
}

fn is_manual(item: &Value) -> bool {
    matches!(item.get("source").and_then(Value::as_str), None | Some("" | "manual" | "custom"))
}

fn is_clash(item: &Value) -> bool {
    item.get("source").and_then(Value::as_str) == Some("clash")
}

fn is_subscription_item(item: &Value) -> bool {
    item.get("source").and_then(Value::as_str) == Some("subscription")
}

fn is_supported(item: &Value) -> bool {
    is_manual(item) || is_clash(item) || is_subscription_item(item)
}

/// 只读镜像（Clash 同步 / 订阅镜像）的判定 —— 整份覆盖与删除按它挡。
fn is_readonly(item: &Value) -> bool {
    is_clash(item) || is_subscription_item(item)
}

fn readonly_hint(item: &Value) -> String {
    if is_subscription_item(item) {
        SUBSCRIPTION_READONLY_HINT.to_string()
    } else {
        CLASH_READONLY_HINT.to_string()
    }
}

pub(crate) fn raw_items() -> Vec<Value> {
    read_items().into_iter().filter(is_supported).collect()
}

fn write_items(items: &[Value]) -> Result<(), String> {
    let _usage_guard = crate::server::core::usage_query::config::lock();
    let db = database()?;
    let text = serde_json::to_string(&json!({ "items": items }))
        .map_err(|error| format!("编码代理池失败: {error}"))?;
    let written = db
        .with(|conn| {
            conn.execute(
                "INSERT INTO kv (key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                rusqlite::params![KV_KEY, text],
            )
            .map(|_| ())
            .map_err(|error| format!("保存代理池失败: {error}"))
        })
        .ok_or_else(|| "代理池数据库不可用".to_string())?;
    written?;
    crate::server::core::panel_events::notify(crate::server::core::panel_events::Change::Proxies);
    crate::server::core::cloud_sync::auto_sync::notify_change();
    Ok(())
}

fn clean_string(value: Option<&Value>, max: usize) -> String {
    let Some(Value::String(text)) = value else {
        return String::new();
    };
    text.trim().chars().take(max).collect()
}

fn valid_port(value: Option<&Value>) -> Option<u16> {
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

fn text_of(value: &Value, key: &str) -> String {
    value.get(key).and_then(Value::as_str).unwrap_or("").to_string()
}

fn normalize_item(input: &Value, existing: Option<&Value>) -> Result<Value, String> {
    let Some(object) = input.as_object() else {
        return Err("代理条目必须是对象".to_string());
    };
    if is_clash(input) {
        return Err("EasyClash 出口由「同步 EasyClash」自动导入，不能手工新建".to_string());
    }
    if !is_manual(input) {
        return Err(RETIRED_HINT.to_string());
    }
    let name = clean_string(object.get("name"), MAX_NAME_LENGTH);
    if name.is_empty() {
        return Err("请填写代理名称".to_string());
    }
    let protocol = clean_string(object.get("protocol"), 10).to_lowercase();
    let protocol = if protocol.is_empty() { "http".to_string() } else { protocol };
    if protocol != "http" && protocol != "socks5" {
        return Err("代理协议只支持 http 或 socks5".to_string());
    }
    let host = crate::server::core::proxies::normalize_host(object.get("host").and_then(Value::as_str).unwrap_or(""))?;
    let non_direct = crate::server::core::proxies::normalize_non_direct(
        object.get("nonDirect").or_else(|| existing.and_then(|item| item.get("nonDirect"))),
    )?;
    let Some(port) = valid_port(object.get("port")) else {
        return Err("代理端口必须是 1-65535 的整数".to_string());
    };
    let now = logging::now_ms();
    let id = existing.map(|item| text_of(item, "id")).unwrap_or_default();
    let id = if id.is_empty() { new_id() } else { id };
    let created_at = existing
        .and_then(|item| item.get("createdAt"))
        .and_then(Value::as_i64)
        .unwrap_or(now);
    // 测试结果保留为历史事实，时刻由界面显示，不参与实际选路。
    let last_test = existing
        .and_then(|item| item.get("lastTest"))
        .cloned()
        .unwrap_or(Value::Null);
    Ok(json!({
        "id": id,
        "name": name,
        "source": "manual",
        "enabled": !matches!(object.get("enabled"), Some(Value::Bool(false))),
        "protocol": protocol,
        "host": host,
        "port": port,
        "username": crate::server::core::proxies::normalize_credential(object.get("username"))?,
        "password": crate::server::core::proxies::normalize_credential(object.get("password"))?,
        "nonDirect": non_direct,
        "createdAt": created_at,
        "updatedAt": now,
        "lastTest": last_test,
    }))
}

fn new_id() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(logging::now_ms() as u64);
    hasher.write_u64(std::process::id() as u64);
    let suffix = (hasher.finish() & 0xffff_ffff) as u32;
    format!("px_{}_{suffix:08x}", logging::now_ms())
}

pub fn is_enabled(item: &Value) -> bool {
    is_supported(item)
        && !matches!(item.get("enabled"), Some(Value::Bool(false)))
        && !matches!(item.get("localDisabled"), Some(Value::Bool(true)))
}

pub fn resolve_item(item: &Value) -> Option<ProxyResolution> {
    if is_subscription_item(item) {
        // 订阅节点：地址是内核起的本地 mixed 监听器（127.0.0.1:端口），
        // 端口在同步时由 sub_kernel 写进条目；无端口 = 未分配（lazy listeners）
        let Some(port) = valid_port(item.get("port")) else {
            let provider_id = text_of(item, "providerId");
            let node_alive = crate::server::core::subscriptions::ids().contains(&provider_id);
            return Some(ProxyResolution::Failed(if node_alive {
                "该节点的监听端口尚未就绪（在账号或更新设置中选中并保存后，内核会自动分配端口）".to_string()
            } else {
                "订阅节点已不存在（订阅更新后节点被移除，等下一次同步或重新订阅）".to_string()
            }));
        };
        return Some(ProxyResolution::Resolved(crate::server::core::proxies::ResolvedProxy {
            source: "pool".to_string(),
            protocol: "http".to_string(),
            host: "127.0.0.1".to_string(),
            port: Some(port),
            username: String::new(),
            password: String::new(),
            label: String::new(),
            non_direct: false,
        }));
    }
    if is_clash(item) {
        return resolve_account_proxy(Some(&json!({
            "source": "clash",
            "listenerUid": text_of(item, "listenerUid"),
        })));
    }
    if !is_manual(item) {
        return Some(ProxyResolution::Failed(RETIRED_HINT.to_string()));
    }
    resolve_account_proxy(Some(&json!({
        "source": "custom",
        "protocol": text_of(item, "protocol"),
        "host": text_of(item, "host"),
        "port": item.get("port").cloned().unwrap_or(Value::Null),
        "username": text_of(item, "username"),
        "password": text_of(item, "password"),
        "nonDirect": item.get("nonDirect").cloned().unwrap_or(Value::Bool(false)),
    })))
}

pub fn resolve_reference(proxy_id: &str) -> Result<crate::server::core::proxies::ResolvedProxy, String> {
    let item = find_raw(proxy_id)?;
    if !is_supported(&item) {
        return Err(RETIRED_HINT.to_string());
    }
    if !is_enabled(&item) {
        return Err(format!(
            "代理「{}」已禁用（在「网络代理」页启用它）",
            display_name(&item, proxy_id)
        ));
    }
    match resolve_entry(&item, proxy_id) {
        Ok(proxy) => Ok(proxy),
        Err(error) if is_clash(&item) => {
            // EasyClash 同端口刚更换节点但尚未打开界面触发列表同步时，
            // 顺手做一次对账；若原地迁移成功（沿用原 proxy_id），直接重解析生效。
            if sync_clash(false).changes > 0 {
                if let Ok(refreshed) = find_raw(proxy_id) {
                    if !is_enabled(&refreshed) {
                        return Err(format!(
                            "代理「{}」已禁用（在「网络代理」页启用它）",
                            display_name(&refreshed, proxy_id)
                        ));
                    }
                    return resolve_entry(&refreshed, proxy_id);
                }
            }
            Err(error)
        }
        Err(error) => Err(error),
    }
}

pub fn resolve_for_test(proxy_id: &str) -> Result<crate::server::core::proxies::ResolvedProxy, String> {
    let item = find_raw(proxy_id)?;
    match resolve_entry(&item, proxy_id) {
        Ok(proxy) => Ok(proxy),
        Err(error) if is_clash(&item) => {
            if sync_clash(true).changes > 0 {
                if let Ok(refreshed) = find_raw(proxy_id) {
                    return resolve_entry(&refreshed, proxy_id);
                }
            }
            Err(error)
        }
        Err(error) => Err(error),
    }
}

fn display_name(item: &Value, fallback: &str) -> String {
    let name = text_of(item, "name");
    if name.is_empty() { fallback.to_string() } else { name }
}

fn resolve_entry(
    item: &Value,
    proxy_id: &str,
) -> Result<crate::server::core::proxies::ResolvedProxy, String> {
    let name = display_name(item, proxy_id);
    match resolve_item(item) {
        Some(ProxyResolution::Resolved(mut proxy)) => {
            proxy.label = name;
            Ok(proxy)
        }
        Some(ProxyResolution::Failed(reason)) => Err(format!("代理「{name}」不可用: {reason}")),
        None => Err(format!("代理「{name}」配置不完整")),
    }
}

fn is_deletable_with(
    item: &Value,
    snapshot: &crate::server::core::clash::ClashSnapshot,
) -> bool {
    // 订阅节点是镜像条目：删掉也会被下次同步写回来，入口在「订阅管理」
    if is_subscription_item(item) {
        return false;
    }
    !is_clash(item) || !snapshot.contains_listener(&text_of(item, "listenerUid"))
}

fn describe_item_with(
    item: &Value,
    snapshot: &crate::server::core::clash::ClashSnapshot,
) -> Value {
    let (resolved, resolve_error) = match resolve_item(item) {
        Some(ProxyResolution::Resolved(proxy)) => (
            json!({ "protocol": proxy.protocol, "host": proxy.host, "port": proxy.port_json(), "label": proxy.label }),
            Value::Null,
        ),
        Some(ProxyResolution::Failed(reason)) => (Value::Null, Value::String(reason)),
        None => (Value::Null, Value::String("配置不完整".to_string())),
    };
    json!({
        "id": text_of(item, "id"),
        "name": text_of(item, "name"),
        "source": if is_clash(item) { "clash" } else if is_subscription_item(item) { "subscription" } else { "manual" },
        "enabled": is_enabled(item),
        "sourceEnabled": !matches!(item.get("enabled"), Some(Value::Bool(false))),
        "localDisabled": matches!(item.get("localDisabled"), Some(Value::Bool(true))),
        "deletable": is_deletable_with(item, snapshot),
        "listenerUid": text_of(item, "listenerUid"),
        "protocol": text_of(item, "protocol"),
        "host": text_of(item, "host"),
        "port": item.get("port").cloned().unwrap_or(Value::Null),
        "username": text_of(item, "username"),
        "password": text_of(item, "password"),
        "nonDirect": item.get("nonDirect").and_then(Value::as_bool).unwrap_or(false),
        "createdAt": item.get("createdAt").cloned().unwrap_or(Value::from(0)),
        "updatedAt": item.get("updatedAt").cloned().unwrap_or(Value::from(0)),
        "lastTest": item.get("lastTest").cloned().unwrap_or(Value::Null),
        "providerId": text_of(item, "providerId"),
        "node": text_of(item, "node"),
        "resolved": resolved,
        "resolveError": resolve_error,
    })
}

pub fn list() -> Vec<Value> {
    let snapshot = crate::server::core::clash::clash_snapshot();
    raw_items()
        .iter()
        .map(|item| describe_item_with(item, &snapshot))
        .collect()
}

fn find_raw(id: &str) -> Result<Value, String> {
    read_items().into_iter()
        .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
        .ok_or_else(|| format!("代理「{id}」不存在或已被删除"))
}

pub fn create_batch(input: &Value) -> Result<Value, String> {
    import::create(input)
}

pub fn create(input: &Value) -> Result<(), String> {
    let _guard = mutation_lock();
    let item = normalize_item(input, None)?;
    let mut items = read_items();
    items.insert(0, item.clone());
    write_items(&items)?;
    logging::log("[Proxies]", &format!("✅ 新增代理「{}」", text_of(&item, "name")));
    Ok(())
}

pub fn update(input: &Value) -> Result<(), String> {
    let _guard = mutation_lock();
    let id = clean_string(input.get("id"), MAX_LABEL_LENGTH);
    if id.is_empty() {
        return Err("缺少代理 id".to_string());
    }
    let mut items = read_items();
    let index = writable_index(&items, &id)?;
    let next = normalize_item(input, Some(&items[index]))?;
    items[index] = next.clone();
    write_items(&items)?;
    logging::log("[Proxies]", &format!("✅ 更新代理「{}」", text_of(&next, "name")));
    Ok(())
}

fn writable_index(items: &[Value], id: &str) -> Result<usize, String> {
    let index = items.iter()
        .position(|item| item.get("id").and_then(Value::as_str) == Some(id))
        .ok_or_else(|| format!("代理「{id}」不存在"))?;
    if !is_supported(&items[index]) {
        return Err(RETIRED_HINT.to_string());
    }
    if is_readonly(&items[index]) {
        return Err(readonly_hint(&items[index]));
    }
    Ok(index)
}

fn supported_index(items: &[Value], id: &str) -> Result<usize, String> {
    let index = items.iter()
        .position(|item| item.get("id").and_then(Value::as_str) == Some(id))
        .ok_or_else(|| format!("代理「{id}」不存在"))?;
    if !is_supported(&items[index]) {
        return Err(RETIRED_HINT.to_string());
    }
    Ok(index)
}

pub struct EnabledChange {
    pub name: String,
    pub enabled: bool,
    /// 条目来源（manual / clash / subscription）
    pub source: String,
    /// 变更前这条是否真有本机监听端口（只有订阅节点有；关闭流程的判据）
    pub had_port: bool,
}

pub fn set_enabled(id: &str, enabled: bool) -> Result<EnabledChange, String> {
    let _guard = mutation_lock();
    let mut items = read_items();
    let index = supported_index(&items, id)?;
    let name = display_name(&items[index], id);
    let subscription = is_subscription_item(&items[index]);
    let source = text_of(&items[index], "source");
    let had_port = subscription && valid_port(items[index].get("port")).is_some();
    if is_clash(&items[index])
        && enabled
        && matches!(items[index].get("enabled"), Some(Value::Bool(false)))
    {
        return Err("这条在 EasyClash 里是停用的，请到 EasyClash 里打开它".to_string());
    }
    let readonly_source = is_readonly(&items[index]);
    let Some(object) = items[index].as_object_mut() else {
        return Err("代理条目形状异常".to_string());
    };
    if readonly_source {
        // clash / subscription 的 `enabled` 是来源侧镜像值，本地只改 localDisabled：
        // 开 = 把键删掉（缺键本来就按未禁用算），关 = 写 true
        if enabled {
            object.remove("localDisabled");
        } else {
            object.insert("localDisabled".to_string(), Value::Bool(true));
        }
    } else {
        object.insert("enabled".to_string(), Value::Bool(enabled));
    }
    object.insert("updatedAt".to_string(), Value::from(logging::now_ms()));
    write_items(&items)?;
    logging::log("[Proxies]", &format!("{}代理「{name}」", if enabled { "✅ 启用" } else { "⏸️ 禁用" }));
    Ok(EnabledChange { name, enabled, source, had_port })
}

fn removable_index_with(
    items: &[Value],
    id: &str,
    snapshot: &crate::server::core::clash::ClashSnapshot,
) -> Result<usize, String> {
    let index = supported_index(items, id)?;
    if is_subscription_item(&items[index]) {
        return Err(SUBSCRIPTION_READONLY_HINT.to_string());
    }
    if is_clash(&items[index]) && !is_deletable_with(&items[index], snapshot) {
        return Err(CLASH_SYNCING_REMOVE_HINT.to_string());
    }
    Ok(index)
}

pub fn remove(id: &str) -> Result<String, String> {
    let snapshot = crate::server::core::clash::clash_snapshot_with(true);
    let _guard = mutation_lock();
    let mut items = read_items();
    let index = removable_index_with(&items, id, &snapshot)?;
    let removed = items.remove(index);
    write_items(&items)?;
    let name = text_of(&removed, "name");
    logging::log("[Proxies]", &format!("🗑️ 删除代理「{name}」"));
    Ok(name)
}

pub struct ClashSyncReport {
    pub changes: usize,
    pub error: Option<String>,
}

struct ClashSyncTarget {
    uid: String,
    name: String,
    port: Option<u16>,
    enabled: bool,
    is_mixed: bool,
}

/// 将 EasyClash 快照对账到代理池条目列表（服务端代理池与桌面端本机代理池共用）：
/// 1. 优先按 `listenerUid`（节点名）精确匹配，并记录最新 `port` —— 节点改端口时账号自动跟随；
/// 2. 未命中的非混合端口条目，再按**同 `port`**匹配已消失的旧 EasyClash 条目并原地迁移，
///    保留原 `id` / `createdAt` / `localDisabled`，仅更新 `listenerUid` / `name` / `enabled`
///    并清空过期的 `lastTest` —— 在 EasyClash 里把端口背后换成更快的节点时，绑在该端口上的账号不会断绑；
/// 3. 删除确实不再存在（或重复）的 EasyClash 条目，其余新增项插入顶部。
pub fn reconcile_clash_items(
    items: &mut Vec<Value>,
    snapshot: &crate::server::core::clash::ClashSnapshot,
    now: i64,
    new_id: impl Fn() -> String,
) -> usize {
    let mut targets = Vec::new();
    if let Some(port) = snapshot.mixed_port {
        targets.push(ClashSyncTarget {
            uid: crate::server::core::clash::CLASH_MIXED_UID.to_string(),
            name: crate::server::core::clash::CLASH_MIXED_NAME.to_string(),
            port: Some(port),
            enabled: true,
            is_mixed: true,
        });
    }
    for listener in &snapshot.listeners {
        targets.push(ClashSyncTarget {
            uid: listener.uid.clone(),
            name: listener.name.clone(),
            port: Some(listener.port),
            enabled: listener.enabled,
            is_mixed: false,
        });
    }

    let mut matched_items = std::collections::HashSet::new();
    let mut matched_targets = std::collections::HashSet::new();
    let mut changes = 0usize;

    // 第一轮：按 listenerUid 精确匹配（保留节点换端口自动跟随的既有语义，同时补齐/更新 port 快照）
    for (target_idx, target) in targets.iter().enumerate() {
        let Some(item_idx) = items.iter().enumerate().position(|(idx, item)| {
            !matched_items.contains(&idx)
                && is_clash(item)
                && item.get("listenerUid").and_then(Value::as_str) == Some(target.uid.as_str())
        }) else {
            continue;
        };
        matched_items.insert(item_idx);
        matched_targets.insert(target_idx);
        let current_enabled = !matches!(items[item_idx].get("enabled"), Some(Value::Bool(false)));
        let current_port = valid_port(items[item_idx].get("port"));
        if text_of(&items[item_idx], "name") != target.name
            || current_enabled != target.enabled
            || current_port != target.port
        {
            if let Some(object) = items[item_idx].as_object_mut() {
                object.insert("name".to_string(), json!(target.name));
                object.insert("enabled".to_string(), json!(target.enabled));
                if let Some(port) = target.port {
                    object.insert("port".to_string(), json!(port));
                } else {
                    object.remove("port");
                }
                object.insert("updatedAt".to_string(), json!(now));
            }
            changes += 1;
        }
    }

    // 第二轮：同端口原地迁移（端口未变，仅在 EasyClash 中把该端口指向了新节点）
    for (target_idx, target) in targets.iter().enumerate() {
        if matched_targets.contains(&target_idx) || target.is_mixed {
            continue;
        }
        let Some(target_port) = target.port else {
            continue;
        };
        let Some(item_idx) = items.iter().enumerate().position(|(idx, item)| {
            !matched_items.contains(&idx)
                && is_clash(item)
                && item.get("listenerUid").and_then(Value::as_str)
                    != Some(crate::server::core::clash::CLASH_MIXED_UID)
                && valid_port(item.get("port")) == Some(target_port)
        }) else {
            continue;
        };
        matched_items.insert(item_idx);
        matched_targets.insert(target_idx);
        if let Some(object) = items[item_idx].as_object_mut() {
            object.insert("listenerUid".to_string(), json!(target.uid));
            object.insert("name".to_string(), json!(target.name));
            object.insert("port".to_string(), json!(target_port));
            object.insert("enabled".to_string(), json!(target.enabled));
            object.insert("updatedAt".to_string(), json!(now));
            // 出口节点已更换，旧测速里的出口 IP / 耗时不再有效
            object.insert("lastTest".to_string(), Value::Null);
        }
        changes += 1;
    }

    // 清理未命中的旧 Clash 条目与重复项，其它来源的条目原样保留
    let before = items.len();
    let mut kept = Vec::with_capacity(items.len());
    for (idx, item) in items.drain(..).enumerate() {
        if !is_clash(&item) || matched_items.contains(&idx) {
            kept.push(item);
        }
    }
    *items = kept;
    changes += before - items.len();

    // 第三轮：仍未命中的新出口插入列表顶部
    for (target_idx, target) in targets.iter().enumerate() {
        if matched_targets.contains(&target_idx) {
            continue;
        }
        let mut entry = json!({
            "id": new_id(),
            "name": target.name,
            "source": "clash",
            "listenerUid": target.uid,
            "enabled": target.enabled,
            "createdAt": now,
            "updatedAt": now,
            "lastTest": Value::Null,
        });
        if let Some(port) = target.port {
            entry["port"] = json!(port);
        }
        items.insert(0, entry);
        changes += 1;
    }

    changes
}

pub fn sync_clash(force: bool) -> ClashSyncReport {
    let snapshot = crate::server::core::clash::clash_snapshot_with(force);
    if !snapshot.available {
        return ClashSyncReport {
            changes: 0,
            error: Some(snapshot.error.unwrap_or_else(||
                crate::server::core::clash::CLASH_UNAVAILABLE.to_string())),
        };
    }
    let _guard = mutation_lock();
    let mut items = read_items();
    let now = logging::now_ms();
    let changes = reconcile_clash_items(&mut items, &snapshot, now, new_id);
    if changes > 0 {
        if let Err(error) = write_items(&items) {
            return ClashSyncReport { changes: 0, error: Some(error) };
        }
        logging::log("[Proxies]", &format!("🔄 已同步 EasyClash 出口（{changes} 项变更）"));
    }
    ClashSyncReport { changes, error: None }
}

pub struct TestOutcome {
    pub success: bool,
    pub ip: String,
    pub duration_ms: i64,
    pub error: Option<String>,
}

pub fn record_test(id: &str, result: &TestOutcome) -> Result<(), String> {
    let _guard = mutation_lock();
    let mut items = read_items();
    let index = supported_index(&items, id)?;
    let Some(object) = items[index].as_object_mut() else {
        return Err("代理条目形状异常".to_string());
    };
    object.insert("lastTest".to_string(), json!({
        "success": result.success,
        "ip": result.ip,
        "durationMs": result.duration_ms,
        "at": logging::now_ms(),
        "error": result.error,
    }));
    write_items(&items)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::core::clash::{ClashListener, ClashSnapshot, CLASH_MIXED_UID, CLASH_UNAVAILABLE};

    fn clash_snapshot(available: bool, mixed_port: Option<u16>, listeners: Vec<ClashListener>) -> ClashSnapshot {
        ClashSnapshot {
            available,
            dir: available.then(|| "/tmp/easyclash".to_string()),
            mixed_port,
            socks_port: None,
            http_port: None,
            listeners,
            current_profile_uid: None,
            error: (!available).then(|| CLASH_UNAVAILABLE.to_string()),
        }
    }

    fn manual_item(id: &str) -> Value {
        json!({
            "id": id,
            "name": "Manual",
            "source": "manual",
            "protocol": "http",
            "host": "127.0.0.1",
            "port": 7890,
            "enabled": true,
        })
    }

    fn clash_item(id: &str, uid: &str, enabled: bool) -> Value {
        json!({
            "id": id,
            "name": format!("Clash-{uid}"),
            "source": "clash",
            "listenerUid": uid,
            "enabled": enabled,
        })
    }

    #[test]
    fn removable_index_allows_detached_clash_and_blocks_live_sync() {
        let items = vec![
            manual_item("px_manual"),
            clash_item("px_mixed", CLASH_MIXED_UID, true),
            clash_item("px_node_off", "node-off", false),
            clash_item("px_node_gone", "node-gone", true),
        ];

        let unavailable = clash_snapshot(false, None, Vec::new());
        assert_eq!(removable_index_with(&items, "px_manual", &unavailable), Ok(0));
        assert_eq!(removable_index_with(&items, "px_mixed", &unavailable), Ok(1));
        assert_eq!(removable_index_with(&items, "px_node_off", &unavailable), Ok(2));
        assert_eq!(describe_item_with(&items[1], &unavailable)["deletable"], json!(true));

        let available_no_mixed = clash_snapshot(
            true,
            None,
            vec![ClashListener {
                uid: "node-off".to_string(),
                name: "node-off".to_string(),
                proxy: "node-off".to_string(),
                port: 18001,
                profile_uid: None,
                enabled: false,
            }],
        );
        assert_eq!(removable_index_with(&items, "px_mixed", &available_no_mixed), Ok(1));
        assert_eq!(removable_index_with(&items, "px_node_gone", &available_no_mixed), Ok(3));
        assert_eq!(
            removable_index_with(&items, "px_node_off", &available_no_mixed),
            Err(CLASH_SYNCING_REMOVE_HINT.to_string())
        );
        assert_eq!(describe_item_with(&items[1], &available_no_mixed)["deletable"], json!(true));
        assert_eq!(describe_item_with(&items[2], &available_no_mixed)["deletable"], json!(false));

        let available_with_mixed = clash_snapshot(true, Some(7890), Vec::new());
        assert_eq!(
            removable_index_with(&items, "px_mixed", &available_with_mixed),
            Err(CLASH_SYNCING_REMOVE_HINT.to_string())
        );
        assert_eq!(describe_item_with(&items[1], &available_with_mixed)["deletable"], json!(false));
    }

    fn listener(name: &str, port: u16, enabled: bool) -> ClashListener {
        ClashListener {
            uid: name.to_string(),
            name: name.to_string(),
            proxy: name.to_string(),
            port,
            profile_uid: None,
            enabled,
        }
    }

    #[test]
    fn reconcile_migrates_swapped_node_on_same_port_in_place() {
        let mut items = vec![
            manual_item("px_manual"),
            json!({
                "id": "px_tw13",
                "name": "🇹🇼 台湾13",
                "source": "clash",
                "listenerUid": "🇹🇼 台湾13",
                "port": 18001,
                "enabled": true,
                "localDisabled": true,
                "createdAt": 100,
                "updatedAt": 100,
                "lastTest": { "success": true, "ip": "143.246.48.28" },
            }),
            json!({
                "id": "px_tw05",
                "name": "🇹🇼 台湾05",
                "source": "clash",
                "listenerUid": "🇹🇼 台湾05",
                "port": 18002,
                "enabled": true,
                "createdAt": 100,
                "updatedAt": 100,
                "lastTest": { "success": true, "ip": "143.246.48.20" },
            }),
        ];
        let snap = clash_snapshot(
            true,
            None,
            vec![
                listener("🇹🇼 台湾12", 18001, true),
                listener("🇹🇼 台湾05", 18002, true),
            ],
        );
        let counter = std::cell::Cell::new(0);
        let changes = reconcile_clash_items(&mut items, &snap, 200, || {
            let n = counter.get() + 1;
            counter.set(n);
            format!("px_new_{n}")
        });

        assert_eq!(changes, 1);
        assert_eq!(counter.get(), 0, "must reuse existing id instead of creating a new one");
        assert_eq!(items.len(), 3);
        let migrated = items.iter().find(|it| it["id"] == "px_tw13").unwrap();
        assert_eq!(migrated["listenerUid"], "🇹🇼 台湾12");
        assert_eq!(migrated["name"], "🇹🇼 台湾12");
        assert_eq!(migrated["port"], 18001);
        assert_eq!(migrated["createdAt"], 100);
        assert_eq!(migrated["updatedAt"], 200);
        assert_eq!(migrated["localDisabled"], true);
        assert!(migrated["lastTest"].is_null(), "stale exit IP test should be cleared");

        let untouched = items.iter().find(|it| it["id"] == "px_tw05").unwrap();
        assert_eq!(untouched["lastTest"]["ip"], "143.246.48.20");
    }

    #[test]
    fn reconcile_keeps_uid_when_node_changes_port_and_does_not_hijack_old_port() {
        let mut items = vec![json!({
            "id": "px_tw13",
            "name": "🇹🇼 台湾13",
            "source": "clash",
            "listenerUid": "🇹🇼 台湾13",
            "port": 18001,
            "enabled": true,
            "createdAt": 100,
            "updatedAt": 100,
            "lastTest": { "success": true, "ip": "143.246.48.28" },
        })];
        // 台湾13 moved from 18001 -> 18009, and 台湾12 took over 18001
        let snap = clash_snapshot(
            true,
            None,
            vec![
                listener("🇹🇼 台湾13", 18009, true),
                listener("🇹🇼 台湾12", 18001, true),
            ],
        );
        let changes = reconcile_clash_items(&mut items, &snap, 300, || "px_new".to_string());
        assert_eq!(changes, 2);
        let moved = items.iter().find(|it| it["id"] == "px_tw13").unwrap();
        assert_eq!(moved["listenerUid"], "🇹🇼 台湾13");
        assert_eq!(moved["port"], 18009);
        assert_eq!(moved["lastTest"]["ip"], "143.246.48.28");

        let created = items.iter().find(|it| it["id"] == "px_new").unwrap();
        assert_eq!(created["listenerUid"], "🇹🇼 台湾12");
        assert_eq!(created["port"], 18001);
    }

    #[test]
    fn reconcile_does_not_migrate_across_different_ports_or_mixed_port() {
        let mut items = vec![
            json!({
                "id": "px_mixed",
                "name": "EasyClash 混合端口",
                "source": "clash",
                "listenerUid": CLASH_MIXED_UID,
                "port": 7897,
                "enabled": true,
                "createdAt": 100,
                "updatedAt": 100,
                "lastTest": Value::Null,
            }),
            json!({
                "id": "px_tw13",
                "name": "🇹🇼 台湾13",
                "source": "clash",
                "listenerUid": "🇹🇼 台湾13",
                "port": 18001,
                "enabled": true,
                "createdAt": 100,
                "updatedAt": 100,
                "lastTest": Value::Null,
            }),
        ];
        // Mixed port removed, 台湾13 (18001) removed, new node on 18009 and another on 7897
        let snap = clash_snapshot(
            true,
            None,
            vec![
                listener("🇹🇼 台湾12", 18009, true),
                listener("🇹🇼 台湾08", 7897, true),
            ],
        );
        let counter = std::cell::Cell::new(0);
        let changes = reconcile_clash_items(&mut items, &snap, 400, || {
            let n = counter.get() + 1;
            counter.set(n);
            format!("px_new_{n}")
        });
        assert_eq!(changes, 4);
        assert!(items.iter().all(|it| it["id"] != "px_tw13" && it["id"] != "px_mixed"));
        assert_eq!(items.len(), 2);
    }

    #[test]
    fn reconcile_backfills_port_on_legacy_item_and_then_supports_in_place_swap() {
        // Legacy item created before `port` was stored on clash pool entries
        let mut items = vec![clash_item("px_legacy", "🇹🇼 台湾14", true)];
        let snap1 = clash_snapshot(true, Some(7897), vec![listener("🇹🇼 台湾14", 18004, true)]);
        let c1 = reconcile_clash_items(&mut items, &snap1, 500, || "px_mixed".to_string());
        assert_eq!(c1, 2); // backfilled port on px_legacy + inserted __mixed__
        let legacy = items.iter().find(|it| it["id"] == "px_legacy").unwrap();
        assert_eq!(legacy["port"], 18004);

        // Second sync with same snapshot must be a no-op
        let c2 = reconcile_clash_items(&mut items, &snap1, 600, || "px_unused".to_string());
        assert_eq!(c2, 0);

        // Now swap 18004 from 台湾14 -> 台湾08: must preserve px_legacy!
        let snap2 = clash_snapshot(true, Some(7897), vec![listener("🇹🇼 台湾08", 18004, true)]);
        let c3 = reconcile_clash_items(&mut items, &snap2, 700, || "px_unused".to_string());
        assert_eq!(c3, 1);
        let migrated = items.iter().find(|it| it["id"] == "px_legacy").unwrap();
        assert_eq!(migrated["listenerUid"], "🇹🇼 台湾08");
        assert_eq!(migrated["name"], "🇹🇼 台湾08");
        assert_eq!(migrated["port"], 18004);
    }
}

// ─── 订阅节点同步（从 3.3.0-beta.6 前的实现恢复）─────────────

pub fn prune_orphan_subscription_items(
    live_provider_ids: &std::collections::HashSet<String>,
) -> Result<usize, String> {
    let mut items = read_items();
    let before = items.len();
    items.retain(|item| {
        if !is_subscription_item(item) {
            return true;
        }
        item.get("providerId")
            .and_then(Value::as_str)
            .map(|provider_id| live_provider_ids.contains(provider_id))
            .unwrap_or(false) // 没有归属信息的坏行（手工改库）：清掉
    });
    let changes = before - items.len();
    if changes > 0 {
        write_items(&items)?;
    }
    Ok(changes)
}

/// 删除一条订阅节点的**孤儿**条目（所属订阅已不存在）。
///
/// 只服务「手动清理」这一条出路：正常路径下订阅删除 / 禁用后条目会随
/// 同步自动摘掉（见 `sync_subscription_nodes`），孤儿只出现在数据被外部
/// 工具清掉的场景（例如旧版进程误删 `subscriptions` 存储键 —— 实测踩过）：
/// 那时条目归属的订阅已经不存在，任何同步都不会再碰它，界面上需要一条
/// 手动删掉它的路。仍然拒绝 clash 条目与手动条目 —— 它们不属于订阅，
/// 不能借这个入口绕过各自的只读 / 正常写路径。
///
/// **是否孤儿由调用方（api 层）判定**：本模块不认识订阅存储（依赖方向
/// 是 subscriptions/sub_kernel → proxy_pool），只认「source == subscription」
/// 这一个形状约束。
pub fn remove_subscription_orphan(id: &str) -> Result<(Vec<Value>, String), String> {
    let mut items = read_items();
    let Some(index) = items
        .iter()
        .position(|item| item.get("id").and_then(Value::as_str) == Some(id))
    else {
        return Err(format!("代理「{id}」不存在"));
    };
    if !is_subscription_item(&items[index]) {
        return Err(if is_clash(&items[index]) {
            CLASH_READONLY_HINT.to_string()
        } else {
            "只能删除订阅节点".to_string()
        });
    }
    let removed = items.remove(index);
    write_items(&items)?;
    let name = text_of(&removed, "name");
    logging::log(
        "[Proxies]",
        &format!("🗑️ 删除订阅节点「{name}」（所属订阅已不存在，手动清理）"),
    );
    Ok((list(), name))
}

// ─── 订阅节点同步（全量镜像，内核拉到订阅后调用）─────────────

/// 一个待镜像的订阅节点（`core::sub_kernel` 在 provider 同步后构造）。
///
/// 定义在**本模块**而不是 sub_kernel：依赖方向是 sub_kernel → proxy_pool
/// （内核把节点写进来），反向会让两个模块成环 —— 订阅条目的端口存在条目
/// 自身里，本模块的解析（`resolve_item`）不需要回查内核。
pub struct SubscriptionNodeTarget {
    /// 订阅 id（与 `core::subscriptions` 条目的 id 一致；同步定位条目用它）
    pub provider_id: String,
    /// 订阅名（条目名的前半段）
    pub sub_name: String,
    /// 节点名（条目名的后半段；同时是内核配置里监听器绑定的出口名）
    pub node: String,
    /// 内核监听端口；**None = 未分配**（lazy listeners：只为账号或服务线路引用的
    /// 节点开监听器，未引用的节点仍镜像进池供浏览选择，端口为空 —— 引用后
    /// 由对账链路触发内核重启补上，见 `api::proxies::reconcile_listeners`）
    pub port: Option<u16>,
}

/// 把订阅节点集合整体镜像进池（与 `sync_clash` 同一套只读镜像语义）：
///
///   · 集合里的节点 upsert（按 `providerId + node` 定位：**已存在的沿用 id**
///     —— 账号按 id 引用池条目，重生成 id 会让引用全部悬空）；
///   · 订阅侧已消失的（或订阅被删 / 被禁用后不再出现在集合里的）镜像条目摘掉；
///   · 同一订阅内**本次清单里已不存在**的节点条目也摘掉（见下方 ③）；
///   · manual 与 clash 条目从不被碰。
///
/// 返回变更条数（「已是最新」时为 0）。注意目标集合是**全部启用订阅的全部
/// 节点**：只传一条订阅的节点时，其它订阅的条目会被当作「已消失」摘掉
/// （调用方要传全量 —— sub_kernel 的同步总是构造全量）。
///
/// `referenced_ids` 是被账号 / 服务线路引用的池条目 id：③ 的清理会跳过它们
/// （节点在订阅里没了但账号还挂着 —— 保留条目让用户看见「这条引用失效了」，
/// 比静默删掉、账号侧变成「代理不存在」更容易排查）。
pub fn sync_subscription_nodes(
    targets: &[SubscriptionNodeTarget],
    referenced_ids: &std::collections::HashSet<String>,
) -> Result<usize, String> {
    let now = logging::now_ms();
    let mut items = read_items();
    let mut changes = 0usize;

    // ① 目标集合逐条 upsert（沿用已有条目的 id / createdAt / lastTest）
    for target in targets {
        let name = if target.sub_name.is_empty() {
            target.node.clone()
        } else {
            format!("{} · {}", target.sub_name, target.node)
        };
        let existing = items.iter_mut().position(|item| {
            is_subscription_item(item)
                && item.get("providerId").and_then(Value::as_str) == Some(target.provider_id.as_str())
                && item.get("node").and_then(Value::as_str) == Some(target.node.as_str())
        });
        match existing {
            Some(index) => {
                let current_port = items[index].get("port").and_then(Value::as_u64).map(|v| v as u16);
                let port_changed = current_port != target.port;
                let name_changed = text_of(&items[index], "name") != name;
                if port_changed || name_changed {
                    if let Some(object) = items[index].as_object_mut() {
                        object.insert("name".to_string(), Value::String(name));
                        // None = 未分配端口（lazy listeners）：写 null 而不是删键，
                        // 前端按 null 显示「未分配」
                        object.insert(
                            "port".to_string(),
                            target.port.map(|port| Value::from(port)).unwrap_or(Value::Null),
                        );
                        object.insert("updatedAt".to_string(), Value::from(now));
                    }
                    changes += 1;
                }
            }
            None => {
                items.insert(
                    0,
                    json!({
                        "id": new_id(),
                        "name": name,
                        "source": "subscription",
                        "providerId": target.provider_id,
                        "node": target.node,
                        "enabled": true,
                        // None = 未分配（lazy listeners，见 SubscriptionNodeTarget.port）
                        "port": target.port.map(|port| Value::from(port)).unwrap_or(Value::Null),
                        "createdAt": now,
                        "updatedAt": now,
                        "lastTest": Value::Null,
                    }),
                );
                changes += 1;
            }
        }
    }

    // ② 目标集合之外（且 providerId 不在集合里）的订阅镜像条目摘掉。
    //
    // 判据刻意按 **providerId** 而不是节点名：节点名随订阅内容变化（机场
    // 改名很常见），按名判定会把改名后的节点删了重加（id 变了，账号引用
    // 悬空）。providerId 不在本次集合 = 该订阅被删 / 被禁用 / 已无节点，
    // 它名下的全部条目才真正该走。
    //
    // ③ 同一订阅内、本次清单里已经没有的节点条目摘掉 —— 这一段正是「按名
    // 判定会误删改名节点」的代价兑现处：不改名就没事，一旦改名旧条目就永远
    // 等不到同名节点来更新它，从此挂在池里（实测「魔戒」订阅的
    // `剩余流量：X GB` 每更新一次沉淀一条，攒了 7 条）。判据取交集而非并集：
    // 只有「providerId 还活着」时才进 ③，providerId 整个消失的走 ②。
    let live_providers: std::collections::HashSet<&str> = targets
        .iter()
        .map(|target| target.provider_id.as_str())
        .collect();
    // 本次清单里的 (providerId, node) 全集：③ 用它判断某条目是否还该存在
    let live_nodes: std::collections::HashSet<(&str, &str)> = targets
        .iter()
        .map(|target| (target.provider_id.as_str(), target.node.as_str()))
        .collect();
    let before = items.len();
    items.retain(|item| {
        if !is_subscription_item(item) {
            return true;
        }
        let Some(provider_id) = item.get("providerId").and_then(Value::as_str) else {
            return false; // 没有引用信息的坏行（手工改库），清掉
        };
        if !live_providers.contains(provider_id) {
            return false; // ②：订阅整个没了
        }
        // ③：订阅还在，但这个节点在最新清单里已经不存在
        let Some(node) = item.get("node").and_then(Value::as_str) else {
            return false; // 缺节点名的坏行，与上面同理
        };
        if live_nodes.contains(&(provider_id, node)) {
            return true;
        }
        // 账号还挂着这条引用：留着，让用户看到「引用失效」而不是让它凭空消失
        let referenced = item
            .get("id")
            .and_then(Value::as_str)
            .map(|id| referenced_ids.contains(id))
            .unwrap_or(false);
        referenced
    });
    changes += before - items.len();

    if changes > 0 {
        write_items(&items)?;
    }
    Ok(changes)
}

/// 把**全部订阅镜像条目**的端口清空（删内核时调用，见
/// `sub_kernel` worker 的 Remove 分支）。
///
/// ── 为什么清端口而不是把条目摘掉 ────────────────────────────
/// `sync_subscription_nodes(&[])` 会把订阅镜像整批摘掉，但重装内核后重新镜像
/// 出来的是**新 id**（`new_id()`），账号里存的旧 id 就永久悬空了 —— 用户只是
/// 删了个内核，回头再装上却发现所有引用订阅节点的账号都解析不出来，得逐个重配。
/// 端口置空的语义反而更准：节点还在（订阅还在），只是**这一轮没有监听器**，
/// 与 lazy listeners 的「未分配端口」是同一个状态；重装内核后同步按
/// `providerId + node` 命中同一条，端口原位写回，账号引用自然复活。
///
/// 保留 `lastTest`（历史读数，重启换端口后同样会留存）。返回变更条数。
pub fn unprovision_subscription_nodes() -> Result<usize, String> {
    let now = logging::now_ms();
    let mut items = read_items();
    let mut changes = 0usize;
    for item in items.iter_mut() {
        if !is_subscription_item(item) || valid_port(item.get("port")).is_none() {
            continue;
        }
        let Some(object) = item.as_object_mut() else { continue };
        object.insert("port".to_string(), Value::Null);
        object.insert("updatedAt".to_string(), Value::from(now));
        changes += 1;
    }
    if changes > 0 {
        write_items(&items)?;
    }
    Ok(changes)
}

/// 被引用的订阅节点键集合（`<订阅id>::<节点名>`，与内核端口注册表的键同一形态）。
///
/// `pool_ids` 是账号与服务线路的池引用合集（`usage::referenced_pool_ids`）。id 不在池里
/// 的引用（条目已被删）查不出节点、自然跳过 —— 那类引用解析时本来就会报「不存在」。
/// 内核的 `allocate_listeners` 用它决定「哪些节点开监听器」（lazy listeners）。
///
/// **本页禁用中的条目不算**（`is_enabled`）：账号虽然还引用着它，但引用解析已经
/// 按「已禁用」失败并回退直连了（见 `resolve_reference`）—— 再给它开着监听端口
/// 就是为一条没人用的节点白占端口，也与用户在启用列上按下的那一下自相矛盾。
pub fn subscription_node_keys(pool_ids: &std::collections::HashSet<&str>) -> std::collections::HashSet<String> {
    read_items()
        .iter()
        .filter(|item| is_subscription_item(item) && is_enabled(item))
        .filter(|item| {
            item.get("id")
                .and_then(Value::as_str)
                .map(|id| pool_ids.contains(id))
                .unwrap_or(false)
        })
        .filter_map(|item| {
            let provider_id = item.get("providerId").and_then(Value::as_str)?;
            let node = item.get("node").and_then(Value::as_str)?;
            Some(format!("{provider_id}::{node}"))
        })
        .collect()
}

/// 内核该给哪些节点开监听器：**账号或服务线路引用中的条目**（禁用中的不算）。
///
/// 内核侧（`runtime::listener_node_keys`）与对账判定
/// （`api::proxies::reconcile_listeners`）都从这一处取，必须同一口径
/// —— 口径不一致就会出现「判定说没有缺口、内核却不建」这类谁也解释不清的
/// 状态。测试不在此列（测试走统一测试口，不需要端口，见模块头）。
pub fn listener_node_keys(pool_ids: &std::collections::HashSet<&str>) -> std::collections::HashSet<String> {
    subscription_node_keys(pool_ids)
}

/// 测试目标（`api::proxies::pool_test` 读它）：条目的展示名与订阅节点的定位
/// 信息（manual / clash 条目的 `provider_id` / `node` 为空串 —— 它们不走内核）。
pub struct TestTarget {
    /// 条目展示名（测试结果与日志里标「测的是谁」）
    pub name: String,
    /// manual | clash | subscription
    pub source: String,
    /// 订阅 id（订阅节点定位内核里的节点用）
    pub provider_id: String,
    /// 节点名（同上）
    pub node: String,
}

/// 找一条池条目作为测试目标（不存在报错）。
pub fn test_target(id: &str) -> Result<TestTarget, String> {
    let item = find_raw(id)?;
    Ok(TestTarget {
        name: display_name(&item, id),
        source: text_of(&item, "source"),
        provider_id: text_of(&item, "providerId"),
        node: text_of(&item, "node"),
    })
}

/// 这条订阅条目现在**需要监听器却没有端口**吗（启用后要不要补建的判据）。
///
/// 判据与 `listener_node_keys` 完全同口径（账号或服务线路引用，禁用中的不算），
/// 只是限定到一条：订阅条目已启用、端口还空着，并且在 `referenced` 引用合集里。
///
/// 与内核侧同口径是硬要求：口径不一致就会出现「判定说没有缺口、内核却不建」
/// 这类谁也解释不清的状态（补建那条链的注释里也写着同一句话）。
pub fn needs_listener(id: &str, referenced: &std::collections::HashSet<&str>) -> bool {
    let Ok(item) = find_raw(id) else {
        return false;
    };
    if !is_subscription_item(&item) || !is_enabled(&item) {
        return false;
    }
    if valid_port(item.get("port")).is_some() {
        return false;
    }
    referenced.contains(id)
}

/// 列出池里订阅节点的**端口状态**（`{providerId, node, port}`，`port` 为
/// null 表示未分配）。
///
/// 对账链路（`api::proxies::reconcile_listeners`）的读入口：拿它和「该开
/// 监听器的节点集合」（`listener_node_keys`）比对 —— 该开却没端口的要补建，
/// 端口还挂着却不该开的要回收。`provider_nodes`（provider 缓存）里没有的
/// 节点跳过 —— 订阅还没拉到内容时谈不上补建。
pub fn subscription_entries_with_ports() -> Vec<(String, String, Option<u16>)> {
    read_items()
        .iter()
        .filter(|item| is_subscription_item(item))
        .filter_map(|item| {
            let provider_id = item.get("providerId").and_then(Value::as_str)?.to_string();
            let node = item.get("node").and_then(Value::as_str)?.to_string();
            let port = item.get("port").and_then(Value::as_u64).map(|v| v as u16);
            Some((provider_id, node, port))
        })
        .collect()
}
