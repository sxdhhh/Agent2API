//! 应用更新与强制更新读取官网同步的官方 app.json，沿用已确认的策略缓存。

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::server::core::task_state;
use super::version::{compare_versions, DEFAULT_REPO};

const TRUSTED_KEY: &str = "updateWebsiteTrustedApp";

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ForceRule {
    pub minimum_version: Option<String>,
    pub target_version: Option<String>,
    pub message: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct ForceUpdate {
    pub stable: ForceRule,
    pub beta: ForceRule,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AppIndex {
    pub repo: String,
    pub force_update: ForceUpdate,
}

impl Default for AppIndex {
    fn default() -> Self { Self { repo: DEFAULT_REPO.to_string(), force_update: ForceUpdate::default() } }
}

impl AppIndex {
    pub fn required(&self, current: &str) -> Option<Value> {
        let rule = if super::is_prerelease_version(current) { &self.force_update.beta } else { &self.force_update.stable };
        let minimum = rule.minimum_version.as_deref()?.trim();
        if compare_versions(current, minimum) != Some(-1) { return None; }
        let target = rule.target_version.as_deref().filter(|value| !value.trim().is_empty()).unwrap_or(minimum).trim();
        if compare_versions(target, minimum).is_none_or(|order| order < 0) { return None; }
        Some(json!({ "required": true, "minimumVersion": minimum, "targetVersion": target,
            "message": if rule.message.trim().is_empty() { "当前版本已停止提供模型服务，请先完成更新。" } else { rule.message.trim() },
            "source": format!(
                "https://github.com/{}/releases",
                super::version::DEFAULT_REPO,
            ),
        }))
    }
}

pub fn cached() -> AppIndex {
    // 缓存里可能是上游的仓库名（旧版本写进去的）—— 那不是我们的发布仓库，
    // 一律回落默认，避免升级后还按上游仓库查更新
    let parsed: AppIndex = task_state::read(TRUSTED_KEY)
        .ok()
        .and_then(|state| state.value)
        .and_then(|value| serde_json::from_value::<AppIndex>(value).ok())
        .unwrap_or_default();
    if parsed.repo == super::version::DEFAULT_REPO {
        parsed
    } else {
        AppIndex::default()
    }
}

/// 读本 fork 的发布策略。
///
/// 上游那套是「官网 CDN 的 app.json + 官网 update API」——本 fork 不再有那个
/// 官网，所以强制更新策略直接压在 GitHub Release 的正文里：
/// 带 ```` ```app-index ```` 标记的 JSON 代码块（见 `parse_release_policy`）。
/// 读不到就回落默认（不强更、仓库 = 本 fork），不影响正常版本检查。
pub async fn resolve() -> AppIndex {
    let previous = cached();
    let url = format!(
        "{}/repos/{}/releases/latest",
        super::version::GITHUB_API_BASE,
        super::version::DEFAULT_REPO,
    );
    let response = match super::website::fetch_json(&url, 15_000).await {
        Ok(response) if response.status.is_success() => response,
        _ => return previous,
    };
    let Some(index) = parse_release_policy(&response.value) else { return previous; };
    let _ = task_state::store_value(TRUSTED_KEY, json!(index));
    index
}

/// 从 Release 正文里取 ```` ```app-index ```` 代码块（可选，没有就返回 None）。
///
/// 仓库自己的发布流水线可以把强制更新策略写在这个块里；没有这个块是常态 ——
/// 发布策略不写进正文时用默认（不强更 + 本 fork 仓库）。
fn parse_release_policy(release: &Value) -> Option<AppIndex> {
    let body = release.get("body").and_then(Value::as_str)?;
    let start = body.find("```app-index")?;
    let rest = &body[start + "```app-index".len()..];
    let end = rest.find("```")?;
    let value: Value = serde_json::from_str(rest[..end].trim()).ok()?;
    let app = value.get("app")?;
    parse(&json!({ "schema": value.get("schema").cloned().unwrap_or(json!(1)), "app": app }))
}

fn parse(value: &Value) -> Option<AppIndex> {
    if value.get("schema").and_then(Value::as_u64) != Some(1) { return None; }
    let index: AppIndex = serde_json::from_value(value.get("app")?.clone()).ok()?;
    if !is_repo_slug(&index.repo) { return None; }
    for rule in [&index.force_update.stable, &index.force_update.beta] {
        if rule.message.chars().count() > 2000 { return None; }
        if let Some(minimum) = rule.minimum_version.as_deref().filter(|value| !value.is_empty()) {
            if compare_versions(minimum, minimum).is_none() { return None; }
            if let Some(target) = rule.target_version.as_deref().filter(|value| !value.is_empty()) {
                if compare_versions(target, minimum).is_none_or(|order| order < 0) { return None; }
            }
        }
    }
    Some(index)
}

fn is_repo_slug(value: &str) -> bool {
    let mut parts = value.split('/');
    let (Some(owner), Some(repo), None) = (parts.next(), parts.next(), parts.next()) else { return false; };
    [owner, repo].iter().all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')))
}
