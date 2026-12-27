use std::time::Duration;

use serde_json::Value;

use crate::server::core::egress;

use super::{client, UpdateError};

/// 官网源（上游）。插件市场 / 社区目录等仍从这里取。
pub const ORIGIN: &str = "https://agent2api.dev";
pub const API_BASE: &str = "https://agent2api.dev/api/updates";
/// ── 本 fork 的软件更新来源（GitHub 自己的仓库）─────────────────────
/// 网关自身的更新走 `sxdhhh/Agent2API` 的 Release（见 `update::version::DEFAULT_REPO`），
/// 由仓库自己的 CI 构建发布。这里补上「可信来源」判定，让
/// `trusted_url` / `api_url` / `download_url` / `parse_installer_url` 认得 GitHub 的
/// Release API 与资产地址。
///
/// **只放行本 fork 仓库**，不是整个 github.com —— 更新链路仍只认自己那一份发布，
/// 不会被清单里一个外链带走去下任意第三方文件。
pub const GITHUB_REPO: &str = "sxdhhh/Agent2API";
/// Release 资产的下载域（GitHub 302 之后的落点域）
pub const GITHUB_DOWNLOAD_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// 本 fork 自己仓库的 Release **资产**下载地址：
/// `https://github.com/sxdhhh/Agent2API/releases/download/<tag>/<name>`
pub fn is_own_release_asset(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        url.host_str() == Some("github.com")
            && url.path().starts_with(&format!("/{GITHUB_REPO}/releases/download/"))
            && url.username().is_empty()
            && url.password().is_none()
    })
}

/// 本 fork 自己仓库的 GitHub Release **API**
/// （`https://api.github.com/repos/sxdhhh/Agent2API/releases/...`）
pub fn is_own_release_api(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        url.host_str() == Some("api.github.com")
            && url.path().starts_with(&format!("/repos/{GITHUB_REPO}/releases"))
            && url.username().is_empty()
            && url.password().is_none()
    })
}

/// GitHub 302 之后落到 CDN 域的临时签名链（`objects.githubusercontent.com` /
/// `release-assets.githubusercontent.com`）。这两个域没有可校验的路径结构，
/// 只按「域名 + 无凭据 + 无 fragment + 本来就是从我们自己资产地址跳来的」放行 ——
/// 调用点（`request`）只在本轮跳转的**上一跳是我们自己的资产地址**时才接受它们。
fn is_github_asset_cdn(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        let host = url.host_str().unwrap_or("");
        host != "github.com"
            && GITHUB_DOWNLOAD_HOSTS.contains(&host)
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
    })
}
pub const PLUGIN_BASE: &str = "https://agent2api.dev/api/plugins";
pub const CDN_ORIGIN: &str = "https://cdn.agent2api.dev";
pub const CDN_FEEDS_BASE: &str = "https://cdn.agent2api.dev/agent2api/feeds";
pub const CDN_APP_INDEX_URL: &str = "https://cdn.agent2api.dev/agent2api/feeds/updates/app.json";
pub const CDN_RELEASES_URL: &str = "https://cdn.agent2api.dev/agent2api/feeds/updates/releases.json";
pub const CDN_PLUGIN_CATALOG_URL: &str = "https://cdn.agent2api.dev/agent2api/feeds/plugins/catalog.json";
pub const CDN_COMMUNITY_WASM_CATALOG_URL: &str = "https://cdn.agent2api.dev/agent2api/feeds/plugins/community-wasm.json";
pub const API_COMMUNITY_WASM_CATALOG_URL: &str = "https://agent2api.dev/api/plugins/community-wasm/catalog";
pub const CDN_COMMUNITY_PLUGINS_CATALOG_URL: &str = "https://cdn.agent2api.dev/agent2api/feeds/plugins/community-plugins.json";
pub const API_COMMUNITY_PLUGINS_CATALOG_URL: &str = "https://agent2api.dev/api/plugins/community-plugins/catalog";
pub const CDN_COMMUNITY_CATALOG_URL: &str = "https://cdn.agent2api.dev/agent2api/feeds/community/catalog.json";
pub const CDN_COMMUNITY_DISTRIBUTION_URL: &str = "https://cdn.agent2api.dev/agent2api/feeds/community/distribution.json";
pub const CDN_COMMUNITY_REGISTRY_URL: &str = "https://cdn.agent2api.dev/agent2api/feeds/community/registry.json";
pub const CDN_UPSTREAM_VERSIONS_URL: &str = "https://cdn.agent2api.dev/agent2api/feeds/providers/upstream-versions.json";
pub const API_UPSTREAM_VERSIONS_URL: &str = "https://agent2api.dev/api/providers/upstream-versions";
pub const CDN_MODELS_METADATA_URL: &str = "https://cdn.agent2api.dev/agent2api/feeds/providers/models-metadata.json";
pub const API_MODELS_METADATA_URL: &str = "https://agent2api.dev/api/providers/models-metadata";
pub const CDN_MODELS_CATALOG_URL: &str = "https://cdn.agent2api.dev/agent2api/feeds/providers/models-catalog.json";
pub const API_MODELS_CATALOG_URL: &str = "https://agent2api.dev/api/providers/models-catalog";

pub struct JsonResponse {
    pub value: Value,
    pub status: reqwest::StatusCode,
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn decoded_segments(url: &url::Url) -> Option<Vec<String>> {
    url.path_segments().map(|segments| {
        segments
            .map(|part| percent_decode_segment(part))
            .collect::<Option<Vec<_>>>()
    })?
}

fn percent_decode_segment(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'%' {
            let hi = (*bytes.get(idx + 1)? as char).to_digit(16)?;
            let lo = (*bytes.get(idx + 2)? as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
            idx += 3;
        } else {
            out.push(bytes[idx]);
            idx += 1;
        }
    }
    String::from_utf8(out).ok()
}

pub fn trusted_url(value: &str) -> bool {
    // 本 fork 自己的 GitHub Release 资产地址与 Release API 算可信来源；
    // GitHub 的签名 CDN 域只在 `request` 的「从自己的资产地址跳过去」那一跳放行，
    // 不在这里进入全局白名单（否则任何路径的 objects.githubusercontent.com 都算可信）。
    if is_own_release_asset(value) || is_own_release_api(value) {
        return true;
    }
    url::Url::parse(value).is_ok_and(|url| {
        let origin = url.origin().ascii_serialization();
        let allowed_origin = origin == ORIGIN
            || (origin == CDN_ORIGIN && (url.path().starts_with("/agent2api/") || url.path().starts_with("/advertisements/")));
        allowed_origin
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
    })
}

pub fn api_url(value: &str) -> bool {
    if is_own_release_api(value) {
        return true;
    }
    trusted_url(value) && url::Url::parse(value).is_ok_and(|url| {
        let origin = url.origin().ascii_serialization();
        if origin == ORIGIN {
            url.path().starts_with("/api/updates/")
                || url.path().starts_with("/api/plugins/")
                || url.path().starts_with("/api/providers/")
        } else if origin == CDN_ORIGIN {
            url.path().starts_with("/agent2api/feeds/") && url.query().is_none()
        } else {
            false
        }
    })
}

pub fn download_url(value: &str) -> bool {
    if is_own_release_asset(value) {
        return true;
    }
    trusted_url(value) && url::Url::parse(value).is_ok_and(|url| {
        let origin = url.origin().ascii_serialization();
        let valid_path = if origin == ORIGIN {
            url.path().starts_with("/downloads/")
        } else if origin == CDN_ORIGIN {
            url.path().starts_with("/agent2api/installers/") || url.path().starts_with("/agent2api/plugins/")
        } else {
            false
        };
        valid_path && url.query().is_none()
    })
}

pub fn plugin_download_url(value: &str) -> bool {
    trusted_url(value) && url::Url::parse(value).is_ok_and(|url| {
        let origin = url.origin().ascii_serialization();
        let valid_path = (origin == ORIGIN && url.path().starts_with("/downloads/plugins/"))
            || (origin == CDN_ORIGIN && url.path().starts_with("/agent2api/plugins/"));
        valid_path && url.query().is_none()
    })
}

pub fn community_wasm_download_url(value: &str) -> bool {
    trusted_url(value) && url::Url::parse(value).is_ok_and(|url| {
        url.origin().ascii_serialization() == ORIGIN
            && url.path() == "/api/plugins/community-wasm/download"
    })
}

pub fn community_plugins_download_url(value: &str) -> bool {
    trusted_url(value) && url::Url::parse(value).is_ok_and(|url| {
        url.origin().ascii_serialization() == ORIGIN
            && matches!(
                url.path(),
                "/api/plugins/community-plugins/download" | "/api/plugins/community-wasm/download"
            )
    })
}

pub fn release_page(value: &str) -> String {
    if url::Url::parse(value).is_ok_and(|url| {
        url.origin().ascii_serialization() == ORIGIN && url.username().is_empty() && url.password().is_none() && url.fragment().is_none()
    }) {
        return value.to_string();
    }
    // 自己仓库的 Release 页面（`https://github.com/sxdhhh/Agent2API/releases/**`）
    if url::Url::parse(value).is_ok_and(|url| {
        url.host_str() == Some("github.com")
            && url.path().starts_with(&format!("/{GITHUB_REPO}/releases"))
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
    }) {
        return value.to_string();
    }
    format!("{ORIGIN}/downloads")
}

pub fn plugin_url(value: &str, id: &str, tag: &str, name: &str) -> bool {
    if !download_url(value) || id.is_empty() || name.is_empty() { return false; }
    let Ok(url) = url::Url::parse(value) else { return false; };
    if url.origin().ascii_serialization() == CDN_ORIGIN {
        let Some(parts) = decoded_segments(&url) else { return false; };
        return matches!(
            parts.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
            ["agent2api", "plugins", pid, ptag, hash, pname]
                if *pid == id && *ptag == tag && is_sha256_hex(hash) && *pname == name
        );
    }
    let component = |text: &str| url::form_urlencoded::byte_serialize(text.as_bytes()).collect::<String>();
    url.path() == format!("/downloads/plugins/{}/{}/{}", component(id), component(tag), component(name))
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct InstallerTarget {
    pub repository: String,
    pub tag: String,
    pub name: String,
    pub cdn_sha256: Option<String>,
}

fn valid_repo_part(part: &str) -> bool {
    !part.is_empty()
        && part != "."
        && part != ".."
        && part.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

fn valid_path_component(part: &str) -> bool {
    !part.is_empty() && part != "." && part != ".." && !part.contains('/') && !part.contains('\\')
}

pub fn parse_installer_url(value: &str) -> Option<InstallerTarget> {
    if !download_url(value) {
        return None;
    }
    let url = url::Url::parse(value).ok()?;
    // 自己仓库的 GitHub Release 资产：
    // `https://github.com/<repo>/releases/download/<tag>/<name>`。仓就是本 fork，
    // tag / name 从 path 里取；`cdn_sha256` 为空 —— 摘要来自 GitHub Release API
    // 的 `assets[].digest`，不在路径哈希里。
    if url.host_str() == Some("github.com") {
        let parts: Vec<String> = decoded_segments(&url)?;
        let view: Vec<&str> = parts.iter().map(String::as_str).collect();
        return match view.as_slice() {
            [owner, repo, "releases", "download", ptag, pname] => {
                if format!("{owner}/{repo}") != GITHUB_REPO {
                    return None;
                }
                if !valid_path_component(ptag) || !valid_path_component(pname) {
                    return None;
                }
                Some(InstallerTarget {
                    repository: GITHUB_REPO.to_string(),
                    tag: (*ptag).to_string(),
                    name: (*pname).to_string(),
                    cdn_sha256: None,
                })
            }
            _ => None,
        };
    }
    let origin = url.origin().ascii_serialization();
    let parts = decoded_segments(&url)?;
    let (owner, repo, tag, name, cdn_sha256) = if origin == CDN_ORIGIN {
        match parts.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
            ["agent2api", "installers", owner, repo, ptag, hash, pname] if is_sha256_hex(hash) => {
                (*owner, *repo, *ptag, *pname, Some(hash.to_ascii_lowercase()))
            }
            _ => return None,
        }
    } else if origin == ORIGIN {
        match parts.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
            ["downloads", owner, repo, ptag, pname] => (*owner, *repo, *ptag, *pname, None),
            _ => return None,
        }
    } else {
        return None;
    };
    if !valid_repo_part(owner) || !valid_repo_part(repo)
        || !valid_path_component(tag) || !valid_path_component(name)
    {
        return None;
    }
    Some(InstallerTarget {
        repository: format!("{owner}/{repo}"),
        tag: tag.to_string(),
        name: name.to_string(),
        cdn_sha256,
    })
}

pub fn release_tag_api_url(repository: &str, tag: &str) -> String {
    let encoded_tag: String = url::form_urlencoded::byte_serialize(tag.as_bytes()).collect();
    // 软件更新的 Release 查询走 GitHub API（上游那套 `API_BASE/repos/...` 是上游
    // 自己的转发入口，本 fork 的发布不在那里）。
    format!(
        "{}/repos/{repository}/releases/tags/{encoded_tag}",
        super::version::GITHUB_API_BASE
    )
}

pub fn installer_url(value: &str, repository: &str, tag: &str, name: &str) -> bool {
    parse_installer_url(value).is_some_and(|target| {
        target.repository == repository && target.tag == tag && target.name == name
    })
}

/// 每次跳转均检查官网与资源类型，避免由可信入口跳到外部下载站。
pub async fn request(
    value: &str,
    headers: &[(String, String)],
    timeout_ms: Option<u64>,
) -> Result<reqwest::Response, UpdateError> {
    if !trusted_url(value) { return Err(UpdateError::new("更新只允许访问 Agent2API 官网")); }
    let download = download_url(value);
    let valid: fn(&str) -> bool = if api_url(value) { api_url }
        else if plugin_download_url(value) { plugin_download_url }
        else if download_url(value) { download_url }
        else { trusted_url };
    let mut last_error = "无法连接官网更新服务".to_string();
    for (_, target) in client::resolve_egress_candidates().map_err(UpdateError::new)? {
        let http = egress::resolved_client(target.proxy(), target.system_proxy(), "", &[]).map_err(UpdateError::new)?;
        let attempt = async {
            let mut target = url::Url::parse(value).map_err(|_| UpdateError::new("官网更新地址无效"))?;
            for _ in 0..10 {
                let mut builder = http.get(target.clone())
                    .header(reqwest::header::USER_AGENT, super::USER_AGENT);
                if download { builder = builder.header(reqwest::header::ACCEPT_ENCODING, "identity"); }
                if let Some(ms) = timeout_ms { builder = builder.timeout(Duration::from_millis(ms)); }
                for (name, value) in headers {
                    if !name.eq_ignore_ascii_case("authorization") {
                        builder = builder.header(name.as_str(), value.as_str());
                    }
                }
                let response = tokio::time::timeout(Duration::from_secs(12), builder.send()).await
                    .map_err(|_| UpdateError::new("连接官网更新服务超时"))?
                    .map_err(|error| UpdateError::new(format!("无法连接官网更新服务：{}", egress::describe_error_detail(&error))))?;
                if !response.status().is_redirection() { return Ok(response); }
                let location = response.headers().get(reqwest::header::LOCATION).and_then(|value| value.to_str().ok())
                    .ok_or_else(|| UpdateError::new("官网更新跳转缺少地址"))?;
                let next = target.join(location).map_err(|_| UpdateError::new("官网更新跳转地址无效"))?;
                // 从「自己仓库的资产地址」跳到 GitHub 的签名 CDN 域是 GitHub 的正常行为；
                // 其它跳转仍按原来的白名单校验（不放宽成任意域名）。
                let from_own_asset = is_own_release_asset(target.as_str());
                if !valid(next.as_str())
                    && !(from_own_asset && is_github_asset_cdn(next.as_str()))
                {
                    return Err(UpdateError::new("官网更新请求跳转到未允许的地址"));
                }
                target = next;
            }
            Err(UpdateError::new("官网更新跳转次数过多"))
        };
        let result = tokio::time::timeout(Duration::from_millis(timeout_ms.unwrap_or(120_000)), attempt).await
            .unwrap_or_else(|_| Err(UpdateError::new("连接官网更新服务超时")));
        match result {
            Ok(response) if !response.status().is_server_error() => return Ok(response),
            Ok(response) => last_error = format!("官网更新服务返回 HTTP {}", response.status().as_u16()),
            Err(error) => last_error = error.message,
        }
    }
    Err(UpdateError::new(last_error))
}

pub async fn fetch_bytes(value: &str, limit: usize) -> Result<Vec<u8>, UpdateError> {
    if !trusted_url(value) || !url::Url::parse(value).is_ok_and(|url| {
        let origin = url.origin().ascii_serialization();
        if origin == ORIGIN {
            url.path().starts_with("/plugin-assets/") || url.path().starts_with("/api/media/")
        } else if origin == CDN_ORIGIN {
            (url.path().starts_with("/advertisements/") || url.path().starts_with("/agent2api/community-icons/"))
                && url.query().is_none()
        } else {
            false
        }
    }) { return Err(UpdateError::new("官网插件图标地址无效")); }
    let response = request(value, &[], Some(8_000)).await?;
    if !response.status().is_success() { return Err(UpdateError::new("官网插件图标不可用")); }
    read_bytes(response, limit, 8_000).await
}

async fn read_bytes(mut response: reqwest::Response, limit: usize, timeout_ms: u64) -> Result<Vec<u8>, UpdateError> {
    tokio::time::timeout(Duration::from_millis(timeout_ms), async {
        if response.content_length().is_some_and(|size| size > limit as u64) {
            return Err(UpdateError::new("官网更新信息过大"));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| UpdateError::new("读取官网更新信息失败"))? {
            if bytes.len().saturating_add(chunk.len()) > limit { return Err(UpdateError::new("官网更新信息过大")); }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }).await.map_err(|_| UpdateError::new("读取官网更新信息超时"))?
}

pub async fn fetch_json_limit(value: &str, timeout_ms: u64, limit: usize) -> Result<JsonResponse, UpdateError> {
    if !api_url(value) { return Err(UpdateError::new("官网更新地址无效")); }
    let headers = vec![("Accept".to_string(), "application/json".to_string())];
    let response = request(value, &headers, Some(timeout_ms)).await?;
    let status = response.status();
    if !status.is_success() { return Ok(JsonResponse { status, value: Value::Null }); }
    if !response.headers().get(reqwest::header::CONTENT_TYPE).and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/json")) {
        return Err(UpdateError::new("官网更新信息不是 JSON"));
    }
    let bytes = read_bytes(response, limit, timeout_ms).await?;
    let value = serde_json::from_slice(&bytes).map_err(|_| UpdateError::new("官网更新信息格式无效"))?;
    Ok(JsonResponse { value, status })
}

pub async fn fetch_json(value: &str, timeout_ms: u64) -> Result<JsonResponse, UpdateError> {
    fetch_json_limit(value, timeout_ms, 4 * 1024 * 1024).await
}

pub async fn fetch_json_with_fallback(
    primary_cdn_url: &str,
    fallback_api_url: &str,
    timeout_ms: u64,
) -> Result<JsonResponse, UpdateError> {
    if let Ok(response) = fetch_json(primary_cdn_url, timeout_ms).await {
        if response.status.is_success() {
            return Ok(response);
        }
    }
    fetch_json(fallback_api_url, timeout_ms).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_download_url_matches_official_and_cdn_plugin_paths_only() {
        assert!(plugin_download_url(
            "https://cdn.agent2api.dev/agent2api/plugins/agent2api-task-newapi-login-checkin/task-newapi-login-checkin-v1.0.0-beta.1/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef/agent2api-task-newapi-login-checkin-1.0.0-beta.1-task-script.zip"
        ));
        assert!(plugin_download_url(
            "https://agent2api.dev/downloads/plugins/agent2api-task-newapi-login-checkin/task-newapi-login-checkin-v1.0.0-beta.1/agent2api-task-newapi-login-checkin-1.0.0-beta.1-task-script.zip"
        ));
        assert!(!plugin_download_url(
            "https://cdn.agent2api.dev/agent2api/installers/aimod-cc/Agent2API/v3.6.0/abc/app.dmg"
        ));
        assert!(!plugin_download_url(
            "https://agent2api.dev/plugin-assets/demo.png"
        ));
        assert!(!plugin_download_url(
            "https://cdn.agent2api.dev/advertisements/banner.png"
        ));
        assert!(!plugin_download_url(
            "https://agent2api.dev/downloads/plugins/demo/v1/demo.zip?foo=1"
        ));
        assert!(!plugin_download_url(
            "https://example.com/downloads/plugins/demo/v1/demo.zip"
        ));
    }

    #[test]
    fn parse_installer_url_supports_cdn_and_website_downloads_uniformly() {
        let hash = "b3992422bdf545d629f9cb43ea943b605f87eb12e0185375de946ec58bf5d26f";
        let cdn = format!(
            "https://cdn.agent2api.dev/agent2api/installers/Agent2Builder/agent2api-releases/v3.6.10/{hash}/Agent2API_3.6.10_x64-setup.exe"
        );
        let site = "https://agent2api.dev/downloads/Agent2Builder/agent2api-releases/v3.6.10/Agent2API_3.6.10_x64-setup.exe";

        let cdn_target = parse_installer_url(&cdn).expect("cdn url should parse");
        assert_eq!(cdn_target.repository, "Agent2Builder/agent2api-releases");
        assert_eq!(cdn_target.tag, "v3.6.10");
        assert_eq!(cdn_target.name, "Agent2API_3.6.10_x64-setup.exe");
        assert_eq!(cdn_target.cdn_sha256.as_deref(), Some(hash));

        let site_target = parse_installer_url(site).expect("website download url should parse");
        assert_eq!(site_target.repository, cdn_target.repository);
        assert_eq!(site_target.tag, cdn_target.tag);
        assert_eq!(site_target.name, cdn_target.name);
        assert_eq!(site_target.cdn_sha256, None);

        assert!(installer_url(
            "https://agent2api.dev/downloads/Agent2Builder/agent2api-releases/v3.6.10%2Bbuild1/Agent2API_3.6.10_x64-setup.exe",
            "Agent2Builder/agent2api-releases",
            "v3.6.10+build1",
            "Agent2API_3.6.10_x64-setup.exe",
        ));
        assert!(parse_installer_url(
            "https://agent2api.dev/downloads/Agent2Builder/agent2api-releases/v3.6.10/file%2Fevil.exe"
        ).is_none());
        assert!(parse_installer_url(
            "https://agent2api.dev/downloads/Agent2Builder/agent2api-releases/..%2F/file.exe"
        ).is_none());
    }
}
