//! 订阅拉取：网关自己把订阅下回来 → 归一成「只含节点」的 Clash YAML →
//! 写进内核的 provider 缓存位（`{kernel_dir}/providers/sub_<id>.yaml`）。
//!
//! ── 为什么不让内核自己拉 http provider ────────────────────────
//! mihomo 的 http provider 只认 Clash YAML：遇到 sing-box JSON、base64 订阅、
//! 纯节点分享链接会直接报「provider 解析失败」，节点一个都不进来。而订阅服务
//! 里这三类占比都很高（机场常见的 `?flag=clash` 之外还有 ss/vless 链接订阅）。
//! 网关侧统一拉取后，内核只需读本地 file provider —— 而且「只用节点、丢掉规则」
//! 也在这里落地：策略组 / rules / DNS / 广告拦截在归一化那一步就被丢掉了。
//!
//! ── 失败时的退路 ──────────────────────────────────────────────
//! 拉取失败（超时 / 非 2xx / 内容不可识别）时**保留旧缓存**并在日志里说明，
//! 不能把订阅节点清空 —— 机场面板临时 502 就把用户正在用的节点全摘掉是不可
//! 接受的。只有缓存也不存在时才真的没有节点。

use std::time::Duration;

use crate::server::core::egress;
use crate::server::core::sub_kernel::{log_line, normalize};

/// 订阅拉取的 UA：给 `clash.meta` —— 机场按 UA 决定返回哪种格式，Clash 系 UA
/// 拿到的是信息最全的 YAML（含 reality / ws-opts / flow 等字段）；即使对面
/// 忽略了 UA 只吐 base64 或链接列表，归一化层也能处理。
const SUBSCRIPTION_UA: &str = "clash.meta/1.19.32";
/// 单条订阅最长边拉边抹的时间（大订阅 44KB～几百 KB，正常 1～3 秒）
const FETCH_TIMEOUT_SECS: u64 = 30;
/// 订阅正文的字节上限（归一化前的原文；防被塞进几百 MB 的垃圾）
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;

/// 拉一条订阅并归一成只含节点的 Clash YAML。失败时 Err 是一句可读的中文。
pub async fn fetch_and_normalize(url: &str) -> Result<String, String> {
    let url = url.trim();
    if url.is_empty() {
        return Err("订阅链接为空".to_string());
    }
    let client = egress::client_for(None);
    let response = client
        .get(url)
        .header("User-Agent", SUBSCRIPTION_UA)
        .timeout(Duration::from_secs(FETCH_TIMEOUT_SECS))
        .send()
        .await
        .map_err(|error| format!("拉取订阅失败: {}", egress::describe_error_detail(&error)))?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("订阅返回 HTTP {}", status.as_u16()));
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|error| format!("读取订阅内容失败: {}", egress::describe_error_detail(&error)))?;
    if bytes.len() > MAX_BODY_BYTES {
        return Err(format!(
            "订阅内容过大（{} 字节，上限 {} 字节）",
            bytes.len(),
            MAX_BODY_BYTES
        ));
    }
    let text = String::from_utf8_lossy(&bytes).to_string();
    let yaml = normalize::normalize(&text)?;
    Ok(yaml)
}

/// 把归一化结果写进 provider 缓存位，返回写入了几个节点。
pub fn write_provider_cache(kernel_dir: &std::path::Path, provider_id: &str, yaml: &str) -> Result<usize, String> {
    let dir = kernel_dir.join("providers");
    std::fs::create_dir_all(&dir).map_err(|error| format!("创建 provider 目录失败: {error}"))?;
    let path = dir.join(format!("sub_{provider_id}.yaml"));
    std::fs::write(&path, yaml).map_err(|error| format!("写入订阅缓存失败: {error}"))?;
    Ok(normalize::node_names(yaml).len())
}

/// 拉取一条订阅并落缓存。成功返回节点数；失败返回错误（调用方保留旧缓存）。
pub async fn refresh_provider(
    kernel_dir: &std::path::Path,
    provider_id: &str,
    name: &str,
    url: &str,
) -> Result<usize, String> {
    match fetch_and_normalize(url).await {
        Ok(yaml) => {
            let count = write_provider_cache(kernel_dir, provider_id, &yaml)?;
            log_line(&format!("✅ 订阅「{name}」已同步 {count} 个节点"));
            Ok(count)
        }
        Err(error) => {
            log_line(&format!("⚠️ 订阅「{name}」拉取失败：{error}（保留上次同步的节点）"));
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 写入缓存文件读出节点名() {
        let dir = std::env::temp_dir().join(format!("wb_sub_test_{}", std::process::id()));
        let yaml = "proxies:\n  - {name: A, type: ss, server: a.example.com, port: 1, cipher: aes-128-gcm, password: p}\n  - {name: B, type: vless, server: b.example.com, port: 2, uuid: u}\n";
        let count = write_provider_cache(&dir, "sub_1", yaml).unwrap();
        assert_eq!(count, 2);
        let text = std::fs::read_to_string(dir.join("providers/sub_sub_1.yaml")).unwrap();
        assert_eq!(normalize::node_names(&text), vec!["A", "B"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}