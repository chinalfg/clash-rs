//! mihomo external-controller 兼容层。
//!
//! App 通过 `/api/mihomo/*` 把控制请求转发到内核的 external-controller，
//! 并在启动时轮询 `/version` 判断内核就绪。这里提供一个轻量 HTTP/1.1 实现，
//! 覆盖界面所需的配置、代理、规则、连接与版本接口。

use std::sync::Arc;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::core::Core;

/// 启动控制接口，返回后台任务句柄。
/// 同步 bind 后才返回：App 轮询 /version 判就绪，spawn 返回即已监听，
/// 不依赖后台任务调度时机；bind 失败直接报错给调用方。
pub fn spawn(
    addr: &str,
    secret: Option<String>,
    core: Arc<Core>,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    let addr = normalize_addr(addr);
    let secret = secret.filter(|s| !s.is_empty());
    let std_listener = std::net::TcpListener::bind(&addr)
        .map_err(|e| anyhow::anyhow!("external-controller bind {addr} failed: {e}"))?;
    std_listener.set_nonblocking(true)?;
    let listener = TcpListener::from_std(std_listener)?;
    tracing::info!("external-controller listening on {addr}");
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                accepted = listener.accept() => {
                    let Ok((mut stream, _)) = accepted else { continue };
                    let secret = secret.clone();
                    let core = core.clone();
                    tokio::spawn(async move {
                        let _ = serve_one(&mut stream, secret.as_deref(), &core).await;
                    });
                }
            }
        }
    });
    Ok(handle)
}

fn normalize_addr(addr: &str) -> String {
    let addr = addr.trim().trim_start_matches("http://");
    if addr.starts_with(':') {
        format!("127.0.0.1{addr}")
    } else {
        addr.to_string()
    }
}

async fn serve_one(
    stream: &mut tokio::net::TcpStream,
    secret: Option<&str>,
    core: &Arc<Core>,
) -> anyhow::Result<()> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > 32 * 1024 {
            anyhow::bail!("header too large");
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&chunk[..n]);
    };

    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_ascii_uppercase();
    let path = parts.next().unwrap_or("/").to_string();

    let mut content_len = 0usize;
    let mut authorized = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim();
            match k.as_str() {
                "content-length" => content_len = v.parse().unwrap_or(0),
                "authorization" => {
                    if let Some(tok) = v.strip_prefix("Bearer ") {
                        authorized = secret.map_or(true, |s| tok == s);
                    }
                }
                _ => {}
            }
        }
    }
    if secret.is_some() && !authorized {
        return write_response(stream, 401, json!({"detail": "unauthorized"})).await;
    }

    let mut body = Vec::new();
    if content_len > 0 && content_len <= 4 * 1024 * 1024 {
        body.extend_from_slice(&raw[header_end..]);
        while body.len() < content_len {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(content_len);
    }

    // 流式接口（/traffic /logs /memory）：逐行 JSON + flush，直到客户端断开。
    let (path_only, query) = path.split_once('?').unwrap_or((path.as_str(), ""));
    if method == "GET" && matches!(path_only, "/traffic" | "/logs" | "/memory") {
        return serve_stream(stream, path_only, query, core).await;
    }

    let (status, resp) = route(&method, &path, &body, core).await;
    write_response(stream, status, resp).await
}

/// 流式接口：HTTP chunked 之外最简单兼容的做法——无 Content-Length，
/// 每秒/每条写一行 JSON 并 flush，客户端断开即结束（mihomo 面板按行解析）。
async fn serve_stream(
    stream: &mut tokio::net::TcpStream,
    path: &str,
    query: &str,
    core: &Arc<Core>,
) -> anyhow::Result<()> {
    stream
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n",
        )
        .await?;
    stream.flush().await?;
    match path {
        "/traffic" => {
            let (mut last_up, mut last_down, _) = crate::core::TRAFFIC.totals();
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                let (up, down, _) = crate::core::TRAFFIC.totals();
                let line = json!({
                    "up": up.saturating_sub(last_up),
                    "down": down.saturating_sub(last_down),
                    "upTotal": up,
                    "downTotal": down,
                });
                last_up = up;
                last_down = down;
                if !write_line(stream, &line).await {
                    break;
                }
            }
        }
        "/memory" => loop {
            let line = json!({ "inuse": memory_inuse(), "oslimit": 0 });
            if !write_line(stream, &line).await {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        },
        "/logs" => {
            let level = query_param(query, "level").unwrap_or_else(|| "info".to_string());
            let min = crate::logs::level_rank(&level);
            for line in crate::logs::recent(&level) {
                if !write_line(stream, &json!({"type": line.level, "payload": line.payload}))
                    .await
                {
                    return Ok(());
                }
            }
            let mut rx = crate::logs::subscribe();
            loop {
                match rx.recv().await {
                    Ok(line) => {
                        if crate::logs::level_rank(&line.level) < min {
                            continue;
                        }
                        if !write_line(
                            stream,
                            &json!({"type": line.level, "payload": line.payload}),
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(_) => break,
                }
            }
        }
        _ => {}
    }
    let _ = core;
    Ok(())
}

async fn write_line(stream: &mut tokio::net::TcpStream, value: &Value) -> bool {
    let mut line = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
    line.push(b'\n');
    stream.write_all(&line).await.is_ok() && stream.flush().await.is_ok()
}

/// 进程常驻内存（字节）；非 Linux 平台返回 0。
fn memory_inuse() -> u64 {
    if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmRSS:") {
                if let Some(kb) = rest
                    .trim()
                    .strip_suffix("kB")
                    .and_then(|v| v.trim().parse::<u64>().ok())
                {
                    return kb * 1024;
                }
            }
        }
    }
    0
}

async fn write_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    body: Value,
) -> anyhow::Result<()> {
    let reason = match status {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        _ => "Error",
    };
    let payload = if status == 204 {
        Vec::new()
    } else {
        serde_json::to_vec(&body).unwrap_or_else(|_| b"{}".to_vec())
    };
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !payload.is_empty() {
        stream.write_all(&payload).await?;
    }
    stream.flush().await?;
    Ok(())
}

async fn route(method: &str, raw_path: &str, body: &[u8], core: &Arc<Core>) -> (u16, Value) {
    let (raw_path, query) = raw_path.split_once('?').unwrap_or((raw_path, ""));
    // 前端会对中文节点/组名做 percent-encoding，这里必须解码后才能匹配。
    let decoded = percent_decode(raw_path);
    let path = decoded.trim_end_matches('/');
    match (method, path) {
        ("GET", "/version") => (
            200,
            json!({"version": format!("dance-rs {}", env!("CARGO_PKG_VERSION"))}),
        ),
        ("GET", "/configs") => (200, core.configs_json()),
        ("GET", "/config/warnings") => (200, core.warnings_json()),
        ("PATCH", "/configs") | ("PUT", "/configs") => {
            if let Ok(v) = serde_json::from_slice::<Value>(body) {
                core.apply_config_patch(&v);
            }
            (204, json!({}))
        }
        ("GET", "/connections") => (200, core.connections_json()),
        ("DELETE", "/connections") => {
            crate::core::close_all_connections();
            (204, json!({}))
        }
        ("GET", "/proxies") => (200, core.proxies_json()),
        ("GET", "/rules") => (200, core.rules_json()),
        ("GET", "/providers/proxies") => (200, core.providers_json()),
        ("GET", "") => (200, json!({"hello": "dance-rs"})),
        ("GET", p) if p.starts_with("/proxies/") && p.ends_with("/delay") => {
            let name = &p["/proxies/".len()..p.len() - "/delay".len()];
            let Some(proxy) = core.proxy_for_probe(name) else {
                return (404, json!({"detail": "proxy not found"}));
            };
            let timeout_ms = query_param(query, "timeout")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(5000)
                .clamp(500, 15000);
            let url = query_param(query, "url")
                .unwrap_or_else(|| "https://www.gstatic.com/generate_204".to_string());
            let delay = probe_proxy(&proxy, &url, std::time::Duration::from_millis(timeout_ms)).await;
            core.health.record(name, delay);
            (200, json!({"delay": delay}))
        }
        ("POST", p) | ("PUT", p) if p.starts_with("/proxies/") => {
            let name = &p["/proxies/".len()..];
            let node = serde_json::from_slice::<Value>(body)
                .ok()
                .and_then(|v| v.get("name").and_then(|n| n.as_str()).map(str::to_string));
            if let Some(node) = node {
                if core.select_group(name, &node) {
                    return (204, json!({}));
                }
            }
            (404, json!({"detail": "proxy not found"}))
        }
        ("GET", p) if p.starts_with("/proxies/") => {
            let name = &p["/proxies/".len()..];
            let proxies = core.proxies_json();
            if let Some(info) = proxies.get("proxies").and_then(|m| m.get(name)) {
                (200, info.clone())
            } else {
                (404, json!({"detail": "proxy not found"}))
            }
        }
        ("DELETE", p) if p.starts_with("/connections/") => {
            crate::core::close_connection(&p["/connections/".len()..]);
            (204, json!({}))
        }
        _ => (404, json!({"detail": "not found"})),
    }
}

/// 解码 URL 中的 percent-encoding（UTF-8）。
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
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(percent_decode(v));
            }
        }
    }
    None
}

/// 解析探测 URL：返回 `(是否 TLS, 主机, 端口, 路径)`。
fn parse_probe_url(url: &str) -> anyhow::Result<(bool, String, u16, String)> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| anyhow::anyhow!("invalid probe url"))?;
    let tls = scheme.eq_ignore_ascii_case("https");
    let default_port = if tls { 443 } else { 80 };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(rest6) = authority.strip_prefix('[') {
        let (h, tail) = rest6
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("invalid probe host"))?;
        let p = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        (h.to_string(), p)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        match p.parse::<u16>() {
            Ok(port) => (h.to_string(), port),
            Err(_) => (authority.to_string(), default_port),
        }
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        anyhow::bail!("empty probe host");
    }
    Ok((tls, host, port, path))
}

/// 通过指定出站请求一次探测 URL，成功返回毫秒延迟，失败返回 0。
pub async fn probe_proxy(proxy: &crate::config::Proxy, url: &str, timeout: std::time::Duration) -> u64 {
    match tokio::time::timeout(timeout, probe_inner(proxy, url)).await {
        Ok(Ok(ms)) => ms,
        Ok(Err(e)) => {
            tracing::info!("probe failed ({url}): {e:#}");
            0
        }
        Err(_) => {
            tracing::info!("probe timeout ({url})");
            0
        }
    }
}

async fn probe_inner(proxy: &crate::config::Proxy, url: &str) -> anyhow::Result<u64> {
    use std::time::Instant;

    let (tls, host, port, path) = parse_probe_url(url)?;
    let start = Instant::now();
    let target = crate::outbound::Target {
        host: host.clone(),
        port,
    };
    let conn = crate::outbound::connect_outbound(proxy, &target).await?;
    let (client, server) = tokio::io::duplex(64 * 1024);
    let relay = tokio::spawn(async move {
        let _ = conn.relay(server).await;
    });
    let result = async {
        if tls {
            let mut stream = crate::outbound::tls::connect_any(client, &host, false).await?;
            probe_http(&mut stream, &host, &path, start).await
        } else {
            let mut stream = client;
            probe_http(&mut stream, &host, &path, start).await
        }
    }
    .await;
    relay.abort();
    result
}

async fn probe_http<S>(
    stream: &mut S,
    host: &str,
    path: &str,
    start: std::time::Instant,
) -> anyhow::Result<u64>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // 与 Mihomo URLTest 一致发 HEAD，避免部分探测目标拒绝 GET 或返回大响应体。
    let req = format!(
        "HEAD {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Go-http-client/1.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        anyhow::bail!("probe empty response");
    }
    Ok((start.elapsed().as_millis() as u64).max(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decode_chinese_and_spaces() {
        assert_eq!(percent_decode("%E5%9B%BD%E5%A4%96%E4%BB%A3%E7%90%86"), "国外代理");
        assert_eq!(percent_decode("a+b%20c"), "a b c");
        assert_eq!(percent_decode("%E5%89%A9%E4%BD%99%E6%B5%81%E9%87%8F%EF%BC%9A98.53%20GB"), "剩余流量：98.53 GB");
    }

    #[test]
    fn parse_probe_urls() {
        let (tls, host, port, path) =
            parse_probe_url("https://www.gstatic.com/generate_204").unwrap();
        assert!(tls);
        assert_eq!((host.as_str(), port, path.as_str()), ("www.gstatic.com", 443, "/generate_204"));

        let (tls, host, port, path) = parse_probe_url("http://example.com:8080/ping?x=1").unwrap();
        assert!(!tls);
        assert_eq!((host.as_str(), port, path.as_str()), ("example.com", 8080, "/ping?x=1"));
    }

    #[tokio::test]
    async fn controller_routes_exist() {
        let cfg = crate::config::Config::from_str(
            "proxies:\n  - { name: A, type: ss, server: 1.1.1.1, port: 8388, cipher: aes-256-gcm, password: p }\nproxy-groups:\n  - { name: G, type: load-balance, proxies: [A] }\nrules:\n  - MATCH,G\n",
        )
        .unwrap();
        let core = Arc::new(Core::new(cfg, None));
        let (status, body) = route("GET", "/providers/proxies", b"", &core).await;
        assert_eq!(status, 200);
        let providers = body.get("providers").unwrap();
        assert!(providers.get("default").is_some());
        let (status, body) = route("GET", "/proxies", b"", &core).await;
        assert_eq!(status, 200);
        assert_eq!(body["proxies"]["G"]["type"], "LoadBalance");
        let (status, _) = route("GET", "/version", b"", &core).await;
        assert_eq!(status, 200);
        // 流式接口不在 route() 里（serve_one 拦截），这里确认 memory 读取不 panic。
        let _ = memory_inuse();
    }

    #[test]
    fn query_params_are_decoded() {
        let q = "timeout=3000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204";
        assert_eq!(query_param(q, "timeout").as_deref(), Some("3000"));
        assert_eq!(
            query_param(q, "url").as_deref(),
            Some("https://www.gstatic.com/generate_204")
        );
    }
}
