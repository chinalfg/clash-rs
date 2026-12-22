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
pub fn spawn(
    addr: &str,
    secret: Option<String>,
    core: Arc<Core>,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    let addr = normalize_addr(addr);
    let secret = secret.filter(|s| !s.is_empty());
    let handle = tokio::spawn(async move {
        let listener = match TcpListener::bind(&addr).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("external-controller bind {addr} failed: {e:#}");
                return;
            }
        };
        tracing::info!("external-controller listening on {addr}");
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

    let (status, resp) = route(&method, &path, &body, core).await;
    write_response(stream, status, resp).await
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

async fn route(method: &str, path: &str, body: &[u8], core: &Arc<Core>) -> (u16, Value) {
    let path = path.split('?').next().unwrap_or(path).trim_end_matches('/');
    match (method, path) {
        ("GET", "/version") => (
            200,
            json!({"version": format!("clash-rs {}", env!("CARGO_PKG_VERSION"))}),
        ),
        ("GET", "/configs") => (200, core.configs_json()),
        ("PATCH", "/configs") | ("PUT", "/configs") => {
            if let Ok(v) = serde_json::from_slice::<Value>(body) {
                core.apply_config_patch(&v);
            }
            (204, json!({}))
        }
        ("GET", "/connections") => (200, core.connections_json()),
        ("DELETE", "/connections") => (204, json!({})),
        ("GET", "/proxies") => (200, core.proxies_json()),
        ("GET", "/rules") => (200, core.rules_json()),
        ("GET", "/providers/proxies") => (200, json!({"providers": {}})),
        ("GET", "") => (200, json!({"hello": "clash-rs"})),
        ("GET", p) if p.starts_with("/proxies/") && p.ends_with("/delay") => {
            (200, json!({"delay": 0}))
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
        ("DELETE", p) if p.starts_with("/connections/") => (204, json!({})),
        _ => (404, json!({"detail": "not found"})),
    }
}
