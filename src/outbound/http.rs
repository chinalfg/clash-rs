//! HTTP 上游代理出站（CONNECT 隧道）。

use base64::Engine;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::Target;

pub struct HttpNode {
    pub server: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

pub async fn connect(node: &HttpNode, target: &Target) -> anyhow::Result<TcpStream> {
    let s = TcpStream::connect((node.server.as_str(), node.port)).await?;
    handshake(s, node, target).await
}

/// 在已有流上做 HTTP CONNECT 握手（relay 链式转发用）。
pub async fn handshake<S>(mut s: S, node: &HttpNode, target: &Target) -> anyhow::Result<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{

    let mut req = format!(
        "CONNECT {}:{} HTTP/1.1\r\nHost: {}:{}\r\n",
        target.host, target.port, target.host, target.port
    );
    if let Some(u) = &node.username {
        let p = node.password.as_deref().unwrap_or("");
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).await?;

    // 读取响应头，直到 "\r\n\r\n"。
    // 注意：MVP 简化实现，若代理在响应头后立即携带隧道数据，多余字节会被丢弃；
    // 对以客户端先发言的协议（HTTP/HTTPS 浏览）影响很小。
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        let n = s.read(&mut tmp).await?;
        if n == 0 {
            anyhow::bail!("http proxy closed during connect");
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > 64 * 1024 {
            anyhow::bail!("http proxy response too long");
        }
    }

    let head = String::from_utf8_lossy(&buf);
    if !head.starts_with("HTTP/1.") || !head.contains(" 200") {
        anyhow::bail!("http proxy connect failed: {}", head.lines().next().unwrap_or(""));
    }

    Ok(s)
}
