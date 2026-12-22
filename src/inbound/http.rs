//! HTTP 入站（CONNECT 隧道，用于 HTTPS 代理）。

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::core::Core;
use crate::outbound::Target;

pub async fn handle(mut stream: TcpStream, core: Arc<Core>) -> anyhow::Result<()> {
    // 读取请求头直到 "\r\n\r\n"。
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            anyhow::bail!("client closed before request");
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if buf.len() > 64 * 1024 {
            anyhow::bail!("request header too long");
        }
    }

    let head = String::from_utf8_lossy(&buf);
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("");

    if method != "CONNECT" {
        // 第一版仅支持 CONNECT；普通 HTTP GET 返回 405。
        stream
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await?;
        anyhow::bail!("unsupported http method: {method}");
    }

    let (host, port) = target
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("invalid CONNECT target: {target}"))?;
    let port: u16 = port
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid port: {port}"))?;
    // 去掉 IPv6 地址可能的方括号。
    let host = host.trim_start_matches('[').trim_end_matches(']');

    stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

    core.handle(
        Target {
            host: host.to_string(),
            port,
        },
        stream,
    )
    .await
}
