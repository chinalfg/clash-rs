//! HTTP 入站：支持 CONNECT 隧道（HTTPS）与普通 HTTP 绝对 URI 代理。

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::core::Core;
use crate::outbound::{OutboundConn, Target};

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
    let uri = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");
    let src_ip = stream.peer_addr().ok().map(|a| a.ip());

    if method == "CONNECT" {
        let (host, port) = uri
            .rsplit_once(':')
            .ok_or_else(|| anyhow::anyhow!("invalid CONNECT target: {uri}"))?;
        let port: u16 = port
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid port: {port}"))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        return core
            .handle(
                Target {
                    host: host.to_string(),
                    port,
                },
                stream,
            )
            .await;
    }

    // 普通 HTTP 代理：请求行是绝对 URI，需改写为相对路径再转发。
    let Some((host, port, path)) = parse_http_uri(uri) else {
        stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .await?;
        anyhow::bail!("unsupported http request: {method} {uri}");
    };

    let target = Target { host, port };
    let rest = head[request_line.len()..].to_string();
    let rewritten = format!("{method} {path} {version}{rest}");
    let conn = core.connect_target(&target, src_ip).await?;
    match conn {
        OutboundConn::Plain(mut out) => {
            out.write_all(rewritten.as_bytes()).await?;
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut out).await?;
            stream.shutdown().await.ok();
            Ok(())
        }
        other => {
            // 加密出站（SS/VMess/VLESS 等）同样支持普通 HTTP：用 duplex 桥接读写。
            let (mut client, server) = tokio::io::duplex(64 * 1024);
            let relay = tokio::spawn(async move {
                let _ = other.relay(server).await;
            });
            client.write_all(rewritten.as_bytes()).await?;
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut client).await;
            relay.abort();
            stream.shutdown().await.ok();
            Ok(())
        }
    }
}

fn parse_http_uri(uri: &str) -> Option<(String, u16, String)> {
    let rest = uri.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        (
            h.trim_start_matches('[').trim_end_matches(']'),
            p.parse::<u16>().ok()?,
        )
    } else {
        (authority.trim_start_matches('[').trim_end_matches(']'), 80)
    };
    Some((host.to_string(), port, path.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_uri() {
        assert_eq!(
            parse_http_uri("http://127.0.0.1:8001/foo?a=1"),
            Some(("127.0.0.1".into(), 8001, "/foo?a=1".into()))
        );
        assert_eq!(
            parse_http_uri("http://example.com"),
            Some(("example.com".into(), 80, "/".into()))
        );
    }
}
