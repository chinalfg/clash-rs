//! HTTP 上游代理出站（CONNECT 隧道）。

use std::collections::HashMap;
use std::io::Cursor;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use super::Target;

pub struct HttpNode {
    pub server: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    /// 自定义 CONNECT 请求头；`With-At` 用于钉钉免流直连等零费率场景。
    pub headers: HashMap<String, String>,
    /// 追加到 CONNECT 目标后的路径/混淆串（如 `@混淆`）。
    pub path: Option<String>,
    /// 省略默认 Host / User-Agent 头。
    pub del_host: bool,
}

impl Default for HttpNode {
    fn default() -> Self {
        Self {
            server: String::new(),
            port: 0,
            username: None,
            password: None,
            headers: HashMap::new(),
            path: None,
            del_host: false,
        }
    }
}

/// 构造 HTTP CONNECT 请求报文；`With-At` 只改写 CONNECT 行，不会泄漏到请求头中。
pub fn build_connect_request(node: &HttpNode, target: &Target) -> String {
    let host = if target.host.contains(':') && !target.host.starts_with('[') {
        format!("[{}]", target.host)
    } else {
        target.host.clone()
    };
    let addr = format!("{host}:{}", target.port);
    let path = node.path.as_deref().unwrap_or("");
    let mut connect_target = format!("{addr}{path}");
    let mut with_at = None;
    let mut baidu_direct = false;
    let mut custom_headers = Vec::new();
    let mut custom_host = false;
    let mut custom_ua = false;
    for (k, v) in &node.headers {
        if k.eq_ignore_ascii_case("With-At") && !v.is_empty() {
            if path.is_empty() {
                with_at = Some(v.clone());
            }
            continue;
        }
        if k.eq_ignore_ascii_case("Baidu-Direct") && v.eq_ignore_ascii_case("true") {
            if path.is_empty() {
                baidu_direct = true;
            }
            continue;
        }
        if k.eq_ignore_ascii_case("Host") {
            custom_host = true;
        }
        if k.eq_ignore_ascii_case("User-Agent") {
            custom_ua = true;
        }
        custom_headers.push((k.clone(), v.clone()));
    }
    if let Some(at) = with_at {
        connect_target = format!("{connect_target}@{at}");
    }
    let mut req = if baidu_direct {
        format!("CONNECT {connect_target}HTTP/1.1\r\n")
    } else {
        format!("CONNECT {connect_target} HTTP/1.1\r\n")
    };
    // 自定义 Host/UA 替代默认值，不能与默认头重复（双 Host 会被百度 T5 直连拒绝）。
    if !node.del_host && !custom_host {
        req.push_str(&format!("Host: {addr}\r\n"));
    }
    if !node.del_host && !custom_ua {
        req.push_str("User-Agent: Go-http-client/1.1\r\n");
    }
    req.push_str("Proxy-Connection: Keep-Alive\r\n");
    for (k, v) in custom_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(u) = &node.username {
        let p = node.password.as_deref().unwrap_or("");
        let token = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    req.push_str("\r\n");
    req
}

/// 先吐出 CONNECT 响应头后紧跟的预读字节，再读底层流的包装。
pub struct PrefixedStream<S> {
    inner: S,
    pending: Cursor<Vec<u8>>,
}

impl<S> PrefixedStream<S> {
    pub fn new(inner: S, extra: Vec<u8>) -> Self {
        Self {
            inner,
            pending: Cursor::new(extra),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let len = self.pending.get_ref().len() as u64;
        let pos = self.pending.position();
        if pos < len {
            let take = (len - pos).min(buf.remaining() as u64) as usize;
            let start = pos as usize;
            buf.put_slice(&self.pending.get_ref()[start..start + take]);
            self.pending.set_position(start as u64 + take as u64);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn connect(node: &HttpNode, target: &Target) -> anyhow::Result<PrefixedStream<TcpStream>> {
    let s = crate::net::tcp_connect((node.server.as_str(), node.port)).await?;
    let (s, extra) = handshake(s, node, target).await?;
    Ok(PrefixedStream::new(s, extra))
}

/// 在已有流上做 HTTP CONNECT 握手（relay 链式转发用），返回流与响应头后紧跟的字节。
/// 与 Mihomo 一致：代理可能在 200 后立刻带出隧道首字节，必须保留而不是丢弃。
pub async fn handshake<S>(
    mut s: S,
    node: &HttpNode,
    target: &Target,
) -> anyhow::Result<(S, Vec<u8>)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = build_connect_request(node, target);
    s.write_all(req.as_bytes()).await?;

    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 1024];
    let head_end = loop {
        let n = tokio::time::timeout(crate::net::DIAL_TIMEOUT, s.read(&mut tmp))
            .await
            .map_err(|_| anyhow::anyhow!("http proxy connect timeout"))??;
        if n == 0 {
            anyhow::bail!("http proxy closed during connect");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 64 * 1024 {
            anyhow::bail!("http proxy response too long");
        }
    };

    let head = String::from_utf8_lossy(&buf[..head_end]);
    let status_ok = head.lines().next().is_some_and(|line| {
        let mut parts = line.split_whitespace();
        parts.next().is_some_and(|v| v.starts_with("HTTP/1."))
            && parts.next() == Some("200")
    });
    if !status_ok {
        anyhow::bail!(
            "http proxy connect failed: {}",
            head.lines().next().unwrap_or("")
        );
    }

    Ok((s, buf[head_end..].to_vec()))
}


#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> Target {
        Target {
            host: "example.com".into(),
            port: 443,
        }
    }

    #[test]
    fn with_at_rewrites_connect_line_and_hides_header() {
        let mut node = HttpNode::default();
        node.headers.insert("With-At".into(), "im.dingtalk.com".into());
        node.headers.insert("X-T5-Auth".into(), "2026".into());
        let req = build_connect_request(&node, &target());
        assert!(req.starts_with("CONNECT example.com:443@im.dingtalk.com HTTP/1.1\r\n"));
        assert!(!req.to_ascii_lowercase().contains("with-at:"));
        assert!(req.contains("X-T5-Auth: 2026\r\n"));
    }

    #[test]
    fn path_wins_over_with_at() {
        let mut node = HttpNode::default();
        node.path = Some("@mix".into());
        node.headers.insert("With-At".into(), "im.dingtalk.com".into());
        let req = build_connect_request(&node, &target());
        assert!(req.starts_with("CONNECT example.com:443@mix HTTP/1.1\r\n"));
        assert!(!req.contains("dingtalk"));
    }

    #[test]
    fn custom_host_replaces_default_host() {
        // 百度直连节点：headers 带 Host/X-T5-Auth，CONNECT 里只能有一个 Host。
        let mut node = HttpNode::default();
        node.headers.insert("Host".into(), "153.3.236.22:443".into());
        node.headers.insert("X-T5-Auth".into(), "683556433".into());
        let req = build_connect_request(&node, &target());
        assert_eq!(req.matches("Host: ").count(), 1, "{req}");
        assert!(req.contains("Host: 153.3.236.22:443\r\n"));
        assert!(!req.contains("Host: example.com:443"));
    }

    #[tokio::test]
    async fn handshake_preserves_bytes_after_response() {
        let (client, server) = tokio::io::duplex(4096);
        let mut node = HttpNode::default();
        node.headers
            .insert("Host".into(), "153.3.236.22:443".into());
        let helper = tokio::spawn(async move {
            let mut s = server;
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).await.unwrap();
            assert!(String::from_utf8_lossy(&buf[..n]).starts_with("CONNECT "));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nEXTRA")
                .await
                .unwrap();
        });
        let (stream, extra) = handshake(
            client,
            &node,
            &Target {
                host: "www.gstatic.com".into(),
                port: 443,
            },
        )
        .await
        .unwrap();
        helper.await.unwrap();
        assert_eq!(&extra, b"EXTRA");
        let mut prefixed = PrefixedStream::new(stream, extra);
        let mut out = [0u8; 5];
        prefixed.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"EXTRA");
    }

    #[test]
    fn del_host_and_baidu_direct() {
        let mut node = HttpNode::default();
        node.del_host = true;
        node.headers.insert("Baidu-Direct".into(), "true".into());
        let req = build_connect_request(&node, &target());
        assert!(req.starts_with("CONNECT example.com:443HTTP/1.1\r\n"));
        assert!(!req.contains("Host: "));
        assert!(!req.contains("User-Agent: "));
    }
}
