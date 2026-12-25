//! VLESS 出站协议（Xray 兼容，无 flow）。
//!
//! VLESS 本身没有对称加密层，机密性依赖外层 TLS/Reality。
//! 请求头：`[Version 0][UUID 16B][AddonsLen 0][Command TCP][Port][AddrType][Addr]`
//! （AddrType：1=IPv4、2=Domain、3=IPv6，与 SOCKS5 不同），
//! 随后读取 2 字节响应头 `[Version][AddonsLen]`，之后为明文双向转发。

use tokio::io::AsyncWriteExt;

use super::{connect_server, parse_uuid, ProxyStream, Target};

/// VLESS 节点连接参数。
pub struct VlessNode {
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub tls: bool,
    pub skip_cert_verify: bool,
}

/// 建立 VLESS 握手并返回完成握手后的字节流。
pub async fn connect(node: &VlessNode, target: &Target) -> anyhow::Result<ProxyStream> {
    let stream = connect_server(&node.server, node.port, node.tls, node.skip_cert_verify).await?;
    handshake(stream, node, target).await
}

/// 在已有流上做 VLESS 握手（relay 链式转发用；TLS 由调用方决定是否已叠加）。
pub async fn handshake<S>(mut stream: S, node: &VlessNode, target: &Target) -> anyhow::Result<ProxyStream>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let uuid = parse_uuid(&node.uuid)?;

    let mut req = Vec::with_capacity(1 + 16 + 1 + 1 + 256 + 2);
    req.push(0x00); // Version
    req.extend_from_slice(&uuid); // UUID
    req.push(0x00); // Addons Length = 0
    req.push(0x01); // Command = TCP
    req.extend_from_slice(&target.port.to_be_bytes());
    match target.host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            req.push(0x03);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            req.push(0x02);
            let b = target.host.as_bytes();
            req.push(b.len() as u8);
            req.extend_from_slice(b);
        }
    }
    stream.write_all(&req).await?;
    stream.flush().await?;

    // 响应头 [Version][AddonsLen][Addons] 惰性剥离：XHTTP 等传输下
    // 服务端可能等首包上行数据才下发响应头，握手期阻塞等待会死锁
    // （客户端数据要等握手返回才发出）。
    Ok(ProxyStream::Boxed(Box::new(VlessStream {
        inner: stream,
        resp_remaining: None,
        resp_buf: Vec::new(),
    })))
}

/// VLESS 流：首读时剥离响应头，之后透传。
struct VlessStream<S> {
    inner: S,
    /// None=尚未读到 AddonsLen；Some(n)=还需剥离 n 字节 addons。
    resp_remaining: Option<usize>,
    resp_buf: Vec<u8>,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for VlessStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        loop {
            match self.resp_remaining {
                Some(0) => {
                    return std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
                }
                _ => {
                    // 先把响应头读进 resp_buf。
                    let mut tmp = [0u8; 512];
                    let mut rb = tokio::io::ReadBuf::new(&mut tmp);
                    match std::pin::Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                        std::task::Poll::Ready(Ok(())) => {
                            let filled = rb.filled();
                            if filled.is_empty() {
                                return std::task::Poll::Ready(Ok(()));
                            }
                            self.resp_buf.extend_from_slice(filled);
                        }
                        other => return other,
                    }
                    if self.resp_remaining.is_none() {
                        if self.resp_buf.len() < 2 {
                            continue;
                        }
                        let addons = self.resp_buf[1] as usize;
                        self.resp_buf.drain(..2);
                        self.resp_remaining = Some(addons);
                    }
                    let remaining = self.resp_remaining.unwrap();
                    let skip = remaining.min(self.resp_buf.len());
                    self.resp_buf.drain(..skip);
                    self.resp_remaining = Some(remaining - skip);
                    if self.resp_remaining == Some(0) && !self.resp_buf.is_empty() {
                        let n = self.resp_buf.len().min(buf.remaining());
                        let chunk: Vec<u8> = self.resp_buf.drain(..n).collect();
                        buf.put_slice(&chunk);
                        return std::task::Poll::Ready(Ok(()));
                    }
                }
            }
        }
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for VlessStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
