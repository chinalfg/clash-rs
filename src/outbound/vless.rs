//! VLESS 出站协议（Xray 兼容，无 flow）。
//!
//! VLESS 本身没有对称加密层，机密性依赖外层 TLS/Reality。
//! 请求头：`[Version 0][UUID 16B][AddonsLen 0][Command TCP][AddrType][Addr][Port]`，
//! 随后读取 2 字节响应头 `[Version][AddonsLen]`，之后为明文双向转发。

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::{connect_server, encode_target_addr, parse_uuid, ProxyStream, Target};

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
    req.extend_from_slice(&encode_target_addr(target)); // [AddrType][Addr][Port]
    stream.write_all(&req).await?;

    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    Ok(ProxyStream::Boxed(Box::new(stream)))
}
