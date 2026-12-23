//! Trojan 出站协议（Trojan-Go / Trojan 兼容）。
//!
//! 握手：`SHA224(password).hex() + "\r\n" + 0x0d0a + [ATYP][ADDR][PORT] + "\r\n"`
//! 必须运行在 TLS 之上，之后为明文双向转发。

use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;

use super::{encode_target_addr, tls, ProxyStream, Target};
use tokio::net::TcpStream;

pub struct TrojanNode {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
}

/// 建立 Trojan 隧道并返回已完成握手的 TLS 流。
pub async fn connect(node: &TrojanNode, target: &Target) -> anyhow::Result<ProxyStream> {
    let tcp = TcpStream::connect((node.server.as_str(), node.port)).await?;
    connect_over(tcp, node, target).await
}

/// 在已有流上建 Trojan 隧道（relay 链式转发用）。
pub async fn connect_over<S>(base: S, node: &TrojanNode, target: &Target) -> anyhow::Result<ProxyStream>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let sni = node.sni.as_deref().unwrap_or(&node.server);
    let mut stream = tls::connect_any(base, sni, node.skip_cert_verify).await?;

    let mut hasher = Sha224::new();
    hasher.update(node.password.as_bytes());
    let hex: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();

    let mut head = Vec::with_capacity(64);
    head.extend_from_slice(hex.as_bytes());
    head.extend_from_slice(b"\r\n");
    head.extend_from_slice(&[0x0d, 0x0a]);
    head.extend_from_slice(&encode_target_addr(target));
    head.extend_from_slice(b"\r\n");
    stream.write_all(&head).await?;

    Ok(ProxyStream::Boxed(Box::new(stream)))
}
