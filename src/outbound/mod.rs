//! 出站协议模块：负责按选中的节点连接到目标，返回可转发的字节流。

pub mod crypto;
pub mod direct;
pub mod http;
pub mod shadowsocks;
pub mod socks5;

use std::net::IpAddr;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::config::Proxy;

/// 目标地址（可能是域名或 IP）。
#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

/// 编码目标地址为 `[ATYP][ADDR][PORT]`，供 SOCKS5 / Shadowsocks 使用。
pub fn encode_target_addr(target: &Target) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + 256 + 2);
    match target.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            buf.push(0x04);
            buf.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            buf.push(0x03);
            let b = target.host.as_bytes();
            buf.push(b.len() as u8);
            buf.extend_from_slice(b);
        }
    }
    buf.extend_from_slice(&target.port.to_be_bytes());
    buf
}

/// 出站连接：直连/SOCKS5/HTTP 在握手后是明文流，Shadowsocks 是加密隧道。
pub enum OutboundConn {
    Plain(TcpStream),
    Shadowsocks(shadowsocks::SsConn),
}

impl OutboundConn {
    /// 在客户端与出站连接之间做双向转发。
    pub async fn relay(self, client: TcpStream) -> anyhow::Result<()> {
        match self {
            OutboundConn::Plain(stream) => {
                let mut client = client;
                let mut stream = stream;
                let (a, b) = tokio::io::copy_bidirectional(&mut client, &mut stream).await?;
                let _ = (a, b);
                client.shutdown().await.ok();
                Ok(())
            }
            OutboundConn::Shadowsocks(ss) => ss.relay(client).await,
        }
    }
}

/// 根据节点配置建立到目标地址的出站连接。
pub async fn connect_outbound(proxy: &Proxy, target: &Target) -> anyhow::Result<OutboundConn> {
    match proxy {
        Proxy::Direct { .. } => Ok(OutboundConn::Plain(direct::connect(target).await?)),
        Proxy::Shadowsocks {
            server,
            port,
            cipher,
            password,
            ..
        } => {
            let cipher = crypto::CipherKind::from_name(cipher)
                .ok_or_else(|| anyhow::anyhow!("unsupported ss cipher: {cipher}"))?;
            let node = shadowsocks::SsNode {
                server: server.clone(),
                port: *port,
                cipher,
                password: password.clone(),
            };
            Ok(OutboundConn::Shadowsocks(
                shadowsocks::SsConn::connect(&node, target).await?,
            ))
        }
        Proxy::Socks5 {
            server,
            port,
            username,
            password,
            ..
        } => {
            let node = socks5::Socks5Node {
                server: server.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
            };
            Ok(OutboundConn::Plain(socks5::connect(&node, target).await?))
        }
        Proxy::Http {
            server,
            port,
            username,
            password,
            ..
        } => {
            let node = http::HttpNode {
                server: server.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
            };
            Ok(OutboundConn::Plain(http::connect(&node, target).await?))
        }
    }
}
