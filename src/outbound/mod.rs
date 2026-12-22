//! 出站协议模块：负责按选中的节点连接到目标，返回可转发的字节流。

pub mod crypto;
pub mod direct;
pub mod http;
pub mod shadowsocks;
pub mod socks5;
pub mod tls;
pub mod trojan;
pub mod vless;
pub mod vmess;

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::config::Proxy;

/// 目标地址（可能是域名或 IP）。
#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

/// 统一的出站字节流（明文 TCP 或 TLS 隧道）。
pub enum ProxyStream {
    Tcp(TcpStream),
    Tls(tokio_rustls::client::TlsStream<TcpStream>),
}

impl AsyncRead for ProxyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// 编码目标地址为 `[ATYP][ADDR][PORT]`，供 SOCKS5 / Shadowsocks / VMess / VLESS / Trojan 使用。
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

/// 解析 UUID 字符串为 16 字节。
pub fn parse_uuid(s: &str) -> anyhow::Result<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        anyhow::bail!("invalid uuid: {s}");
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)?;
    }
    Ok(out)
}

/// 写入 VMess/VLESS 目标地址 `[AddrType][Addr][Port]`。
pub fn write_socks_addr(out: &mut Vec<u8>, target: &Target) {
    out.extend_from_slice(&encode_target_addr(target));
}

/// 建立到代理服务器的连接，可选包一层 TLS。
pub async fn connect_server(
    server: &str,
    port: u16,
    use_tls: bool,
    skip_cert_verify: bool,
) -> anyhow::Result<ProxyStream> {
    let tcp = TcpStream::connect((server, port)).await?;
    if use_tls {
        Ok(ProxyStream::Tls(tls::connect(tcp, server, skip_cert_verify).await?))
    } else {
        Ok(ProxyStream::Tcp(tcp))
    }
}

/// 出站连接：直连/SOCKS5/HTTP/VLESS/Trojan 握手后为明文流，Shadowsocks/VMess 为加密隧道。
pub enum OutboundConn {
    Plain(ProxyStream),
    Shadowsocks(shadowsocks::SsConn),
    Vmess(vmess::VmessConn),
}

impl OutboundConn {
    /// 在客户端与出站连接之间做双向转发。
    pub async fn relay<C>(self, mut client: C) -> anyhow::Result<()>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        crate::core::TRAFFIC.conn_open();
        let result = match self {
            OutboundConn::Plain(mut stream) => {
                let (a, b) = tokio::io::copy_bidirectional(&mut client, &mut stream).await?;
                crate::core::TRAFFIC.add_up(a);
                crate::core::TRAFFIC.add_down(b);
                client.shutdown().await.ok();
                Ok(())
            }
            OutboundConn::Shadowsocks(ss) => ss.relay(client).await,
            OutboundConn::Vmess(vm) => vm.relay(client).await,
        };
        crate::core::TRAFFIC.conn_close();
        result
    }
}

/// 根据节点配置建立到目标地址的出站连接。
pub async fn connect_outbound(proxy: &Proxy, target: &Target) -> anyhow::Result<OutboundConn> {
    match proxy {
        Proxy::Direct { .. } => Ok(OutboundConn::Plain(ProxyStream::Tcp(
            direct::connect(target).await?,
        ))),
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
            Ok(OutboundConn::Plain(ProxyStream::Tcp(
                socks5::connect(&node, target).await?,
            )))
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
            Ok(OutboundConn::Plain(ProxyStream::Tcp(
                http::connect(&node, target).await?,
            )))
        }
        Proxy::Vmess {
            server,
            port,
            uuid,
            security,
            tls,
            skip_cert_verify,
            ..
        } => {
            let node = vmess::VmessNode {
                server: server.clone(),
                port: *port,
                uuid: uuid.clone(),
                security: vmess::VmessSecurity::from_name(security),
                tls: *tls,
                skip_cert_verify: *skip_cert_verify,
            };
            Ok(OutboundConn::Vmess(vmess::VmessConn::connect(&node, target).await?))
        }
        Proxy::Vless {
            server,
            port,
            uuid,
            tls,
            skip_cert_verify,
            ..
        } => {
            let node = vless::VlessNode {
                server: server.clone(),
                port: *port,
                uuid: uuid.clone(),
                tls: *tls,
                skip_cert_verify: *skip_cert_verify,
            };
            Ok(OutboundConn::Plain(vless::connect(&node, target).await?))
        }
        Proxy::Trojan {
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            ..
        } => {
            let node = trojan::TrojanNode {
                server: server.clone(),
                port: *port,
                password: password.clone(),
                sni: sni.clone(),
                skip_cert_verify: *skip_cert_verify,
            };
            Ok(OutboundConn::Plain(trojan::connect(&node, target).await?))
        }
        Proxy::Unsupported { name, kind } => {
            anyhow::bail!("unsupported proxy protocol: {name} ({kind})")
        }
    }
}
