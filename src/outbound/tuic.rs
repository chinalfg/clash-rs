//! TuIC v5 出站协议（QUIC + TLS 1.3 + TLS Exporter 认证 + TCP Connect）。
//!
//! 参考 MatsuriDayo/tuic SPEC.md 与 MetaCubeX/mihomo transport/tuic/v5：
//! 1. QUIC TLS 握手（ALPN 默认 h3）
//! 2. 客户端打开 uni stream 发送 Authenticate：`[0x05][0x00][UUID 16B][TOKEN 32B]`
//!    TOKEN = TLS-Exporter(label=UUID, context=password, len=32)
//! 3. 每个 TCP 连接打开 bi stream 发送 Connect：`[0x05][0x01][ADDR]`，随后双向转发

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::client::danger::{
    HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::hysteria2::{default_provider, NoCertVerify};
use super::Target;

/// 严格校验 TuIC 的证书（skip-cert-verify=false 时使用）。
#[derive(Debug)]
struct RootCertVerifier(Arc<rustls::client::WebPkiServerVerifier>);

impl RootCertVerifier {
    fn new() -> anyhow::Result<Self> {
        let roots: rustls::RootCertStore = webpki_roots::TLS_SERVER_ROOTS.iter().cloned().collect();
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            default_provider(),
        )
        .build()
        .map_err(|e| anyhow::anyhow!("tuic root verifier build: {e}"))?;
        Ok(Self(verifier))
    }
}

impl ServerCertVerifier for RootCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.0
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// QUIC 双向流（保持 Connection / Endpoint 存活）。
pub struct TuicStream {
    recv: quinn::RecvStream,
    send: quinn::SendStream,
    _conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
}

impl AsyncRead for TuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::other)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

pub struct TuicNode {
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub password: String,
    pub token: Option<String>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub skip_cert_verify: bool,
}

/// 解析 UUID 为 16 字节。
pub fn parse_uuid(s: &str) -> anyhow::Result<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        anyhow::bail!("invalid tuic uuid: {s}");
    }
    let mut out = [0u8; 16];
    for (i, chunk) in hex.as_bytes().chunks_exact(2).enumerate() {
        let pair = std::str::from_utf8(chunk)?;
        out[i] = u8::from_str_radix(pair, 16)?;
    }
    Ok(out)
}

/// 编码 TuIC Address：`[1B TYPE][ADDRESS][2B BE PORT]`。
pub fn encode_address(target: &Target) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + target.host.len());
    if let Ok(ip) = target.host.parse::<Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = target.host.parse::<Ipv6Addr>() {
        out.push(0x02);
        out.extend_from_slice(&ip.octets());
    } else {
        out.push(0x00);
        let len = target.host.len().min(255);
        out.push(len as u8);
        out.extend_from_slice(&target.host.as_bytes()[..len]);
    }
    out.extend_from_slice(&target.port.to_be_bytes());
    out
}

/// 建立 TuIC v5 QUIC 连接并返回到目标地址的双向流。
pub async fn connect(node: &TuicNode, target: &Target) -> anyhow::Result<TuicStream> {
    if node.token.as_deref().is_some_and(|t| !t.is_empty()) {
        anyhow::bail!("tuic v4 token authentication is not supported; use uuid + password (v5)");
    }
    let uuid = parse_uuid(&node.uuid)?;
    let mut rustls_cfg = rustls::ClientConfig::builder_with_provider(default_provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(if node.skip_cert_verify {
            Arc::new(NoCertVerify) as Arc<dyn ServerCertVerifier>
        } else {
            Arc::new(RootCertVerifier::new()?) as Arc<dyn ServerCertVerifier>
        })
        .with_no_client_auth();
    rustls_cfg.alpn_protocols = if node.alpn.is_empty() {
        vec![b"h3".to_vec()]
    } else {
        node.alpn.iter().map(|s| s.as_bytes().to_vec()).collect()
    };

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)?;
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let addr = tokio::net::lookup_host((node.server.as_str(), node.port))
        .await?
        .next()
        .ok_or_else(|| anyhow::anyhow!("resolve tuic server failed"))?;
    let bind: std::net::SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse()?
    } else {
        "0.0.0.0:0".parse()?
    };
    let mut endpoint = quinn::Endpoint::client(bind)?;
    endpoint.set_default_client_config(client_cfg);
    let sni = node.sni.as_deref().unwrap_or(&node.server);
    let conn = endpoint.connect(addr, sni)?.await?;

    // Authenticate：TOKEN = TLS-Exporter(label=UUID, context=password, len=32)
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, &uuid, node.password.as_bytes())
        .map_err(|e| anyhow::anyhow!("tuic tls exporter failed: {e:?}"))?;
    let mut auth = Vec::with_capacity(50);
    auth.push(0x05);
    auth.push(0x00);
    auth.extend_from_slice(&uuid);
    auth.extend_from_slice(&token);
    let mut uni = conn.open_uni().await?;
    uni.write_all(&auth).await?;
    uni.finish()?;

    // Connect：每个 TCP 连接一条 bi stream
    let mut cmd = Vec::with_capacity(64);
    cmd.push(0x05);
    cmd.push(0x01);
    cmd.extend_from_slice(&encode_address(target));
    let (mut send, recv) = conn.open_bi().await?;
    send.write_all(&cmd).await?;

    Ok(TuicStream {
        recv,
        send,
        _conn: conn,
        _endpoint: endpoint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tuic_uuid_and_address() {
        let uuid = parse_uuid("00000000-0000-0000-0000-000000000001").unwrap();
        assert_eq!(uuid[15], 1);
        assert!(parse_uuid("not-a-uuid").is_err());

        let target = Target {
            host: "example.com".into(),
            port: 443,
        };
        let mut expected = vec![0x00, 11];
        expected.extend_from_slice(b"example.com");
        expected.extend_from_slice(&443u16.to_be_bytes());
        assert_eq!(encode_address(&target), expected);

        let ip_target = Target {
            host: "1.2.3.4".into(),
            port: 80,
        };
        assert_eq!(encode_address(&ip_target), vec![0x01, 1, 2, 3, 4, 0, 80]);
    }
}
