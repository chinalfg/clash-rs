//! TLS 客户端封装（供 Trojan / VMess-TLS / VLESS-TLS 使用）。

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

#[derive(Debug)]
struct NoVerify;

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// 在 TCP 连接上建立 TLS，SNI 使用 `server`。
pub async fn connect(
    stream: TcpStream,
    server: &str,
    skip_cert_verify: bool,
) -> anyhow::Result<TlsStream<TcpStream>> {
    connect_any(stream, server, skip_cert_verify).await
}

/// 在任意异步流上建立 TLS（延迟探测等场景可绕过 TCP 出站连接包装）。
pub async fn connect_any<S>(
    stream: S,
    server: &str,
    skip_cert_verify: bool,
) -> anyhow::Result<TlsStream<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    Ok(connect_any_alpn(stream, server, skip_cert_verify, &[], false)
        .await?
        .0)
}

/// 建立 TLS 并指定 ALPN（空列表表示不发送 ALPN 扩展），返回流与协商出的 ALPN。
/// `max_tls12` 为真时只提供 TLS 1.2（ShadowTLS v1 需要靠明文记录感知握手结束）。
pub async fn connect_any_alpn<S>(
    stream: S,
    server: &str,
    skip_cert_verify: bool,
    alpn: &[String],
    max_tls12: bool,
) -> anyhow::Result<(TlsStream<S>, Option<String>)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions: &[&rustls::SupportedProtocolVersion] = if max_tls12 {
        &[&rustls::version::TLS12]
    } else {
        rustls::DEFAULT_VERSIONS
    };
    let mut config = if skip_cert_verify {
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify))
            .with_no_client_auth()
    } else {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)?
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    if !alpn.is_empty() {
        config.alpn_protocols = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    }
    let connector = TlsConnector::from(Arc::new(config));
    let name = ServerName::try_from(server.to_string())
        .map_err(|e| anyhow::anyhow!("invalid TLS server name {server}: {e}"))?;
    let stream = tokio::time::timeout(crate::net::DIAL_TIMEOUT, connector.connect(name, stream))
        .await
        .map_err(|_| anyhow::anyhow!("tls handshake timeout"))??;
    let negotiated = stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).into_owned());
    Ok((stream, negotiated))
}
