//! Hysteria2 出站协议（QUIC + HTTP/3 认证 + TCPRequest 流）。
//!
//! 参考 Hysteria 2 Protocol Specification：
//! 1. QUIC TLS（ALPN `hysteria2/12`，自签证书跳过校验）
//! 2. HTTP/3 `POST /auth`，`Hysteria-Auth: <password>`，期望 `:status: 233`
//! 3. 每个 TCP 连接开一条 bi stream，发送 `[varint 0x401][varint addr_len][addr][varint pad_len][pad]`
//! 4. 服务端回复 `[u8 status][varint msg_len][msg][varint pad_len][pad]`，status=0 后双向转发

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use super::Target;

#[derive(Debug)]
pub(crate) struct NoCertVerify;

impl ServerCertVerifier for NoCertVerify {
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

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// 编码 RFC 9000 QUIC varint。
pub fn encode_varint(v: u64, out: &mut Vec<u8>) {
    if v < 1 << 6 {
        out.push(v as u8);
    } else if v < 1 << 14 {
        out.push(0x40 | (v >> 8) as u8);
        out.push(v as u8);
    } else if v < 1 << 30 {
        out.push(0x80 | ((v >> 24) & 0x3f) as u8);
        out.push((v >> 16) as u8);
        out.push((v >> 8) as u8);
        out.push(v as u8);
    } else {
        out.push(0xc0 | ((v >> 56) & 0x3f) as u8);
        out.extend_from_slice(&v.to_be_bytes()[1..]);
    }
}

/// 读取 RFC 9000 QUIC varint。
pub async fn read_varint<R: AsyncRead + Unpin>(r: &mut R) -> anyhow::Result<u64> {
    let mut first = [0u8; 1];
    r.read_exact(&mut first).await?;
    let prefix = first[0] >> 6;
    let len = 1usize << prefix;
    let mut buf = [0u8; 8];
    buf[0] = first[0] & 0x3f;
    r.read_exact(&mut buf[1..len]).await?;
    Ok(u64::from_be_bytes(buf) >> (8 * (8 - len)))
}

/// QUIC 双向流（保持 Connection / Endpoint 存活）。
pub struct QuicStream {
    recv: quinn::RecvStream,
    send: quinn::SendStream,
    _conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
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

pub struct Hysteria2Node {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: Option<String>,
    pub obfs: Option<String>,
    pub obfs_password: Option<String>,
    pub down: Option<String>,
}

pub(crate) fn default_provider() -> Arc<rustls::crypto::CryptoProvider> {
    #[allow(deprecated)]
    Arc::new(rustls::crypto::ring::default_provider())
}

/// 把 `up` / `down` 的 Mbps 描述转换为字节/秒（Hysteria-CC-RX 要求 bytes/s）。
pub fn parse_bandwidth_bytes_per_sec(s: &str) -> Option<u64> {
    let lower = s.to_ascii_lowercase();
    let digits: String = lower.chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let mbps: f64 = digits.parse().ok()?;
    if mbps <= 0.0 {
        return None;
    }
    let multiplier = if lower.contains("gbps") || lower.contains("gbit") {
        1000.0
    } else if lower.contains("kbps") || lower.contains("kbit") {
        0.001
    } else {
        1.0
    };
    Some((mbps * multiplier * 1_000_000.0 / 8.0) as u64)
}

/// 建立 Hysteria2 QUIC 连接并返回到目标地址的双向流。
pub async fn connect(node: &Hysteria2Node, target: &Target) -> anyhow::Result<QuicStream> {
    let provider = default_provider();
    let mut rustls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoCertVerify))
        .with_no_client_auth();
    rustls_cfg.alpn_protocols = vec![b"hysteria2/12".to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)?;
    let client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let addr = tokio::net::lookup_host((node.server.as_str(), node.port))
        .await?
        .next()
        .ok_or_else(|| anyhow::anyhow!("resolve hysteria2 server failed"))?;
    let mut endpoint = if node
        .obfs
        .as_deref()
        .is_some_and(|o| o.eq_ignore_ascii_case("salamander"))
    {
        let pwd = node.obfs_password.as_deref().unwrap_or_default();
        if pwd.is_empty() {
            anyhow::bail!("hysteria2 salamander requires obfs-password");
        }
        let sock = crate::net::bind_udp_for(addr).await?;
        let wrapped = Arc::new(salamander::SalamanderUdpSocket::new(sock, pwd));
        quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            wrapped,
            Arc::new(quinn::TokioRuntime),
        )?
    } else {
        let bind: std::net::SocketAddr = if addr.is_ipv6() {
            "[::]:0".parse()?
        } else {
            "0.0.0.0:0".parse()?
        };
        quinn::Endpoint::client(bind)?
    };
    endpoint.set_default_client_config(client_cfg);

    let sni = node.sni.as_deref().unwrap_or(&node.server);
    let conn = endpoint.connect(addr, sni)?.await?;

    // HTTP/3 /auth
    let h3_conn = h3_quinn::Connection::new(conn.clone());
    let (mut driver, mut sender) = h3::client::new(h3_conn).await?;
    tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    });
    let cc_rx = node
        .down
        .as_deref()
        .and_then(parse_bandwidth_bytes_per_sec)
        .unwrap_or(0);
    let mut pad = [0u8; 24];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut pad);
    let padding = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, pad);
    let req = http::Request::builder()
        .method("POST")
        .uri("https://hysteria/auth")
        .header("hysteria-auth", &node.password)
        .header("hysteria-cc-rx", cc_rx.to_string())
        .header("hysteria-padding", padding)
        .body(())?;
    let mut resp_stream = sender.send_request(req).await?;
    let resp = resp_stream.recv_response().await?;
    if resp.status().as_u16() != 233 {
        anyhow::bail!("hysteria2 auth failed: HTTP {}", resp.status());
    }
    drop(resp_stream);
    drop(sender);

    // TCPRequest
    let (mut send, mut recv) = conn.open_bi().await?;
    let authority = format!("{}:{}", target.host, target.port);
    let mut req = Vec::with_capacity(16 + authority.len());
    encode_varint(0x401, &mut req);
    encode_varint(authority.len() as u64, &mut req);
    req.extend_from_slice(authority.as_bytes());
    encode_varint(0, &mut req);
    send.write_all(&req).await?;

    let status = recv.read_u8().await?;
    if status != 0x00 {
        anyhow::bail!("hysteria2 tcp request rejected: status={status}");
    }
    let msg_len = read_varint(&mut recv).await?;
    let mut msg = vec![0u8; msg_len as usize];
    recv.read_exact(&mut msg).await?;
    let pad_len = read_varint(&mut recv).await?;
    let mut pad = vec![0u8; pad_len as usize];
    recv.read_exact(&mut pad).await?;

    Ok(QuicStream {
        recv,
        send,
        _conn: conn,
        _endpoint: endpoint,
    })
}

/// Salamander 混淆层：每个 QUIC UDP 包前加 8 字节随机盐，
/// 用 BLAKE2b-256(obfs_password + salt) 生成的 32 字节循环密钥异或负载。
mod salamander {
    use super::*;
    use blake2::digest::{Update, VariableOutput};
    use blake2::Blake2bVar;
    use quinn::udp::{RecvMeta, Transmit};
    use quinn::{AsyncUdpSocket, UdpPoller};
    use std::future::Future;
    use std::io::IoSliceMut;
    use std::net::SocketAddr;
    use tokio::io::ReadBuf;
    use tokio::net::UdpSocket;

    const SALT_LEN: usize = 8;

    pub fn obfuscate(key: &[u8], salt: &[u8; SALT_LEN], payload: &mut [u8]) {
        let mut hasher = Blake2bVar::new(32).expect("32 is a valid BLAKE2b output size");
        hasher.update(key);
        hasher.update(salt);
        let mut hash = [0u8; 32];
        hasher
            .finalize_variable(&mut hash)
            .expect("output buffer matches digest size");
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= hash[i % 32];
        }
    }

    struct TokioPoller {
        socket: Arc<UdpSocket>,
        fut: std::sync::Mutex<Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send>>>>,
    }

    impl std::fmt::Debug for TokioPoller {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("TokioPoller").finish_non_exhaustive()
        }
    }

    impl UdpPoller for TokioPoller {
        fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let mut guard = self.fut.lock().expect("poller mutex poisoned");
            let fut = guard.get_or_insert_with(|| {
                let sock = self.socket.clone();
                Box::pin(async move { sock.writable().await })
            });
            match fut.as_mut().poll(cx) {
                Poll::Ready(res) => {
                    *guard = None;
                    Poll::Ready(res)
                }
                Poll::Pending => Poll::Pending,
            }
        }
    }

    #[derive(Debug)]
    pub struct SalamanderUdpSocket {
        socket: Arc<UdpSocket>,
        key: Vec<u8>,
    }

    impl SalamanderUdpSocket {
        pub fn new(socket: UdpSocket, password: &str) -> Self {
            Self {
                socket: Arc::new(socket),
                key: password.as_bytes().to_vec(),
            }
        }
    }

    impl AsyncUdpSocket for SalamanderUdpSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(TokioPoller {
                socket: self.socket.clone(),
                fut: std::sync::Mutex::new(None),
            })
        }

        fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
            let mut packet = Vec::with_capacity(SALT_LEN + transmit.contents.len());
            let mut salt = [0u8; SALT_LEN];
            rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut salt);
            packet.extend_from_slice(&salt);
            packet.extend_from_slice(transmit.contents);
            obfuscate(&self.key, &salt, &mut packet[SALT_LEN..]);
            self.socket.try_send_to(&packet, transmit.destination)?;
            Ok(())
        }

        fn poll_recv(
            &self,
            cx: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            if bufs.is_empty() || meta.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let mut tmp = vec![0u8; bufs[0].len()];
            let mut read_buf = ReadBuf::new(&mut tmp);
            let addr = match self.socket.poll_recv_from(cx, &mut read_buf) {
                Poll::Ready(Ok(v)) => v,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            };
            let n = read_buf.filled().len();
            if n <= SALT_LEN || n - SALT_LEN > bufs[0].len() {
                return Poll::Ready(Ok(0));
            }
            let mut salt = [0u8; SALT_LEN];
            salt.copy_from_slice(&tmp[..SALT_LEN]);
            let payload = &mut tmp[SALT_LEN..n];
            obfuscate(&self.key, &salt, payload);
            bufs[0][..payload.len()].copy_from_slice(payload);
            meta[0] = RecvMeta {
                addr,
                len: payload.len(),
                stride: payload.len(),
                ecn: None,
                dst_ip: None,
            };
            Poll::Ready(Ok(1))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            self.socket.local_addr()
        }

        fn max_transmit_segments(&self) -> usize {
            1
        }

        fn max_receive_segments(&self) -> usize {
            1
        }

        fn may_fragment(&self) -> bool {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[tokio::test]
    async fn quic_varint_roundtrip() {
        for v in [0u64, 1, 63, 64, 0x401, 16383, 16384, 1 << 30, 1 << 40] {
            let mut buf = Vec::new();
            encode_varint(v, &mut buf);
            let mut cur = Cursor::new(buf);
            assert_eq!(read_varint(&mut cur).await.unwrap(), v);
        }
    }

    #[test]
    fn salamander_obfuscate_roundtrip() {
        let key = b"cry_me_a_r1ver";
        let salt = [7u8; 8];
        let plain = b"\xc0\x00\x00\x00\x01hello hysteria2 salamander";
        let mut buf = plain.to_vec();
        salamander::obfuscate(key, &salt, &mut buf);
        assert_ne!(&buf, plain);
        salamander::obfuscate(key, &salt, &mut buf);
        assert_eq!(&buf, plain);
    }

    #[test]
    fn bandwidth_parse() {
        assert_eq!(parse_bandwidth_bytes_per_sec("100 Mbps"), Some(12_500_000));
        assert_eq!(parse_bandwidth_bytes_per_sec("50mbps"), Some(6_250_000));
        assert_eq!(parse_bandwidth_bytes_per_sec("1 Gbps"), Some(125_000_000));
        assert_eq!(parse_bandwidth_bytes_per_sec("unknown"), None);
    }
}
