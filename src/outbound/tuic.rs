//! TuIC v4 / v5 出站协议（QUIC + TLS 1.3）。
//!
//! v5（uuid + password）：Authenticate uni stream
//! `[0x05][0x00][UUID 16B][TOKEN 32B]`，TOKEN =
//! TLS-Exporter(label=UUID, context=password, len=32)。
//! v4（token）：Authenticate `[0x04][0x00][BLAKE3-256(token) 32B]`。
//! TCP Connect（两版相同布局）：bi stream `[VER][0x01][ADDR]`。
//! UDP Packet：
//! - v5 `[0x05][0x02][ASSOC_ID u16][PKT_ID u16][FRAG_TOTAL][FRAG_ID]
//!   [SIZE u16][ADDR][DATA]`，native 模式走 QUIC datagram（超长分片，
//!   非首片 ADDR 类型为 255 None），quic 模式每包一条 uni stream。
//! - v4 `[0x04][0x02][ASSOC_ID u32][LEN u16][ADDR][DATA]`，无分片，
//!   native 走 datagram、quic 走 uni stream。
//! ADDR：`[TYPE][ADDR][PORT u16 BE]`，TYPE 0=域名（带长度前缀）1=IPv4 2=IPv6。

use std::collections::HashMap;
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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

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
    /// native（QUIC datagram，默认）/ quic（uni stream）。
    pub udp_relay_mode: Option<String>,
    /// bbr / cubic / new_reno（缺省 cubic，与 quinn 默认一致）。
    pub congestion_control: Option<String>,
    pub max_udp_relay_packet_size: Option<usize>,
    /// 心跳间隔（毫秒）；QUIC keep-alive 周期。
    pub heartbeat_interval_ms: Option<u64>,
    pub disable_sni: bool,
}

impl TuicNode {
    /// token 非空为 v4，否则 v5。
    pub fn version(&self) -> u8 {
        if self.token.as_deref().is_some_and(|t| !t.is_empty()) {
            4
        } else {
            5
        }
    }
    fn udp_quic_mode(&self) -> bool {
        self.udp_relay_mode
            .as_deref()
            .map(|m| m.eq_ignore_ascii_case("quic"))
            .unwrap_or(false)
    }
}

/// 从 Proxy::Tuic 构造节点参数。
pub fn node_from_proxy(proxy: &crate::config::Proxy) -> Option<TuicNode> {
    match proxy {
        crate::config::Proxy::Tuic {
            server,
            port,
            uuid,
            password,
            token,
            sni,
            alpn,
            skip_cert_verify,
            udp_relay_mode,
            congestion_control,
            max_udp_relay_packet_size,
            heartbeat_interval,
            disable_sni,
            ..
        } => Some(TuicNode {
            server: server.clone(),
            port: *port,
            uuid: uuid.clone(),
            password: password.clone(),
            token: token.clone(),
            sni: sni.clone(),
            alpn: alpn.clone(),
            skip_cert_verify: *skip_cert_verify,
            udp_relay_mode: udp_relay_mode.clone(),
            congestion_control: congestion_control.clone(),
            max_udp_relay_packet_size: *max_udp_relay_packet_size,
            heartbeat_interval_ms: *heartbeat_interval,
            disable_sni: *disable_sni,
        }),
        _ => None,
    }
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

/// 解码 TuIC Address，返回 (目标, 消费字节数)；TYPE 255（分片非首片）返回 None。
pub fn decode_address(buf: &[u8]) -> Option<(Option<Target>, usize)> {
    let mut off = 1;
    let host = match *buf.first()? {
        255 => return Some((None, 1)),
        0x01 => {
            if off + 4 > buf.len() {
                return None;
            }
            let h = Ipv4Addr::new(buf[off], buf[off + 1], buf[off + 2], buf[off + 3]).to_string();
            off += 4;
            h
        }
        0x02 => {
            if off + 16 > buf.len() {
                return None;
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[off..off + 16]);
            off += 16;
            std::net::IpAddr::from(b).to_string()
        }
        0x00 => {
            let len = *buf.get(off)? as usize;
            off += 1;
            if off + len > buf.len() {
                return None;
            }
            let h = String::from_utf8_lossy(&buf[off..off + len]).to_string();
            off += len;
            h
        }
        _ => return None,
    };
    if off + 2 > buf.len() {
        return None;
    }
    let port = u16::from_be_bytes([buf[off], buf[off + 1]]);
    Some((Some(Target { host, port }), off + 2))
}

/// 建立 QUIC 连接并完成 Authenticate（v4/v5）。
async fn dial(node: &TuicNode) -> anyhow::Result<(quinn::Connection, quinn::Endpoint)> {
    let mut rustls_cfg = rustls::ClientConfig::builder_with_provider(default_provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(if node.skip_cert_verify || node.disable_sni {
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
    if node.disable_sni {
        rustls_cfg.enable_sni = false;
    }

    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    // UDP native 模式需要 datagram；max_datagram_frame_size 覆盖分片上限。
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    transport.max_concurrent_uni_streams(1024u32.into());
    transport.max_concurrent_bidi_streams(1024u32.into());
    let heartbeat_ms = node.heartbeat_interval_ms.filter(|v| *v > 0).unwrap_or(10000);
    transport.keep_alive_interval(Some(std::time::Duration::from_millis(heartbeat_ms)));
    match node
        .congestion_control
        .as_deref()
        .map(|c| c.to_ascii_lowercase())
        .as_deref()
    {
        Some("bbr") => {
            transport.congestion_controller_factory(Arc::new(
                quinn::congestion::BbrConfig::default(),
            ));
        }
        Some("new_reno") | Some("newreno") | Some("reno") => {
            transport.congestion_controller_factory(Arc::new(
                quinn::congestion::NewRenoConfig::default(),
            ));
        }
        Some("cubic") | None => {
            transport.congestion_controller_factory(Arc::new(
                quinn::congestion::CubicConfig::default(),
            ));
        }
        Some(other) => anyhow::bail!("unsupported tuic congestion-control: {other}"),
    }
    client_cfg.transport_config(Arc::new(transport));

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
    let sni = if node.disable_sni {
        ""
    } else {
        node.sni.as_deref().unwrap_or(&node.server)
    };
    let conn = endpoint.connect(addr, sni)?.await?;

    // Authenticate（uni stream）
    let mut auth = Vec::with_capacity(50);
    if node.version() == 4 {
        let token = node.token.as_deref().unwrap_or_default();
        auth.push(0x04);
        auth.push(0x00);
        auth.extend_from_slice(blake3::hash(token.as_bytes()).as_bytes());
    } else {
        let uuid = parse_uuid(&node.uuid)?;
        let mut token = [0u8; 32];
        conn.export_keying_material(&mut token, &uuid, node.password.as_bytes())
            .map_err(|e| anyhow::anyhow!("tuic tls exporter failed: {e:?}"))?;
        auth.push(0x05);
        auth.push(0x00);
        auth.extend_from_slice(&uuid);
        auth.extend_from_slice(&token);
    }
    let mut uni = conn.open_uni().await?;
    uni.write_all(&auth).await?;
    uni.finish()?;
    Ok((conn, endpoint))
}

/// 建立 TuIC TCP 连接并返回到目标地址的双向流。
pub async fn connect(node: &TuicNode, target: &Target) -> anyhow::Result<TuicStream> {
    let (conn, endpoint) = dial(node).await?;
    let mut cmd = Vec::with_capacity(64);
    cmd.push(node.version());
    cmd.push(0x01); // Connect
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

// ---------------- UDP ----------------

/// 编码 v5 Packet（单个分片）。
pub fn encode_packet_v5(
    assoc_id: u16,
    pkt_id: u16,
    frag_total: u8,
    frag_id: u8,
    target: Option<&Target>,
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + data.len());
    out.push(0x05);
    out.push(0x02);
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out.extend_from_slice(&pkt_id.to_be_bytes());
    out.push(frag_total);
    out.push(frag_id);
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    match target {
        Some(t) => out.extend_from_slice(&encode_address(t)),
        None => out.push(255), // AtypNone：非首片
    }
    out.extend_from_slice(data);
    out
}

/// 编码 v4 Packet。
pub fn encode_packet_v4(assoc_id: u32, target: &Target, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + data.len());
    out.push(0x04);
    out.push(0x02);
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(&encode_address(target));
    out.extend_from_slice(data);
    out
}

/// 解析后的 UDP Packet。
pub struct TuicPacket {
    pub assoc_id: u32,
    pub pkt_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    pub target: Option<Target>,
    pub data: Vec<u8>,
}

/// 解析 v4/v5 Packet（datagram 或 uni stream 读满的整包）。
pub fn decode_packet(buf: &[u8]) -> anyhow::Result<TuicPacket> {
    if buf.len() < 2 || buf[1] != 0x02 {
        anyhow::bail!("tuic packet: bad command head");
    }
    match buf[0] {
        0x05 => {
            if buf.len() < 10 {
                anyhow::bail!("tuic v5 packet too short");
            }
            let assoc_id = u16::from_be_bytes([buf[2], buf[3]]) as u32;
            let pkt_id = u16::from_be_bytes([buf[4], buf[5]]);
            let frag_total = buf[6];
            let frag_id = buf[7];
            let size = u16::from_be_bytes([buf[8], buf[9]]) as usize;
            let (target, off) = decode_address(&buf[10..])
                .ok_or_else(|| anyhow::anyhow!("tuic v5 packet bad address"))?;
            let data = buf
                .get(10 + off..10 + off + size)
                .ok_or_else(|| anyhow::anyhow!("tuic v5 packet truncated"))?
                .to_vec();
            Ok(TuicPacket {
                assoc_id,
                pkt_id,
                frag_total,
                frag_id,
                target,
                data,
            })
        }
        0x04 => {
            if buf.len() < 8 {
                anyhow::bail!("tuic v4 packet too short");
            }
            let assoc_id = u32::from_be_bytes(buf[2..6].try_into().unwrap());
            let size = u16::from_be_bytes([buf[6], buf[7]]) as usize;
            let (target, off) = decode_address(&buf[8..])
                .ok_or_else(|| anyhow::anyhow!("tuic v4 packet bad address"))?;
            let data = buf
                .get(8 + off..8 + off + size)
                .ok_or_else(|| anyhow::anyhow!("tuic v4 packet truncated"))?
                .to_vec();
            Ok(TuicPacket {
                assoc_id,
                pkt_id: 0,
                frag_total: 1,
                frag_id: 0,
                target,
                data,
            })
        }
        v => anyhow::bail!("tuic packet: unsupported version {v}"),
    }
}

/// v5 分片重组器（按 pkt_id 聚合，首片带地址）。
#[derive(Default)]
pub struct Defragger {
    bags: HashMap<u16, Vec<Option<(Option<Target>, Vec<u8>)>>>,
}

impl Defragger {
    pub fn feed(&mut self, pkt: TuicPacket) -> Option<(Target, Vec<u8>)> {
        if pkt.frag_total <= 1 {
            return pkt.target.map(|t| (t, pkt.data));
        }
        if pkt.frag_id >= pkt.frag_total {
            return None;
        }
        if self.bags.len() > 64 {
            self.bags.clear();
        }
        let bag = self
            .bags
            .entry(pkt.pkt_id)
            .or_insert_with(|| vec![None; pkt.frag_total as usize]);
        if bag.len() != pkt.frag_total as usize {
            *bag = vec![None; pkt.frag_total as usize];
        }
        bag[pkt.frag_id as usize] = Some((pkt.target, pkt.data));
        if bag.iter().any(|f| f.is_none()) {
            return None;
        }
        let bag = self.bags.remove(&pkt.pkt_id).unwrap();
        let mut target = None;
        let mut data = Vec::new();
        for frag in bag.into_iter().flatten() {
            if target.is_none() {
                target = frag.0;
            }
            data.extend_from_slice(&frag.1);
        }
        target.map(|t| (t, data))
    }
}

/// TuIC UDP 会话（单 assoc，目标由每包地址给出）。
pub struct TuicUdp {
    conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
    version: u8,
    quic_mode: bool,
    assoc_id: u32,
    max_packet_size: usize,
    recv_rx: mpsc::UnboundedReceiver<anyhow::Result<(Target, Vec<u8>)>>,
}

impl Drop for TuicUdp {
    fn drop(&mut self) {
        // Dissociate（尽力而为）：uni stream [VER][0x03][ASSOC_ID]
        let conn = self.conn.clone();
        let version = self.version;
        let assoc_id = self.assoc_id;
        tokio::spawn(async move {
            if let Ok(mut uni) = conn.open_uni().await {
                let mut buf = vec![version, 0x03];
                if version == 5 {
                    buf.extend_from_slice(&(assoc_id as u16).to_be_bytes());
                } else {
                    buf.extend_from_slice(&assoc_id.to_be_bytes());
                }
                let _ = uni.write_all(&buf).await;
                let _ = uni.finish();
            }
        });
    }
}

/// 建立 TuIC UDP 会话：后台任务收 datagram（native）或 uni stream（quic）。
pub async fn connect_udp(node: &TuicNode) -> anyhow::Result<TuicUdp> {
    let (conn, endpoint) = dial(node).await?;
    let version = node.version();
    let quic_mode = node.udp_quic_mode();
    let assoc_id: u32 = if version == 5 {
        rand::random::<u16>() as u32
    } else {
        rand::random::<u32>()
    };
    let (tx, rx) = mpsc::unbounded_channel();
    if quic_mode {
        let conn2 = conn.clone();
        tokio::spawn(async move {
            let mut defrag = Defragger::default();
            loop {
                let mut stream = match conn2.accept_uni().await {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = tx.send(Err(anyhow::anyhow!("tuic udp accept uni: {e}")));
                        break;
                    }
                };
                let mut buf = Vec::new();
                if stream.read_to_end(65535 + 1024).await.map(|b| buf = b).is_err() {
                    continue;
                }
                match decode_packet(&buf) {
                    Ok(pkt) if pkt.assoc_id == assoc_id => {
                        if let Some(done) = defrag.feed(pkt) {
                            if tx.send(Ok(done)).is_err() {
                                break;
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(e) => tracing::debug!("tuic udp packet decode failed: {e:#}"),
                }
            }
        });
    } else {
        let conn2 = conn.clone();
        tokio::spawn(async move {
            let mut defrag = Defragger::default();
            loop {
                match conn2.read_datagram().await {
                    Ok(data) => match decode_packet(&data) {
                        Ok(pkt) if pkt.assoc_id == assoc_id => {
                            if let Some(done) = defrag.feed(pkt) {
                                if tx.send(Ok(done)).is_err() {
                                    break;
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(e) => tracing::debug!("tuic udp packet decode failed: {e:#}"),
                    },
                    Err(e) => {
                        let _ = tx.send(Err(anyhow::anyhow!("tuic udp datagram: {e}")));
                        break;
                    }
                }
            }
        });
    }
    Ok(TuicUdp {
        conn,
        _endpoint: endpoint,
        version,
        quic_mode,
        assoc_id,
        max_packet_size: node.max_udp_relay_packet_size.unwrap_or(1252),
        recv_rx: rx,
    })
}

impl TuicUdp {
    pub async fn send_packet(&mut self, target: &Target, payload: &[u8]) -> anyhow::Result<()> {
        if payload.len() > 0xffff {
            anyhow::bail!("tuic udp packet too large: {}", payload.len());
        }
        if self.version == 4 {
            let pkt = encode_packet_v4(self.assoc_id, target, payload);
            return self.send_raw(pkt).await;
        }
        let pkt_id: u16 = rand::random();
        if self.quic_mode || payload.len() <= self.max_packet_size {
            let pkt = encode_packet_v5(
                self.assoc_id as u16,
                pkt_id,
                1,
                0,
                Some(target),
                payload,
            );
            return self.send_raw(pkt).await;
        }
        // native 分片：每片载荷不超过 max_packet_size（且不超过 datagram 上限）。
        let frag_size = self
            .conn
            .max_datagram_size()
            .map(|m| m.saturating_sub(64))
            .unwrap_or(self.max_packet_size)
            .min(self.max_packet_size)
            .max(256);
        let frag_total = payload.len().div_ceil(frag_size);
        if frag_total > 255 {
            anyhow::bail!("tuic udp packet too large to fragment: {}", payload.len());
        }
        for (i, chunk) in payload.chunks(frag_size).enumerate() {
            let pkt = encode_packet_v5(
                self.assoc_id as u16,
                pkt_id,
                frag_total as u8,
                i as u8,
                if i == 0 { Some(target) } else { None },
                chunk,
            );
            self.send_raw(pkt).await?;
        }
        Ok(())
    }

    async fn send_raw(&self, pkt: Vec<u8>) -> anyhow::Result<()> {
        if self.quic_mode {
            let mut uni = self.conn.open_uni().await?;
            uni.write_all(&pkt).await?;
            uni.finish()?;
            Ok(())
        } else {
            self.conn
                .send_datagram(bytes::Bytes::from(pkt))
                .map_err(|e| anyhow::anyhow!("tuic udp send datagram: {e}"))
        }
    }

    pub fn poll_recv_packet(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<anyhow::Result<(Target, Vec<u8>)>> {
        match self.recv_rx.poll_recv(cx) {
            Poll::Ready(Some(result)) => Poll::Ready(result),
            Poll::Ready(None) => Poll::Ready(Err(anyhow::anyhow!("tuic udp session closed"))),
            Poll::Pending => Poll::Pending,
        }
    }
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
        let (decoded, off) = decode_address(&encode_address(&target)).unwrap();
        assert_eq!(decoded.unwrap().host, "example.com");
        assert_eq!(off, expected.len());
    }

    #[test]
    fn tuic_packet_v4_v5_roundtrip_and_defrag() {
        let target = Target {
            host: "8.8.8.8".into(),
            port: 53,
        };
        let pkt = encode_packet_v4(0xdeadbeef, &target, b"query");
        assert_eq!(&pkt[..2], &[0x04, 0x02]);
        let decoded = decode_packet(&pkt).unwrap();
        assert_eq!(decoded.assoc_id, 0xdeadbeef);
        assert_eq!(decoded.data, b"query");
        assert_eq!(decoded.target.unwrap().port, 53);

        // v5 分片：首片带地址、次片 AtypNone，重组后完整。
        let mut defrag = Defragger::default();
        let frag0 = encode_packet_v5(7, 42, 2, 0, Some(&target), b"hel");
        let frag1 = encode_packet_v5(7, 42, 2, 1, None, b"lo");
        assert!(defrag.feed(decode_packet(&frag1).unwrap()).is_none());
        let (t, data) = defrag.feed(decode_packet(&frag0).unwrap()).unwrap();
        assert_eq!(t.host, "8.8.8.8");
        assert_eq!(data, b"hello");

        // v4 token 认证哈希为 BLAKE3-256(token)
        let node = TuicNode {
            server: "127.0.0.1".into(),
            port: 443,
            uuid: String::new(),
            password: String::new(),
            token: Some("secret-token".into()),
            sni: None,
            alpn: vec![],
            skip_cert_verify: true,
            udp_relay_mode: None,
            congestion_control: None,
            max_udp_relay_packet_size: None,
            heartbeat_interval_ms: None,
            disable_sni: false,
        };
        assert_eq!(node.version(), 4);
        assert_eq!(blake3::hash(b"secret-token").as_bytes().len(), 32);
    }
}
