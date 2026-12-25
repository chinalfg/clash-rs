//! Hysteria v1 出站协议（QUIC + 控制流认证，与 hysteria2 不兼容）。
//!
//! 线格式（协议版本 0x03，全部大端）：
//! - 控制流 client hello：`[03][sendBPS u64][recvBPS u64][authLen u16][auth]`，
//!   server hello：`[ok u8][sendBPS][recvBPS][msgLen u16][msg]`。
//! - TCP/UDP 请求流：`[type 0=TCP/1=UDP][hostLen u16][host][port u16]`，
//!   回复 `[ok][udpSessionID u32][msgLen u16][msg]`。
//! - UDP 走 QUIC datagram：`[sessionID u32][hostLen u16][host][port]
//!   [msgID u16][fragID u8][fragCount u8][dataLen u16][data]`，超限分片。
//! - `obfs` 为 XPlus：每包 `[salt16][payload XOR SHA256(key+salt) 循环]`。
//! - `protocol: wechat-video`：每包加 13 字节微信视频伪装头（内层可叠 XPlus）。
//! - `protocol: faketcp` 需要 raw IP socket + iptables 改 TTL，普通应用
//!   进程（含 Android 非 root）无法使用，明确报错不静默降级。
//! - `ports` + `hop-interval`：周期更换本地 socket 与服务端端口（跳端口）。
//! - 拥塞控制用 quinn 默认（Cubic），不复刻参考实现的 Brutal 定速发送；
//!   hello 中的 send/recv BPS 仍按配置如实上报。

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use base64::Engine;
use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use super::hysteria2::{default_provider, NoCertVerify};
use super::Target;
use crate::config::Proxy;

const PROTOCOL_VERSION: u8 = 0x03;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_STREAM_WINDOW: u64 = 15_728_640;
const DEFAULT_CONN_WINDOW: u64 = 67_108_864;

#[derive(Debug, Clone)]
pub struct HysteriaNode {
    pub server: String,
    pub port: Option<u16>,
    pub ports: Option<String>,
    pub protocol: Option<String>,
    pub obfs_protocol: Option<String>,
    pub up: Option<String>,
    pub up_speed: Option<u64>,
    pub down: Option<String>,
    pub down_speed: Option<u64>,
    pub auth: Option<String>,
    pub auth_str: Option<String>,
    pub obfs: Option<String>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub skip_cert_verify: bool,
    pub recv_window_conn: Option<u64>,
    pub recv_window: Option<u64>,
    pub disable_mtu_discovery: bool,
    pub hop_interval: Option<u64>,
    pub fast_open: bool,
}

impl HysteriaNode {
    pub fn protocol(&self) -> String {
        self.obfs_protocol
            .as_deref()
            .filter(|p| !p.trim().is_empty())
            .or_else(|| self.protocol.as_deref().filter(|p| !p.trim().is_empty()))
            .unwrap_or("udp")
            .trim()
            .to_ascii_lowercase()
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        match self.protocol().as_str() {
            "udp" | "wechat-video" => {}
            "faketcp" => anyhow::bail!(
                "hysteria protocol faketcp is not supported: it requires a raw IP socket (CAP_NET_RAW/root) and iptables TTL rules, unavailable to a normal app process; use protocol: udp or wechat-video"
            ),
            other => anyhow::bail!(
                "unsupported hysteria protocol: {other} (supported: udp / wechat-video)"
            ),
        }
        if self.port.is_none() && self.ports.as_deref().is_none_or(|p| p.trim().is_empty()) {
            anyhow::bail!("hysteria node requires port or ports");
        }
        if let Some(ports) = &self.ports {
            parse_ports(ports)?;
        }
        self.speeds()?;
        self.auth_bytes()?;
        Ok(())
    }

    /// (sendBPS, recvBPS)，单位字节/秒。
    pub fn speeds(&self) -> anyhow::Result<(u64, u64)> {
        let up = match self.up_speed.filter(|v| *v > 0) {
            Some(mbps) => mbps * 125_000,
            None => self
                .up
                .as_deref()
                .and_then(parse_bps)
                .ok_or_else(|| anyhow::anyhow!("hysteria requires valid up speed (e.g. \"100 Mbps\")"))?,
        };
        let down = match self.down_speed.filter(|v| *v > 0) {
            Some(mbps) => mbps * 125_000,
            None => self
                .down
                .as_deref()
                .and_then(parse_bps)
                .ok_or_else(|| anyhow::anyhow!("hysteria requires valid down speed (e.g. \"100 Mbps\")"))?,
        };
        Ok((up, down))
    }

    pub fn auth_bytes(&self) -> anyhow::Result<Vec<u8>> {
        if let Some(auth) = self.auth.as_deref().filter(|a| !a.is_empty()) {
            return base64::engine::general_purpose::STANDARD
                .decode(auth.trim())
                .map_err(|e| anyhow::anyhow!("hysteria auth is not valid base64: {e}"));
        }
        Ok(self.auth_str.clone().unwrap_or_default().into_bytes())
    }

    fn cache_key(&self) -> String {
        let mut h = Sha256::new();
        let parts = [
            self.server.clone(),
            format!("{:?}", self.port),
            self.ports.clone().unwrap_or_default(),
            self.protocol(),
            format!("{:?}", self.speeds().unwrap_or_default()),
            self.auth.clone().unwrap_or_default(),
            self.auth_str.clone().unwrap_or_default(),
            self.obfs.clone().unwrap_or_default(),
            self.sni.clone().unwrap_or_default(),
            self.alpn.join(","),
            self.skip_cert_verify.to_string(),
            format!("{:?}/{:?}", self.recv_window_conn, self.recv_window),
            self.disable_mtu_discovery.to_string(),
            format!("{:?}", self.hop_interval),
        ];
        for part in parts {
            h.update(part.as_bytes());
            h.update([0]);
        }
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
}

pub fn node_from_proxy(proxy: &Proxy) -> Option<anyhow::Result<HysteriaNode>> {
    match proxy {
        Proxy::Hysteria {
            server,
            port,
            ports,
            protocol,
            obfs_protocol,
            up,
            up_speed,
            down,
            down_speed,
            auth,
            auth_str,
            obfs,
            sni,
            alpn,
            skip_cert_verify,
            recv_window_conn,
            recv_window,
            disable_mtu_discovery,
            hop_interval,
            fast_open,
            ..
        } => {
            let node = HysteriaNode {
                server: server.clone(),
                port: *port,
                ports: ports.clone(),
                protocol: protocol.clone(),
                obfs_protocol: obfs_protocol.clone(),
                up: up.clone(),
                up_speed: *up_speed,
                down: down.clone(),
                down_speed: *down_speed,
                auth: auth.clone(),
                auth_str: auth_str.clone(),
                obfs: obfs.clone(),
                sni: sni.clone(),
                alpn: alpn.clone(),
                skip_cert_verify: *skip_cert_verify,
                recv_window_conn: *recv_window_conn,
                recv_window: *recv_window,
                disable_mtu_discovery: *disable_mtu_discovery,
                hop_interval: *hop_interval,
                fast_open: *fast_open,
            };
            Some(node.validate().map(|_| node))
        }
        _ => None,
    }
}

/// 解析速率字符串为字节/秒（mihomo StringToBps 语义，另容忍小数）。
pub fn parse_bps(s: &str) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(v) = s.parse::<u64>() {
        // 无单位按 Mbps。
        return Some(v * 125_000);
    }
    let num_end = s
        .find(|c: char| !(c.is_ascii_digit() || c == '.'))
        .unwrap_or(s.len());
    let value: f64 = s[..num_end].parse().ok()?;
    let unit = s[num_end..].trim();
    // Bps（大写 B）为字节/秒，bps 为比特/秒，大小写敏感。
    let (mult, bits) = match unit {
        "TBps" => (1e12, false),
        "GBps" => (1e9, false),
        "MBps" => (1e6, false),
        "KBps" => (1e3, false),
        "Bps" => (1.0, false),
        _ => match unit.to_ascii_lowercase().as_str() {
            "tbps" => (1e12, true),
            "gbps" => (1e9, true),
            "mbps" => (1e6, true),
            "kbps" => (1e3, true),
            "bps" => (1.0, true),
            _ => return None,
        },
    };
    let bytes = if bits { value * mult / 8.0 } else { value * mult };
    if bytes <= 0.0 {
        None
    } else {
        Some(bytes as u64)
    }
}

/// 解析 ports 跳端口列表："443,8443-8450"。
pub fn parse_ports(s: &str) -> anyhow::Result<Vec<u16>> {
    let mut ports = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((a, b)) = part.split_once('-') {
            let start: u16 = a
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid hysteria ports: {s}"))?;
            let end: u16 = b
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid hysteria ports: {s}"))?;
            let (lo, hi) = if start <= end { (start, end) } else { (end, start) };
            if lo == 0 {
                anyhow::bail!("invalid hysteria ports: {s}");
            }
            ports.extend(lo..=hi);
        } else {
            let port: u16 = part
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid hysteria ports: {s}"))?;
            if port == 0 {
                anyhow::bail!("invalid hysteria ports: {s}");
            }
            ports.push(port);
        }
    }
    if ports.is_empty() {
        anyhow::bail!("invalid hysteria ports: {s}");
    }
    Ok(ports)
}

// ---------------------------------------------------------------------------
// 报文编解码
// ---------------------------------------------------------------------------

pub fn encode_client_hello(send_bps: u64, recv_bps: u64, auth: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(19 + auth.len());
    buf.push(PROTOCOL_VERSION);
    buf.extend(send_bps.to_be_bytes());
    buf.extend(recv_bps.to_be_bytes());
    buf.extend((auth.len() as u16).to_be_bytes());
    buf.extend_from_slice(auth);
    buf
}

pub fn encode_request(udp: bool, host: &str, port: u16) -> Vec<u8> {
    let mut buf = Vec::with_capacity(5 + host.len());
    buf.push(if udp { 1 } else { 0 });
    buf.extend((host.len() as u16).to_be_bytes());
    buf.extend(host.as_bytes());
    buf.extend(port.to_be_bytes());
    buf
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpMessage {
    pub session_id: u32,
    pub host: String,
    pub port: u16,
    pub msg_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub data: Vec<u8>,
}

fn take_slice<'a>(data: &'a [u8], off: &mut usize, n: usize) -> anyhow::Result<&'a [u8]> {
    if *off + n > data.len() {
        anyhow::bail!("hysteria udp message truncated");
    }
    let s = &data[*off..*off + n];
    *off += n;
    Ok(s)
}

impl UdpMessage {
    pub fn header_size(&self) -> usize {
        4 + 2 + self.host.len() + 2 + 2 + 1 + 1 + 2
    }

    pub fn pack(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(self.header_size() + self.data.len());
        buf.extend(self.session_id.to_be_bytes());
        buf.extend((self.host.len() as u16).to_be_bytes());
        buf.extend(self.host.as_bytes());
        buf.extend(self.port.to_be_bytes());
        buf.extend(self.msg_id.to_be_bytes());
        buf.push(self.frag_id);
        buf.push(self.frag_count);
        buf.extend((self.data.len() as u16).to_be_bytes());
        buf.extend_from_slice(&self.data);
        buf
    }

    pub fn unpack(data: &[u8]) -> anyhow::Result<Self> {
        let mut off = 0usize;
        let session_id = u32::from_be_bytes(take_slice(data, &mut off, 4)?.try_into().unwrap());
        let host_len = u16::from_be_bytes(take_slice(data, &mut off, 2)?.try_into().unwrap()) as usize;
        let host = String::from_utf8_lossy(take_slice(data, &mut off, host_len)?).to_string();
        let port = u16::from_be_bytes(take_slice(data, &mut off, 2)?.try_into().unwrap());
        let msg_id = u16::from_be_bytes(take_slice(data, &mut off, 2)?.try_into().unwrap());
        let frag_id = take_slice(data, &mut off, 1)?[0];
        let frag_count = take_slice(data, &mut off, 1)?[0];
        let data_len = u16::from_be_bytes(take_slice(data, &mut off, 2)?.try_into().unwrap()) as usize;
        let payload = take_slice(data, &mut off, data_len)?;
        if off != data.len() {
            anyhow::bail!("hysteria udp message length mismatch");
        }
        Ok(Self {
            session_id,
            host,
            port,
            msg_id,
            frag_id,
            frag_count,
            data: payload.to_vec(),
        })
    }
}

/// 把 UDP 消息切成不超过 max_size 的分片（不需分片时原样返回一条）。
pub fn fragment_message(msg: UdpMessage, max_size: usize) -> anyhow::Result<Vec<UdpMessage>> {
    if msg.header_size() + msg.data.len() <= max_size {
        return Ok(vec![msg]);
    }
    let max_payload = max_size
        .checked_sub(msg.header_size())
        .filter(|v| *v > 0)
        .ok_or_else(|| anyhow::anyhow!("hysteria datagram max size too small"))?;
    let frag_count = msg.data.len().div_ceil(max_payload);
    if frag_count > 255 {
        anyhow::bail!("hysteria udp payload too large to fragment");
    }
    let mut out = Vec::with_capacity(frag_count);
    for (i, chunk) in msg.data.chunks(max_payload).enumerate() {
        out.push(UdpMessage {
            session_id: msg.session_id,
            host: msg.host.clone(),
            port: msg.port,
            msg_id: msg.msg_id,
            frag_id: i as u8,
            frag_count: frag_count as u8,
            data: chunk.to_vec(),
        });
    }
    Ok(out)
}

struct FragEntry {
    frags: Vec<Option<Vec<u8>>>,
    count: usize,
    at: Instant,
}

/// 分片重组（按 session/msg/host/port 分键，过期清理）。
#[derive(Default)]
pub struct Defragger {
    entries: HashMap<(u32, u16, String, u16), FragEntry>,
}

impl Defragger {
    pub fn feed(&mut self, msg: UdpMessage) -> Option<UdpMessage> {
        if msg.frag_count <= 1 {
            return Some(msg);
        }
        if msg.frag_id >= msg.frag_count {
            return None;
        }
        // 清理 10 秒前的未完成分片，避免无界增长。
        self.entries.retain(|_, e| e.at.elapsed() < Duration::from_secs(10));
        let key = (msg.session_id, msg.msg_id, msg.host.clone(), msg.port);
        let entry = self.entries.entry(key.clone()).or_insert_with(|| FragEntry {
            frags: vec![None; msg.frag_count as usize],
            count: 0,
            at: Instant::now(),
        });
        if entry.frags.len() != msg.frag_count as usize {
            *entry = FragEntry {
                frags: vec![None; msg.frag_count as usize],
                count: 0,
                at: Instant::now(),
            };
        }
        let slot = &mut entry.frags[msg.frag_id as usize];
        if slot.is_none() {
            *slot = Some(msg.data.clone());
            entry.count += 1;
        }
        if entry.count == entry.frags.len() {
            let entry = self.entries.remove(&key).unwrap();
            let mut data = Vec::new();
            for frag in entry.frags {
                data.extend(frag.unwrap_or_default());
            }
            return Some(UdpMessage {
                frag_id: 0,
                frag_count: 1,
                data,
                ..msg
            });
        }
        None
    }
}

// ---------------------------------------------------------------------------
// XPlus / wechat 变换与 QUIC UDP socket 包装
// ---------------------------------------------------------------------------

/// XPlus 混淆：`SHA256(key || salt)` 循环异或。
pub fn xplus_xor(key: &[u8], salt: &[u8; 16], payload: &mut [u8]) {
    let mut hasher = Sha256::new();
    hasher.update(key);
    hasher.update(salt);
    let hash = hasher.finalize();
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= hash[i % 32];
    }
}

const WECHAT_HEADER_LEN: usize = 13;

struct HopState {
    current: Arc<UdpSocket>,
    prev: Option<Arc<UdpSocket>>,
    server_ports: Vec<u16>,
    addr_index: usize,
    closed: bool,
}

struct HySocket {
    single: Option<Arc<UdpSocket>>,
    hop: Option<Arc<Mutex<HopState>>>,
    obfs_key: Option<Vec<u8>>,
    wechat: bool,
    wechat_sn: AtomicU32,
    server_addr: SocketAddr,
}

impl std::fmt::Debug for HySocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HySocket")
            .field("server_addr", &self.server_addr)
            .field("wechat", &self.wechat)
            .field("obfs", &self.obfs_key.is_some())
            .field("hop", &self.hop.is_some())
            .finish()
    }
}

struct HyPoller {
    socket: Arc<HySocket>,
    fut: Mutex<Option<Pin<Box<dyn std::future::Future<Output = io::Result<()>> + Send>>>>,
}

impl std::fmt::Debug for HyPoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HyPoller").finish_non_exhaustive()
    }
}

impl UdpPoller for HyPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut guard = self.fut.lock().expect("poller mutex poisoned");
        let fut = guard.get_or_insert_with(|| {
            let sock = self.socket.clone();
            Box::pin(async move {
                // 等当前 socket 可写（跳端口后下一次 poll 重新取）。
                let current = sock.current_socket();
                current.writable().await
            })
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

impl HySocket {
    fn current_socket(&self) -> Arc<UdpSocket> {
        if let Some(hop) = &self.hop {
            hop.lock().expect("hop mutex").current.clone()
        } else {
            self.single.clone().expect("single socket")
        }
    }

    fn transform_send(&self, payload: &[u8]) -> Vec<u8> {
        let mut body = payload.to_vec();
        if let Some(key) = &self.obfs_key {
            let mut salt = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut salt);
            xplus_xor(key, &salt, &mut body);
            let mut out = Vec::with_capacity(16 + body.len());
            out.extend_from_slice(&salt);
            out.extend_from_slice(&body);
            body = out;
        }
        if self.wechat {
            let sn = self.wechat_sn.fetch_add(1, Ordering::Relaxed);
            let mut out = Vec::with_capacity(WECHAT_HEADER_LEN + body.len());
            out.extend([0xa1, 0x08]);
            out.extend(sn.to_be_bytes());
            out.extend([0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
            out.extend_from_slice(&body);
            body = out;
        }
        body
    }

    fn transform_recv(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let mut body = packet;
        if self.wechat {
            if body.len() <= WECHAT_HEADER_LEN {
                return None;
            }
            body = &body[WECHAT_HEADER_LEN..];
        }
        if let Some(key) = &self.obfs_key {
            if body.len() <= 16 {
                return None;
            }
            let mut salt = [0u8; 16];
            salt.copy_from_slice(&body[..16]);
            let mut payload = body[16..].to_vec();
            xplus_xor(key, &salt, &mut payload);
            return Some(payload);
        }
        Some(body.to_vec())
    }
}

impl AsyncUdpSocket for HySocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(HyPoller {
            socket: self,
            fut: Mutex::new(None),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let packet = self.transform_send(transmit.contents);
        if let Some(hop) = &self.hop {
            let (socket, port) = {
                let state = hop.lock().expect("hop mutex");
                if state.closed {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, "hysteria hop closed"));
                }
                (
                    state.current.clone(),
                    state.server_ports[state.addr_index % state.server_ports.len()],
                )
            };
            let mut dest = transmit.destination;
            dest.set_port(port);
            socket.try_send_to(&packet, dest)?;
        } else {
            self.current_socket()
                .try_send_to(&packet, transmit.destination)?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // 收集要 poll 的 socket（跳端口时含上一代，避免切换丢包）。
        let sockets: Vec<Arc<UdpSocket>> = if let Some(hop) = &self.hop {
            let state = hop.lock().expect("hop mutex");
            let mut v = vec![state.current.clone()];
            if let Some(prev) = &state.prev {
                v.push(prev.clone());
            }
            v
        } else {
            vec![self.current_socket()]
        };
        for socket in &sockets {
            let mut tmp = vec![0u8; 65535];
            let mut rb = ReadBuf::new(&mut tmp);
            match socket.poll_recv_from(cx, &mut rb) {
                Poll::Ready(Ok(_addr)) => {
                    let packet = rb.filled();
                    let Some(payload) = self.transform_recv(packet) else {
                        // 无效包静默丢弃，继续等下一包。
                        return Poll::Ready(Ok(0));
                    };
                    if payload.len() > bufs[0].len() {
                        return Poll::Ready(Ok(0));
                    }
                    bufs[0][..payload.len()].copy_from_slice(&payload);
                    meta[0] = RecvMeta {
                        // 路径地址归一到服务端地址，跳端口不触发 QUIC 路径迁移误判。
                        addr: self.server_addr,
                        len: payload.len(),
                        stride: payload.len(),
                        ecn: None,
                        dst_ip: None,
                    };
                    return Poll::Ready(Ok(1));
                }
                Poll::Ready(Err(e)) => {
                    if e.kind() == io::ErrorKind::WouldBlock {
                        continue;
                    }
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => continue,
            }
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.current_socket().local_addr()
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

fn spawn_hop_task(hop: Weak<Mutex<HopState>>, server_addr: SocketAddr, interval: Duration) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            let Some(hop) = hop.upgrade() else { break };
            let new_socket = match crate::net::bind_udp_for(server_addr).await {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    tracing::debug!("hysteria hop bind failed: {e}");
                    continue;
                }
            };
            let mut state = hop.lock().expect("hop mutex");
            if state.closed {
                break;
            }
            state.prev = Some(state.current.clone());
            state.current = new_socket;
            state.addr_index =
                (rand::thread_rng().next_u32() as usize) % state.server_ports.len();
        }
    });
}

// ---------------------------------------------------------------------------
// 客户端连接（共享 QUIC 连接 + datagram 分发）
// ---------------------------------------------------------------------------

struct HyClient {
    conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
    _control_send: Mutex<Option<quinn::SendStream>>,
    udp_sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<UdpMessage>>>>,
}

fn cache() -> &'static Mutex<HashMap<String, Arc<HyClient>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<HyClient>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn connect_client(node: &HysteriaNode) -> anyhow::Result<Arc<HyClient>> {
    node.validate()?;
    let ports = match &node.ports {
        Some(p) => parse_ports(p)?,
        None => vec![node.port.unwrap()],
    };
    let initial_port = if node.ports.is_some() {
        ports[(rand::thread_rng().next_u32() as usize) % ports.len()]
    } else {
        ports[0]
    };
    let server_ip = crate::config::resolve_host(&node.server).await?;
    let server_addr = SocketAddr::new(server_ip, initial_port);
    let udp = crate::net::bind_udp_for(server_addr).await?;
    let (single, hop) = if node.ports.is_some() {
        let state = Arc::new(Mutex::new(HopState {
            current: Arc::new(udp),
            prev: None,
            server_ports: ports.clone(),
            addr_index: ports.iter().position(|p| *p == initial_port).unwrap_or(0),
            closed: false,
        }));
        let interval = Duration::from_secs(node.hop_interval.filter(|v| *v > 0).unwrap_or(10));
        spawn_hop_task(Arc::downgrade(&state), server_addr, interval);
        (None, Some(state))
    } else {
        (Some(Arc::new(udp)), None)
    };
    let socket = Arc::new(HySocket {
        single,
        hop,
        obfs_key: node
            .obfs
            .as_deref()
            .filter(|o| !o.is_empty())
            .map(|o| o.as_bytes().to_vec()),
        wechat: node.protocol() == "wechat-video",
        wechat_sn: AtomicU32::new(rand::thread_rng().next_u32() & 0xffff),
        server_addr,
    });
    connect_client_with_socket(node, socket, server_addr).await
}

/// 在给定抽象 UDP socket 上建立 QUIC 连接并完成控制流认证
/// （真实路径传 HySocket；测试传内存 socket 绕开本机 UDP sendto 限制）。
async fn connect_client_with_socket(
    node: &HysteriaNode,
    socket: Arc<dyn AsyncUdpSocket>,
    server_addr: SocketAddr,
) -> anyhow::Result<Arc<HyClient>> {
    let provider = default_provider();
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?;
    let mut rustls_cfg = if node.skip_cert_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerify))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            })
            .with_no_client_auth()
    };
    rustls_cfg.alpn_protocols = if node.alpn.is_empty() {
        vec![b"hysteria".to_vec()]
    } else {
        node.alpn.iter().map(|a| a.as_bytes().to_vec()).collect()
    };
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(rustls_cfg)?;
    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    let stream_window = node
        .recv_window_conn
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_STREAM_WINDOW);
    let conn_window = node
        .recv_window
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_CONN_WINDOW);
    transport.stream_receive_window(quinn::VarInt::from_u64(stream_window)?);
    transport.receive_window(quinn::VarInt::from_u64(conn_window)?);
    transport.datagram_receive_buffer_size(Some(16 * 1024 * 1024));
    transport.datagram_send_buffer_size(16 * 1024 * 1024);
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    if node.disable_mtu_discovery {
        transport.mtu_discovery_config(None);
    }
    client_cfg.transport_config(Arc::new(transport));

    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        None,
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(client_cfg);

    let sni = node
        .sni
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&node.server);
    let conn = tokio::time::timeout(HANDSHAKE_TIMEOUT, endpoint.connect(server_addr, sni)?)
        .await
        .map_err(|_| anyhow::anyhow!("hysteria quic handshake timed out"))?
        .map_err(|e| anyhow::anyhow!("hysteria quic connect failed: {e}"))?;

    // 控制流认证。
    let (send_bps, recv_bps) = node.speeds()?;
    let auth = node.auth_bytes()?;
    let (mut control_send, mut control_recv) = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        conn.open_bi(),
    )
    .await
    .map_err(|_| anyhow::anyhow!("hysteria control stream timed out"))?
    .map_err(|e| anyhow::anyhow!("hysteria control stream failed: {e}"))?;
    control_send
        .write_all(&encode_client_hello(send_bps, recv_bps, &auth))
        .await?;
    control_send.flush().await?;
    let mut head = [0u8; 19];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, control_recv.read_exact(&mut head))
        .await
        .map_err(|_| anyhow::anyhow!("hysteria server hello timed out"))??;
    let msg_len = u16::from_be_bytes([head[17], head[18]]) as usize;
    let mut msg = vec![0u8; msg_len];
    if msg_len > 0 {
        control_recv.read_exact(&mut msg).await?;
    }
    if head[0] != 1 {
        conn.close(quinn::VarInt::from_u32(2), b"auth error");
        anyhow::bail!(
            "hysteria auth failed: {}",
            String::from_utf8_lossy(&msg)
        );
    }
    // 控制流保持打开并排空（服务端不应再发数据）。
    tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        loop {
            match control_recv.read(&mut buf).await {
                Ok(Some(_)) => continue,
                _ => break,
            }
        }
    });

    let udp_sessions: Arc<Mutex<HashMap<u32, mpsc::Sender<UdpMessage>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    // datagram 分发任务。
    {
        let conn = conn.clone();
        let sessions = udp_sessions.clone();
        tokio::spawn(async move {
            let mut defragger = Defragger::default();
            loop {
                let data = match conn.read_datagram().await {
                    Ok(d) => d,
                    Err(_) => break,
                };
                let Ok(msg) = UdpMessage::unpack(&data) else {
                    continue;
                };
                let Some(msg) = defragger.feed(msg) else {
                    continue;
                };
                let sender = sessions
                    .lock()
                    .ok()
                    .and_then(|map| map.get(&msg.session_id).cloned());
                if let Some(sender) = sender {
                    let _ = sender.try_send(msg);
                }
            }
        });
    }

    Ok(Arc::new(HyClient {
        conn,
        _endpoint: endpoint,
        _control_send: Mutex::new(Some(control_send)),
        udp_sessions,
    }))
}

async fn get_client(node: &HysteriaNode) -> anyhow::Result<Arc<HyClient>> {
    let key = node.cache_key();
    if let Some(client) = cache().lock().ok().and_then(|map| map.get(&key).cloned()) {
        if client.conn.close_reason().is_none() {
            return Ok(client);
        }
        if let Ok(mut map) = cache().lock() {
            map.remove(&key);
        }
    }
    let client = connect_client(node).await?;
    if let Ok(mut map) = cache().lock() {
        map.insert(key, client.clone());
    }
    Ok(client)
}

fn evict_client(node: &HysteriaNode) {
    if let Ok(mut map) = cache().lock() {
        map.remove(&node.cache_key());
    }
}

async fn read_server_response(
    recv: &mut quinn::RecvStream,
) -> anyhow::Result<(bool, u32, String)> {
    let mut head = [0u8; 7];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, recv.read_exact(&mut head))
        .await
        .map_err(|_| anyhow::anyhow!("hysteria request response timed out"))??;
    let msg_len = u16::from_be_bytes([head[5], head[6]]) as usize;
    let mut msg = vec![0u8; msg_len];
    if msg_len > 0 {
        recv.read_exact(&mut msg).await?;
    }
    Ok((
        head[0] == 1,
        u32::from_be_bytes([head[1], head[2], head[3], head[4]]),
        String::from_utf8_lossy(&msg).to_string(),
    ))
}

// ---------------------------------------------------------------------------
// TCP 流
// ---------------------------------------------------------------------------

pub struct HyStream {
    recv: quinn::RecvStream,
    send: quinn::SendStream,
    _client: Arc<HyClient>,
    /// fast-open：回复尚未读取，首读时先消费回复头。
    pending_response: bool,
    response_buf: Vec<u8>,
    response_msg_len: Option<usize>,
}

impl AsyncRead for HyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pending_response {
            // 先凑齐 7 字节回复头，再凑齐消息体，然后才交付应用数据。
            let need = match self.response_msg_len {
                None => 7,
                Some(msg_len) => 7 + msg_len,
            };
            while self.response_buf.len() < need {
                let mut tmp = [0u8; 512];
                let want = (need - self.response_buf.len()).min(tmp.len());
                let mut rb = ReadBuf::new(&mut tmp[..want]);
                match Pin::new(&mut self.recv).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        if rb.filled().is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "hysteria stream closed before response",
                            )));
                        }
                        self.response_buf.extend_from_slice(rb.filled());
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
                if self.response_msg_len.is_none() && self.response_buf.len() >= 7 {
                    self.response_msg_len =
                        Some(u16::from_be_bytes([self.response_buf[5], self.response_buf[6]]) as usize);
                }
            }
            let ok = self.response_buf[0] == 1;
            let msg = String::from_utf8_lossy(&self.response_buf[7..]).to_string();
            self.pending_response = false;
            self.response_buf.clear();
            if !ok {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("hysteria connection rejected: {msg}"),
                )));
            }
        }
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for HyStream {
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

/// 建立 Hysteria v1 TCP 连接到 target。
pub async fn connect(node: &HysteriaNode, target: &Target) -> anyhow::Result<meta_protocol::BoxStream> {
    node.validate()?;
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 0..2 {
        let client = get_client(node).await?;
        match open_tcp_stream(&client, node, target).await {
            Ok(stream) => return Ok(Box::new(stream)),
            Err(e) => {
                last_err = Some(e);
                if attempt == 0 {
                    // 共享连接可能已死，逐出后重连一次。
                    evict_client(node);
                    continue;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("hysteria connect failed")))
}

async fn open_tcp_stream(
    client: &Arc<HyClient>,
    node: &HysteriaNode,
    target: &Target,
) -> anyhow::Result<HyStream> {
    let (mut send, mut recv) = tokio::time::timeout(HANDSHAKE_TIMEOUT, client.conn.open_bi())
        .await
        .map_err(|_| anyhow::anyhow!("hysteria open stream timed out"))?
        .map_err(|e| anyhow::anyhow!("hysteria open stream failed: {e}"))?;
    send.write_all(&encode_request(false, &target.host, target.port))
        .await?;
    send.flush().await?;
    if node.fast_open {
        return Ok(HyStream {
            recv,
            send,
            _client: client.clone(),
            pending_response: true,
            response_buf: Vec::new(),
            response_msg_len: None,
        });
    }
    let (ok, _session, msg) = read_server_response(&mut recv).await?;
    if !ok {
        anyhow::bail!("hysteria connection rejected: {msg}");
    }
    Ok(HyStream {
        recv,
        send,
        _client: client.clone(),
        pending_response: false,
        response_buf: Vec::new(),
        response_msg_len: None,
    })
}

// ---------------------------------------------------------------------------
// UDP 会话
// ---------------------------------------------------------------------------

pub struct HyUdp {
    client: Arc<HyClient>,
    session_id: u32,
    rx: mpsc::Receiver<UdpMessage>,
    msg_counter: u16,
    _stream_send: quinn::SendStream,
}

impl Drop for HyUdp {
    fn drop(&mut self) {
        if let Ok(mut map) = self.client.udp_sessions.lock() {
            map.remove(&self.session_id);
        }
        // _stream_send drop 关闭请求流，服务端随之结束 UDP 会话。
    }
}

impl HyUdp {
    pub async fn send_packet(&mut self, target: &Target, payload: &[u8]) -> anyhow::Result<()> {
        self.msg_counter = self.msg_counter.wrapping_add(1);
        if self.msg_counter == 0 {
            self.msg_counter = 1;
        }
        let msg = UdpMessage {
            session_id: self.session_id,
            host: target.host.clone(),
            port: target.port,
            msg_id: self.msg_counter,
            frag_id: 0,
            frag_count: 1,
            data: payload.to_vec(),
        };
        let max_size = self
            .client
            .conn
            .max_datagram_size()
            .ok_or_else(|| anyhow::anyhow!("hysteria peer does not support QUIC datagrams"))?;
        for frag in fragment_message(msg, max_size)? {
            self.client
                .conn
                .send_datagram(bytes::Bytes::from(frag.pack()))
                .map_err(|e| anyhow::anyhow!("hysteria send datagram failed: {e}"))?;
        }
        Ok(())
    }

    pub async fn recv_packet(&mut self) -> anyhow::Result<(Target, Vec<u8>)> {
        std::future::poll_fn(|cx| self.poll_recv_packet(cx)).await
    }

    pub fn poll_recv_packet(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<anyhow::Result<(Target, Vec<u8>)>> {
        match self.rx.poll_recv(cx) {
            std::task::Poll::Ready(Some(msg)) => std::task::Poll::Ready(Ok((
                Target {
                    host: msg.host,
                    port: msg.port,
                },
                msg.data,
            ))),
            std::task::Poll::Ready(None) => std::task::Poll::Ready(Err(anyhow::anyhow!(
                "hysteria udp session closed"
            ))),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

/// 建立 Hysteria v1 UDP 会话。
pub async fn connect_udp(node: &HysteriaNode) -> anyhow::Result<HyUdp> {
    node.validate()?;
    let mut last_err: Option<anyhow::Error> = None;
    for attempt in 0..2 {
        let client = get_client(node).await?;
        match open_udp_session(&client).await {
            Ok(udp) => return Ok(udp),
            Err(e) => {
                last_err = Some(e);
                if attempt == 0 {
                    evict_client(node);
                    continue;
                }
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("hysteria udp connect failed")))
}

async fn open_udp_session(client: &Arc<HyClient>) -> anyhow::Result<HyUdp> {
    let (mut send, mut recv) = tokio::time::timeout(HANDSHAKE_TIMEOUT, client.conn.open_bi())
        .await
        .map_err(|_| anyhow::anyhow!("hysteria open udp stream timed out"))?
        .map_err(|e| anyhow::anyhow!("hysteria open udp stream failed: {e}"))?;
    send.write_all(&encode_request(true, "", 0)).await?;
    send.flush().await?;
    let (ok, session_id, msg) = read_server_response(&mut recv).await?;
    if !ok {
        anyhow::bail!("hysteria udp rejected: {msg}");
    }
    let (tx, rx) = mpsc::channel::<UdpMessage>(1024);
    if let Ok(mut map) = client.udp_sessions.lock() {
        map.insert(session_id, tx);
    }
    // 持有请求流并排空；流关闭即注销会话。
    {
        let sessions = client.udp_sessions.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                match recv.read(&mut buf).await {
                    Ok(Some(_)) => continue,
                    _ => break,
                }
            }
            if let Ok(mut map) = sessions.lock() {
                map.remove(&session_id);
            }
        });
    }
    Ok(HyUdp {
        client: client.clone(),
        session_id,
        rx,
        msg_counter: (rand::thread_rng().next_u32() & 0x7fff) as u16,
        _stream_send: send,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[test]
    fn bps_parsing() {
        assert_eq!(parse_bps("100 Mbps"), Some(12_500_000));
        assert_eq!(parse_bps("100"), Some(12_500_000));
        assert_eq!(parse_bps("1 Gbps"), Some(125_000_000));
        assert_eq!(parse_bps("500 Kbps"), Some(62_500));
        assert_eq!(parse_bps("100 MBps"), Some(100_000_000));
        assert_eq!(parse_bps("50mbps"), Some(6_250_000));
        assert_eq!(parse_bps(""), None);
        assert_eq!(parse_bps("fast"), None);
    }

    #[test]
    fn ports_parsing() {
        assert_eq!(parse_ports("443").unwrap(), vec![443]);
        assert_eq!(parse_ports("443,8443-8445").unwrap(), vec![443, 8443, 8444, 8445]);
        assert!(parse_ports("0").is_err());
        assert!(parse_ports("abc").is_err());
    }

    #[test]
    fn hello_and_request_layout() {
        let hello = encode_client_hello(1000, 2000, b"auth");
        assert_eq!(hello[0], 3);
        assert_eq!(u64::from_be_bytes(hello[1..9].try_into().unwrap()), 1000);
        assert_eq!(u64::from_be_bytes(hello[9..17].try_into().unwrap()), 2000);
        assert_eq!(u16::from_be_bytes(hello[17..19].try_into().unwrap()), 4);
        assert_eq!(&hello[19..], b"auth");
        let req = encode_request(false, "example.com", 443);
        assert_eq!(req[0], 0);
        assert_eq!(u16::from_be_bytes(req[1..3].try_into().unwrap()), 11);
        assert_eq!(&req[3..14], b"example.com");
        assert_eq!(u16::from_be_bytes(req[14..16].try_into().unwrap()), 443);
    }

    #[test]
    fn udp_message_codec_and_fragmentation() {
        let msg = UdpMessage {
            session_id: 42,
            host: "1.2.3.4".into(),
            port: 53,
            msg_id: 7,
            frag_id: 0,
            frag_count: 1,
            data: vec![9u8; 3000],
        };
        let packed = msg.pack();
        assert_eq!(UdpMessage::unpack(&packed).unwrap(), msg);
        let frags = fragment_message(msg.clone(), 1200).unwrap();
        assert!(frags.len() >= 3);
        assert!(frags.iter().all(|f| f.pack().len() <= 1200));
        let mut defragger = Defragger::default();
        let mut out = None;
        // 乱序喂入分片。
        for frag in frags.into_iter().rev() {
            out = defragger.feed(frag).or(out);
        }
        let assembled = out.unwrap();
        assert_eq!(assembled.data, msg.data);
        assert_eq!(assembled.session_id, 42);
    }

    #[test]
    fn xplus_roundtrip() {
        let salt = [3u8; 16];
        let plain = b"hello hysteria xplus obfuscation";
        let mut buf = plain.to_vec();
        xplus_xor(b"secret", &salt, &mut buf);
        assert_ne!(buf, plain);
        xplus_xor(b"secret", &salt, &mut buf);
        assert_eq!(buf, plain);
    }

    #[test]
    fn faketcp_explicitly_rejected() {
        let node = HysteriaNode {
            server: "127.0.0.1".into(),
            port: Some(443),
            ports: None,
            protocol: Some("faketcp".into()),
            obfs_protocol: None,
            up: Some("100 Mbps".into()),
            up_speed: None,
            down: Some("100 Mbps".into()),
            down_speed: None,
            auth: None,
            auth_str: Some("x".into()),
            obfs: None,
            sni: None,
            alpn: vec![],
            skip_cert_verify: true,
            recv_window_conn: None,
            recv_window: None,
            disable_mtu_discovery: false,
            hop_interval: None,
            fast_open: false,
        };
        let err = node.validate().unwrap_err();
        assert!(err.to_string().contains("faketcp"), "{err}");
    }

    /// 内存 UDP socket 对：绕开本机 UDP sendto 限制验证 QUIC 层协议逻辑。
    #[derive(Debug)]
    struct MemSocket {
        tx: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
        rx: Mutex<mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
        local: SocketAddr,
    }

    #[derive(Debug)]
    struct MemPoller;

    impl UdpPoller for MemPoller {
        fn poll_writable(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncUdpSocket for MemSocket {
        fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
            Box::pin(MemPoller)
        }
        fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
            self.tx
                .send((transmit.contents.to_vec(), self.local))
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mem socket closed"))
        }
        fn poll_recv(
            &self,
            cx: &mut Context<'_>,
            bufs: &mut [io::IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let mut rx = self.rx.lock().expect("mem rx mutex");
            match rx.poll_recv(cx) {
                Poll::Ready(Some((data, addr))) => {
                    if data.len() > bufs[0].len() {
                        return Poll::Ready(Ok(0));
                    }
                    bufs[0][..data.len()].copy_from_slice(&data);
                    meta[0] = RecvMeta {
                        addr,
                        len: data.len(),
                        stride: data.len(),
                        ecn: None,
                        dst_ip: None,
                    };
                    Poll::Ready(Ok(1))
                }
                Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "mem socket closed",
                ))),
                Poll::Pending => Poll::Pending,
            }
        }
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.local)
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

    #[tokio::test]
    async fn fake_server_tcp_and_udp_over_memory_transport() {
        let client_addr: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let server_addr: SocketAddr = "127.0.0.1:18443".parse().unwrap();
        let (c2s_tx, c2s_rx) = mpsc::unbounded_channel();
        let (s2c_tx, s2c_rx) = mpsc::unbounded_channel();
        let client_socket = Arc::new(MemSocket {
            tx: c2s_tx,
            rx: Mutex::new(s2c_rx),
            local: client_addr,
        });
        let server_socket = Arc::new(MemSocket {
            tx: s2c_tx,
            rx: Mutex::new(c2s_rx),
            local: server_addr,
        });

        // 假服务端：控制流认证 + TCP echo + UDP datagram echo。
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert.der().to_vec());
        let key_der = rustls::pki_types::PrivateKeyDer::try_from(
            cert.signing_key.serialize_der(),
        )
        .unwrap();
        let mut server_tls = rustls::ServerConfig::builder_with_provider(default_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        server_tls.alpn_protocols = vec![b"hysteria".to_vec()];
        let quic_server_crypto =
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap();
        let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.datagram_receive_buffer_size(Some(16 * 1024 * 1024));
        transport.datagram_send_buffer_size(16 * 1024 * 1024);
        server_cfg.transport_config(Arc::new(transport));
        let server_endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            Some(server_cfg),
            server_socket,
            Arc::new(quinn::TokioRuntime),
        )
        .unwrap();
        tokio::spawn(async move {
            let incoming = server_endpoint.accept().await.expect("accept");
            let conn = incoming.await.expect("handshake");
            // 控制流
            let (mut ctrl_send, mut ctrl_recv) = conn.accept_bi().await.expect("control stream");
            let mut head = [0u8; 19];
            ctrl_recv.read_exact(&mut head).await.unwrap();
            assert_eq!(head[0], PROTOCOL_VERSION);
            let auth_len = u16::from_be_bytes([head[17], head[18]]) as usize;
            let mut auth = vec![0u8; auth_len];
            ctrl_recv.read_exact(&mut auth).await.unwrap();
            assert_eq!(auth, b"smokepass");
            let mut hello = vec![1u8];
            hello.extend(12_500_000u64.to_be_bytes());
            hello.extend(12_500_000u64.to_be_bytes());
            hello.extend(0u16.to_be_bytes());
            ctrl_send.write_all(&hello).await.unwrap();
            ctrl_send.flush().await.unwrap();
            // 请求流处理（TCP 与 UDP 各一）
            let conn2 = conn.clone();
            tokio::spawn(async move {
                loop {
                    let data = match conn2.read_datagram().await {
                        Ok(d) => d,
                        Err(_) => break,
                    };
                    let msg = UdpMessage::unpack(&data).unwrap();
                    let reply = UdpMessage {
                        data: msg.data.clone(),
                        ..msg
                    };
                    let _ = conn2.send_datagram(bytes::Bytes::from(reply.pack()));
                }
            });
            loop {
                let (mut send, mut recv) = match conn.accept_bi().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                tokio::spawn(async move {
                    let mut head = [0u8; 3];
                    if recv.read_exact(&mut head).await.is_err() {
                        return;
                    }
                    let udp = head[0] == 1;
                    let host_len = u16::from_be_bytes([head[1], head[2]]) as usize;
                    let mut rest = vec![0u8; host_len + 2];
                    if recv.read_exact(&mut rest).await.is_err() {
                        return;
                    }
                    let mut resp = vec![1u8];
                    resp.extend(42u32.to_be_bytes());
                    resp.extend(0u16.to_be_bytes());
                    if send.write_all(&resp).await.is_err() {
                        return;
                    }
                    let _ = send.flush().await;
                    if udp {
                        // 持有流直到客户端关闭。
                        let mut buf = [0u8; 256];
                        loop {
                            match recv.read(&mut buf).await {
                                Ok(Some(_)) => continue,
                                _ => break,
                            }
                        }
                    } else {
                        let mut buf = [0u8; 4096];
                        loop {
                            match recv.read(&mut buf).await {
                                Ok(Some(n)) => {
                                    if send.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                    let _ = send.flush().await;
                                }
                                _ => break,
                            }
                        }
                    }
                });
            }
        });

        let node = HysteriaNode {
            server: "localhost".into(),
            port: Some(18443),
            ports: None,
            protocol: Some("udp".into()),
            obfs_protocol: None,
            up: Some("100 Mbps".into()),
            up_speed: None,
            down: Some("100 Mbps".into()),
            down_speed: None,
            auth: None,
            auth_str: Some("smokepass".into()),
            obfs: None,
            sni: Some("localhost".into()),
            alpn: vec![],
            skip_cert_verify: true,
            recv_window_conn: None,
            recv_window: None,
            disable_mtu_discovery: false,
            hop_interval: None,
            fast_open: false,
        };
        let client = connect_client_with_socket(&node, client_socket, server_addr)
            .await
            .unwrap();
        // TCP echo
        let target = Target {
            host: "example.com".into(),
            port: 80,
        };
        let mut stream = open_tcp_stream(&client, &node, &target).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        // UDP datagram echo
        let mut udp = open_udp_session(&client).await.unwrap();
        assert_eq!(udp.session_id, 42);
        let dns = Target {
            host: "8.8.8.8".into(),
            port: 53,
        };
        udp.send_packet(&dns, b"dns-query").await.unwrap();
        let (source, payload) = tokio::time::timeout(Duration::from_secs(5), udp.recv_packet())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source.host, "8.8.8.8");
        assert_eq!(payload, b"dns-query");
    }
}
