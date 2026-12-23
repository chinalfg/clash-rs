//! WireGuard 出站（Noise_IKpsk2 + 用户态 TCP/IP 栈）。
//!
//! 数据流：
//!
//! ```text
//! TcpStream (AsyncRead/AsyncWrite)
//!     │
//!     ▼
//! WgStream ──► smoltcp Interface / TcpSocket ──► IPv4 包
//!                                                  │
//!                                     boringtun Tunn::encapsulate
//!                                                  │
//!                                            UDP socket ⇄ 服务端
//! ```
//!
//! 同一节点的全部连接共享一条 WireGuard 隧道与一个 UDP socket；后台任务每 20ms
//! 驱动握手定时器、解封装入站 UDP 包并唤醒阻塞在 WgStream 上的读写任务。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context as TaskContext, Poll, Waker};
use std::time::Duration;

use base64::Engine;
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, CongestionControl, Socket as TcpSocket, State};
use smoltcp::time::{Duration as SmolDuration, Instant as SmolInstant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpListenEndpoint, Ipv4Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;

use crate::config::resolve_host;
use crate::outbound::Target;

const SOCKET_BUFFER: usize = 48 * 1024;
const MTU_DEFAULT: usize = 1420;
const KEEPALIVE: u16 = 15;

/// WireGuard 节点参数（从 Clash/Mihomo YAML 解析后归一化）。
#[derive(Debug, Clone)]
pub struct WireguardNode {
    pub server: String,
    pub port: u16,
    pub tunnel_ip: Ipv4Addr,
    pub private_key: [u8; 32],
    pub public_key: [u8; 32],
    pub preshared_key: Option<[u8; 32]>,
    pub reserved: [u8; 3],
    pub mtu: usize,
}

/// 解码 32 字节 base64 密钥（兼容带/不带 padding 与 URL-safe 变体）。
pub fn decode_key(s: &str) -> anyhow::Result<[u8; 32]> {
    let s = s.trim();
    let mut out = Vec::new();
    for engine in [
        base64::engine::general_purpose::STANDARD,
        base64::engine::general_purpose::URL_SAFE,
        base64::engine::general_purpose::STANDARD_NO_PAD,
        base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ] {
        if let Ok(v) = engine.decode(s) {
            out = v;
            break;
        }
    }
    if out.is_empty() {
        // 补齐 padding 再试一次
        let pad = (4 - s.len() % 4) % 4;
        let padded = format!("{}{}", s, "=".repeat(pad));
        out = base64::engine::general_purpose::STANDARD.decode(padded)?;
    }
    let arr: [u8; 32] = out
        .try_into()
        .map_err(|_| anyhow::anyhow!("wireguard key must be 32 bytes"))?;
    Ok(arr)
}

fn smol_v4(v: Ipv4Addr) -> Ipv4Address {
    let o = v.octets();
    Ipv4Address::new(o[0], o[1], o[2], o[3])
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

struct WgRxToken {
    buffer: Vec<u8>,
}

struct WgTxToken<'a> {
    tx: &'a mut VecDeque<Vec<u8>>,
}

impl RxToken for WgRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.buffer)
    }
}

impl TxToken for WgTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        self.tx.push_back(buffer);
        result
    }
}

/// 与 smoltcp 对接的虚拟 IP 设备：rx 为隧道解出的 IP 包，tx 为待加密发送的 IP 包。
struct WgDevice {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl Device for WgDevice {
    type RxToken<'a> = WgRxToken;
    type TxToken<'a> = WgTxToken<'a>;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let buffer = self.rx.pop_front()?;
        Some((WgRxToken { buffer }, WgTxToken { tx: &mut self.tx }))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(WgTxToken { tx: &mut self.tx })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = Some(64);
        caps.checksum.ipv4 = Checksum::Both;
        caps.checksum.tcp = Checksum::Both;
        caps.checksum.udp = Checksum::Both;
        caps
    }
}

/// 把 borrowed 的 TunnResult 转成拥有数据的结果，避免借用冲突。
#[derive(Debug)]
enum OwnedResult {
    Done,
    Network(Vec<u8>),
    Tunnel(Vec<u8>),
    Err(String),
}

fn own_result(r: TunnResult<'_>) -> OwnedResult {
    match r {
        TunnResult::Done => OwnedResult::Done,
        TunnResult::WriteToNetwork(p) => OwnedResult::Network(p.to_vec()),
        TunnResult::WriteToTunnelV4(p, _) | TunnResult::WriteToTunnelV6(p, _) => {
            OwnedResult::Tunnel(p.to_vec())
        }
        TunnResult::Err(e) => OwnedResult::Err(format!("{e:?}")),
    }
}

struct WgState {
    tunn: Tunn,
    sock: Arc<UdpSocket>,
    server: SocketAddr,
    reserved: [u8; 3],
    dev: WgDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    next_port: u16,
    wakers: Vec<Waker>,
    enc_buf: Vec<u8>,
    dec_buf: Vec<u8>,
}

impl WgState {
    fn send_network(&self, mut packet: Vec<u8>) {
        // WireGuard 报文头为 [type:u8][reserved:3]，reserved 填在 type 的高 3 字节。
        if self.reserved != [0, 0, 0] && packet.len() >= 4 {
            packet[1..4].copy_from_slice(&self.reserved);
        }
        if let Err(e) = self.sock.try_send_to(&packet, self.server) {
            tracing::debug!("wireguard udp send failed: {e}");
        }
    }

    fn apply_result(&mut self, result: OwnedResult) -> bool {
        match result {
            OwnedResult::Network(p) => {
                self.send_network(p);
                true
            }
            OwnedResult::Tunnel(p) => {
                self.dev.rx.push_back(p);
                false
            }
            OwnedResult::Done => false,
            OwnedResult::Err(e) => {
                tracing::debug!("wireguard tunnel error: {e}");
                false
            }
        }
    }

    fn handle_incoming(&mut self, datagram: &[u8]) {
        let mut result = own_result(self.tunn.decapsulate(None, datagram, &mut self.dec_buf));
        let mut repeat = 0;
        loop {
            match result {
                OwnedResult::Network(p) => {
                    self.send_network(p);
                    repeat += 1;
                    if repeat > 8 {
                        break;
                    }
                    result = own_result(self.tunn.decapsulate(None, &[], &mut self.dec_buf));
                }
                OwnedResult::Tunnel(p) => {
                    self.dev.rx.push_back(p);
                    break;
                }
                other => {
                    self.apply_result(other);
                    break;
                }
            }
        }
    }

    /// 驱动握手定时器、smoltcp 协议栈以及隧道内 IP 包的封装发送。
    fn poll(&mut self) {
        let now = SmolInstant::from_millis(now_ms());
        // 握手超时/保活/重传
        for _ in 0..4 {
            let r = own_result(self.tunn.update_timers(&mut self.enc_buf));
            if !self.apply_result(r) {
                break;
            }
        }
        self.iface.poll(now, &mut self.dev, &mut self.sockets);
        while let Some(pkt) = self.dev.tx.pop_front() {
            let r = own_result(self.tunn.encapsulate(&pkt, &mut self.enc_buf));
            self.apply_result(r);
        }
    }

    fn wake_all(&mut self) {
        for w in self.wakers.drain(..) {
            w.wake();
        }
    }
}

struct WgShared {
    state: Mutex<WgState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TunnelKey {
    server: SocketAddr,
    private_key: [u8; 32],
    public_key: [u8; 32],
    preshared_key: Option<[u8; 32]>,
    tunnel_ip: Ipv4Addr,
    reserved: [u8; 3],
    mtu: usize,
}

static TUNNELS: OnceLock<Mutex<HashMap<TunnelKey, Arc<WgShared>>>> = OnceLock::new();

async fn get_or_create(node: &WireguardNode) -> anyhow::Result<Arc<WgShared>> {
    let ip = resolve_host(&node.server).await?;
    let server = SocketAddr::new(ip, node.port);
    let key = TunnelKey {
        server,
        private_key: node.private_key,
        public_key: node.public_key,
        preshared_key: node.preshared_key,
        tunnel_ip: node.tunnel_ip,
        reserved: node.reserved,
        mtu: node.mtu,
    };
    let table = TUNNELS.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some(existing) = table.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return Ok(existing.clone());
    }

    let sock = Arc::new(crate::net::bind_udp_for(server).await?);
    let private = StaticSecret::from(node.private_key);
    let public = PublicKey::from(node.public_key);
    let tunn = Tunn::new(
        private,
        public,
        node.preshared_key,
        Some(KEEPALIVE),
        rand::random::<u32>(),
        None,
    );
    let mut dev = WgDevice {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
        mtu: node.mtu,
    };
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = rand::random::<u64>();
    let mut iface = Interface::new(config, &mut dev, SmolInstant::from_millis(now_ms()));
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv4(smol_v4(node.tunnel_ip)),
            32,
        ));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 0));

    let shared = Arc::new(WgShared {
        state: Mutex::new(WgState {
            tunn,
            sock: sock.clone(),
            server,
            reserved: node.reserved,
            dev,
            iface,
            sockets: SocketSet::new(Vec::with_capacity(64)),
            next_port: 40000,
            wakers: Vec::new(),
            enc_buf: vec![0u8; 65535],
            dec_buf: vec![0u8; 65535],
        }),
    });

    // 后台驱动任务：定时握手 + 入站解封装 + 唤醒等待中的 stream。
    let bg = shared.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        let mut recv_buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    let mut st = bg.state.lock().unwrap_or_else(|e| e.into_inner());
                    st.poll();
                    st.wake_all();
                }
                res = sock.recv_from(&mut recv_buf) => {
                    match res {
                        Ok((n, _)) => {
                            let mut st = bg.state.lock().unwrap_or_else(|e| e.into_inner());
                            st.handle_incoming(&recv_buf[..n]);
                            st.poll();
                            st.wake_all();
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });

    let mut table = table.lock().unwrap_or_else(|e| e.into_inner());
    let entry = table.entry(key).or_insert_with(|| shared.clone());
    Ok(entry.clone())
}

/// 通过 WireGuard 隧道连接到目标地址，返回可读写的 TCP 流。
pub async fn connect(node: &WireguardNode, target: &Target) -> anyhow::Result<WgStream> {
    let ip = resolve_host(&target.host).await?;
    let IpAddr::V4(dst_ip) = ip else {
        anyhow::bail!("wireguard outbound currently supports IPv4 targets only");
    };
    let shared = get_or_create(node).await?;
    let handle = {
        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        let handle = st.sockets.add(TcpSocket::new(
            tcp::SocketBuffer::new(vec![0u8; SOCKET_BUFFER]),
            tcp::SocketBuffer::new(vec![0u8; SOCKET_BUFFER]),
        ));
        let local_port = st.next_port;
        st.next_port = if st.next_port >= 65000 { 40000 } else { st.next_port + 1 };
        {
            let WgState { iface, sockets, .. } = &mut *st;
            let sock = sockets.get_mut::<TcpSocket>(handle);
            sock.set_timeout(Some(SmolDuration::from_secs(60)));
            sock.set_congestion_control(CongestionControl::Cubic);
            sock.connect(
                iface.context(),
                IpEndpoint::new(IpAddress::Ipv4(smol_v4(dst_ip)), target.port),
                IpListenEndpoint {
                    addr: Some(IpAddress::Ipv4(smol_v4(node.tunnel_ip))),
                    port: local_port,
                },
            )?;
        }
        st.poll();
        st.wake_all();
        handle
    };
    Ok(WgStream { shared, handle })
}

/// WireGuard 隧道内的 TCP 连接。
pub struct WgStream {
    shared: Arc<WgShared>,
    handle: SocketHandle,
}

impl AsyncRead for WgStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.poll();
        let sock = st.sockets.get_mut::<TcpSocket>(self.handle);
        match sock.recv_slice(buf.initialize_unfilled()) {
            Ok(n) if n > 0 => {
                buf.advance(n);
                st.wake_all();
                Poll::Ready(Ok(()))
            }
            Ok(_) => {
                if sock.state() == State::Closed {
                    return Poll::Ready(Ok(()));
                }
                st.wakers.push(cx.waker().clone());
                Poll::Pending
            }
            Err(_) => {
                if sock.state() == State::Closed {
                    Poll::Ready(Ok(()))
                } else {
                    st.wakers.push(cx.waker().clone());
                    Poll::Pending
                }
            }
        }
    }
}

impl AsyncWrite for WgStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.poll();
        let sock = st.sockets.get_mut::<TcpSocket>(self.handle);
        match sock.send_slice(buf) {
            Ok(n) => {
                st.poll();
                st.wake_all();
                Poll::Ready(Ok(n))
            }
            Err(_) => {
                if sock.state() == State::Closed {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "wireguard tcp socket closed",
                    )));
                }
                st.wakers.push(cx.waker().clone());
                Poll::Pending
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let mut st = self.shared.state.lock().unwrap_or_else(|e| e.into_inner());
        st.sockets.get_mut::<TcpSocket>(self.handle).close();
        st.poll();
        st.wake_all();
        Poll::Ready(Ok(()))
    }
}

impl Drop for WgStream {
    fn drop(&mut self) {
        if let Ok(mut st) = self.shared.state.lock() {
            st.sockets.remove(self.handle);
            st.wake_all();
        }
    }
}

/// 通过 WireGuard 隧道发送一个 UDP 数据报并等待对应回包（用于 DNS / QUIC 中继）。
pub async fn send_udp(
    node: &WireguardNode,
    target: &Target,
    payload: &[u8],
) -> anyhow::Result<Option<Vec<u8>>> {
    let ip = resolve_host(&target.host).await?;
    let IpAddr::V4(dst_ip) = ip else {
        anyhow::bail!("wireguard outbound currently supports IPv4 targets only");
    };
    let shared = get_or_create(node).await?;
    let handle = {
        let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
        let handle = st.sockets.add(smoltcp::socket::udp::Socket::new(
            smoltcp::socket::udp::PacketBuffer::new(
                vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 8],
                vec![0u8; 65535],
            ),
            smoltcp::socket::udp::PacketBuffer::new(
                vec![smoltcp::socket::udp::PacketMetadata::EMPTY; 8],
                vec![0u8; 65535],
            ),
        ));
        let local_port = st.next_port;
        st.next_port = if st.next_port >= 65000 { 40000 } else { st.next_port + 1 };
        {
            let WgState { sockets, .. } = &mut *st;
            let sock = sockets.get_mut::<smoltcp::socket::udp::Socket>(handle);
            sock.bind(IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(smol_v4(node.tunnel_ip))),
                port: local_port,
            })
            .map_err(|e| anyhow::anyhow!("wireguard udp bind failed: {e:?}"))?;
            sock.send_slice(
                payload,
                IpEndpoint::new(IpAddress::Ipv4(smol_v4(dst_ip)), target.port),
            )
            .map_err(|e| anyhow::anyhow!("wireguard udp send failed: {e:?}"))?;
        }
        st.poll();
        st.wake_all();
        handle
    };
    let result = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let mut st = shared.state.lock().unwrap_or_else(|e| e.into_inner());
            st.poll();
            let sock = st.sockets.get_mut::<smoltcp::socket::udp::Socket>(handle);
            if let Ok((data, _)) = sock.recv() {
                return Ok(Some(data.to_vec()));
            }
        }
    })
    .await;
    if let Ok(mut st) = shared.state.lock() {
        st.sockets.remove(handle);
    }
    result.unwrap_or(Ok(None))
}

pub fn build_node(
    server: &str,
    port: u16,
    ip: &str,
    private_key: &str,
    public_key: &str,
    preshared_key: Option<&str>,
    reserved: Option<&[u8]>,
    mtu: Option<usize>,
) -> anyhow::Result<WireguardNode> {
    let tunnel_ip = ip.parse::<Ipv4Addr>()?;
    let mut r = [0u8; 3];
    if let Some(v) = reserved {
        if v.len() != 3 {
            anyhow::bail!("wireguard reserved must be 3 bytes");
        }
        r.copy_from_slice(v);
    }
    Ok(WireguardNode {
        server: server.to_string(),
        port,
        tunnel_ip,
        private_key: decode_key(private_key)?,
        public_key: decode_key(public_key)?,
        preshared_key: preshared_key.map(decode_key).transpose()?,
        reserved: r,
        mtu: mtu.unwrap_or(MTU_DEFAULT).clamp(1280, 1500),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_wireguard_keys() {
        let raw = [7u8; 32];
        let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
        assert_eq!(decode_key(&b64).unwrap(), raw);
        let nopad = b64.trim_end_matches('=');
        assert_eq!(decode_key(nopad).unwrap(), raw);
        assert!(decode_key("not-a-key").is_err());
    }

    #[test]
    fn build_node_defaults() {
        let key = base64::engine::general_purpose::STANDARD.encode([3u8; 32]);
        let node = build_node("1.2.3.4", 51820, "10.0.0.2", &key, &key, None, None, None).unwrap();
        assert_eq!(node.tunnel_ip, Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(node.mtu, 1420);
        assert_eq!(node.reserved, [0, 0, 0]);
        assert!(build_node("1.2.3.4", 51820, "10.0.0.2", &key, &key, None, Some(&[1, 2]), None).is_err());
    }

    #[test]
    fn handshake_roundtrip_between_two_tunnels() {
        // 端到端验证 Noise_IKpsk2 握手与数据加密（与标准 WireGuard 线格式一致）。
        let a_priv = StaticSecret::from([1u8; 32]);
        let b_priv = StaticSecret::from([2u8; 32]);
        let a_pub = PublicKey::from(&a_priv);
        let b_pub = PublicKey::from(&b_priv);
        let mut a = Tunn::new(a_priv, b_pub, Some([9u8; 32]), None, 11, None);
        let mut b = Tunn::new(b_priv, a_pub, Some([9u8; 32]), None, 22, None);
        let mut buf = vec![0u8; 65535];
        let mut dec = vec![0u8; 65535];
        let init = own_result(a.format_handshake_initiation(&mut buf, false));
        let OwnedResult::Network(init_pkt) = init else { panic!("expected initiation") };
        let resp = own_result(b.decapsulate(None, &init_pkt, &mut dec));
        let OwnedResult::Network(resp_pkt) = resp else { panic!("expected response") };
        let keepalive = own_result(a.decapsulate(None, &resp_pkt, &mut dec));
        let OwnedResult::Network(keepalive_pkt) = keepalive else { panic!("expected keepalive") };
        let done = own_result(b.decapsulate(None, &keepalive_pkt, &mut dec));
        assert!(matches!(done, OwnedResult::Done));
        let mut msg = vec![0u8; 28];
        msg[0] = 0x45;
        msg[2..4].copy_from_slice(&28u16.to_be_bytes());
        msg[9] = 17;
        msg[12..16].copy_from_slice(&[10, 0, 0, 1]);
        msg[16..20].copy_from_slice(&[10, 0, 0, 2]);
        msg[20..].copy_from_slice(b"hello wg");
        let enc = own_result(a.encapsulate(&msg, &mut buf));
        let OwnedResult::Network(data_pkt) = enc else { panic!("expected data packet") };
        let dec_r = own_result(b.decapsulate(None, &data_pkt, &mut dec));
        let OwnedResult::Tunnel(plain) = dec_r else { panic!("expected tunnel payload, got {dec_r:?}") };
        assert_eq!(plain, msg.as_slice());
    }
}
