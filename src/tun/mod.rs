//! TUN 设备接入：接管 Android VpnService 的 fd，用户态 TCP/IP 栈 + UDP/DNS 转发。

pub mod tcp;

use std::fs::File;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::unix::AsyncFd;
use tokio::sync::{mpsc, watch};

use crate::core::Core;
use crate::outbound::Target;

/// 解析后的 IP 包。
#[derive(Debug, Clone)]
pub struct IpPacket {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub payload: Vec<u8>,
}

/// 解析 IPv4 / IPv6 原始包。
pub fn parse_ip_packet(pkt: &[u8]) -> Option<IpPacket> {
    match pkt.first()? >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = (pkt[0] & 0x0F) as usize * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            let end = if total == 0 { pkt.len() } else { total.min(pkt.len()) };
            if end < ihl {
                return None;
            }
            Some(IpPacket {
                src: IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
                dst: IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
                proto: pkt[9],
                payload: pkt[ihl..end].to_vec(),
            })
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let mut sb = [0u8; 16];
            let mut db = [0u8; 16];
            sb.copy_from_slice(&pkt[8..24]);
            db.copy_from_slice(&pkt[24..40]);
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let end = 40 + payload_len;
            if end > pkt.len() {
                return None;
            }
            Some(IpPacket {
                src: IpAddr::V6(sb.into()),
                dst: IpAddr::V6(db.into()),
                proto: pkt[6],
                payload: pkt[40..end].to_vec(),
            })
        }
        _ => None,
    }
}

/// 解析 UDP 段，返回 `(源端口, 目标端口, 数据)`。
pub fn parse_udp(seg: &[u8]) -> Option<(u16, u16, &[u8])> {
    if seg.len() < 8 {
        return None;
    }
    let src = u16::from_be_bytes([seg[0], seg[1]]);
    let dst = u16::from_be_bytes([seg[2], seg[3]]);
    let len = u16::from_be_bytes([seg[4], seg[5]]) as usize;
    if len < 8 || len > seg.len() {
        return None;
    }
    Some((src, dst, &seg[8..len]))
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]]) as u32
        } else {
            (chunk[0] as u32) << 8
        };
        sum += word;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// 构造 IPv4 + UDP 响应包（写回 TUN）。
pub fn build_ipv4_udp(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, data: &[u8]) -> Vec<u8> {
    let udp_len = 8 + data.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];

    // IPv4 头
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let hc = checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&hc.to_be_bytes());

    // UDP 头
    let off = 20;
    pkt[off..off + 2].copy_from_slice(&sport.to_be_bytes());
    pkt[off + 2..off + 4].copy_from_slice(&dport.to_be_bytes());
    pkt[off + 4..off + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[off + 8..].copy_from_slice(data);
    // UDP checksum（IPv4 可置 0，这里计算以便兼容严格校验）
    let mut pseudo = Vec::with_capacity(12 + udp_len);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&pkt[off..]);
    let uc = checksum(&pseudo);
    pkt[off + 6..off + 8].copy_from_slice(&(if uc == 0 { 0xFFFF } else { uc }).to_be_bytes());
    pkt
}

/// 构造 IPv6 + UDP 响应包（写回 TUN）。IPv6 校验和不可为 0，必须计算。
pub fn build_ipv6_udp(
    src: Ipv6Addr,
    sport: u16,
    dst: Ipv6Addr,
    dport: u16,
    data: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + data.len();
    let total_len = 40 + udp_len;
    let mut pkt = vec![0u8; total_len];

    // IPv6 固定头
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[6] = 17; // UDP
    pkt[7] = 64; // hop limit
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());

    // UDP 头
    let off = 40;
    pkt[off..off + 2].copy_from_slice(&sport.to_be_bytes());
    pkt[off + 2..off + 4].copy_from_slice(&dport.to_be_bytes());
    pkt[off + 4..off + 6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[off + 8..].copy_from_slice(data);

    // IPv6 伪首部：src(16) + dst(16) + UDP 长度(4) + 保留(3) + next header(1)
    let mut pseudo = Vec::with_capacity(40 + udp_len);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 17]);
    pseudo.extend_from_slice(&pkt[off..]);
    let uc = checksum(&pseudo);
    pkt[off + 6..off + 8].copy_from_slice(&(if uc == 0 { 0xFFFF } else { uc }).to_be_bytes());
    pkt
}

/// 往 TUN 写入单个包（忽略 EAGAIN，UDP 场景下由上层重试/重发）。
async fn write_tun_packet(writer: &Arc<AsyncFd<File>>, pkt: Vec<u8>) {
    if let Ok(mut guard) = writer.writable().await {
        let _ = guard.try_io(|inner| {
            use std::io::Write;
            inner.get_ref().write_all(&pkt)
        });
    }
}

/// 接管 Android VpnService 传入的 fd，启动 TUN 读写循环。
pub fn attach(
    fd: RawFd,
    core: Arc<Core>,
    mut shutdown: watch::Receiver<bool>,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    // dup 一份，避免 Rust 与 Android 双重 close。
    let dup_fd = unsafe { libc::dup(fd) };
    if dup_fd < 0 {
        anyhow::bail!("dup tun fd failed");
    }
    let file = unsafe { File::from_raw_fd(dup_fd) };
    let flags = unsafe { libc::fcntl(dup_fd, libc::F_GETFL) };
    if flags >= 0 {
        unsafe { libc::fcntl(dup_fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
    }
    tracing::info!("TUN attached, fd={dup_fd}");

    let handle = tokio::spawn(async move {
        #[allow(deprecated)]
        let async_fd = match AsyncFd::new(file) {
            Ok(a) => a,
            Err(e) => {
                tracing::error!("AsyncFd tun failed: {e}");
                return;
            }
        };
        let writer = Arc::new(async_fd);
        // UDP/QUIC 与 DNS 处理放到独立 worker，避免慢查询/建连阻塞 TUN 主循环。
        let (udp_tx, udp_rx) = mpsc::channel::<Vec<u8>>(256);
        let udp_rx = Arc::new(tokio::sync::Mutex::new(udp_rx));
        for _ in 0..2 {
            let rx = udp_rx.clone();
            let w = writer.clone();
            let c = core.clone();
            tokio::spawn(async move {
                loop {
                    let pkt = {
                        let mut guard = rx.lock().await;
                        guard.recv().await
                    };
                    let Some(raw) = pkt else { break };
                    handle_packet(&raw, &w, &c).await;
                }
            });
        }
        let mut stack = tcp::TcpStack::new(dup_fd);
        let mut tick = tokio::time::interval(Duration::from_millis(5));
        let mut buf = vec![0u8; 65535];
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    tracing::info!("TUN shutdown");
                    break;
                }
                // 定时驱动 smoltcp：处理重传、ACK 延迟和各连接数据收发。
                _ = tick.tick() => {
                    let packets = stack.poll(&core);
                    let left = flush_packets(&writer, packets);
                    stack.requeue_tx(left);
                }
                readable = writer.readable() => {
                    let mut guard = match readable {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    let n = match guard.try_io(|inner| {
                        use std::io::Read;
                        inner.get_ref().read(&mut buf)
                    }) {
                        Ok(Ok(n)) => n,
                        Ok(Err(_)) | Err(_) => continue,
                    };
                    if n == 0 {
                        break;
                    }
                    let raw = &buf[..n];
                    if stack.feed_packet(raw) {
                        // TCP 包：立即 poll 一次，尽快发出 SYN-ACK / ACK。
                        let packets = stack.poll(&core);
                        let left = flush_packets(&writer, packets);
                        stack.requeue_tx(left);
                    } else if let Some(ip) = parse_ip_packet(raw) {
                        if ip.proto == 17 {
                            // 非阻塞投递给 UDP worker；队列满时丢弃（UDP 无可靠性保证）。
                            let _ = udp_tx.try_send(raw.to_vec());
                        }
                    }
                }
            }
        }
    });
    Ok(handle)
}

/// 非阻塞写回 TUN，返回因 EAGAIN 未能写出的包（交由 TcpStack 下轮重试）。
fn flush_packets(writer: &Arc<AsyncFd<File>>, packets: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    let fd = writer.get_ref().as_raw_fd();
    let mut left = Vec::new();
    for pkt in packets {
        let mut sent = 0;
        while sent < pkt.len() {
            let n = unsafe {
                libc::write(
                    fd,
                    pkt[sent..].as_ptr() as *const libc::c_void,
                    pkt.len() - sent,
                )
            };
            if n > 0 {
                sent += n as usize;
                continue;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                left.push(pkt[sent..].to_vec());
            }
            break;
        }
    }
    left
}

async fn handle_packet(
    raw: &[u8],
    writer: &Arc<AsyncFd<File>>,
    core: &Arc<Core>,
) {
    let Some(pkt) = parse_ip_packet(raw) else {
        return;
    };
    if pkt.proto != 17 {
        tracing::debug!("TUN skip non-UDP proto={} src={} dst={}", pkt.proto, pkt.src, pkt.dst);
        return;
    }
    let Some((sport, dport, data)) = parse_udp(&pkt.payload) else {
        return;
    };

    // DNS 劫持：TUN 内任何发往 :53 的请求都交给内置 DNS（fake-ip / 上游转发），
    // 否则 172.19.0.2 / fdfe:dcba:9876::2 这类虚拟 DNS 地址会被当成普通目标直连而失败。
    if dport == 53 {
        if let Some(state) = core.dns_state.as_ref() {
            if let Some(resp) = state.handle(data).await {
                let out = match (pkt.src, pkt.dst) {
                    (IpAddr::V4(src), IpAddr::V4(dst)) => {
                        build_ipv4_udp(dst, dport, src, sport, &resp)
                    }
                    (IpAddr::V6(src), IpAddr::V6(dst)) => {
                        build_ipv6_udp(dst, dport, src, sport, &resp)
                    }
                    _ => return,
                };
                write_tun_packet(writer, out).await;
                return;
            }
        }
    }

    // fake-ip 还原：若目标 IP 是 fake-ip，则查表得到原始域名。
    let host = core
        .dns_state
        .as_ref()
        .and_then(|s| s.resolve_fake(pkt.dst))
        .unwrap_or_else(|| pkt.dst.to_string());
    let target = Target { host, port: dport };

    // 回包封装：五元组与请求对称，确保系统能匹配到客户端连接。
    let (src_ip, dest_ip) = (pkt.src, pkt.dst);
    if !matches!(
        (src_ip, dest_ip),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    ) {
        return;
    }
    let w = writer.clone();
    let sink: crate::udp::UdpSink = Arc::new(move |raw| {
        let w = w.clone();
        tokio::spawn(async move {
            write_tun_packet(&w, raw).await;
        });
    });
    let wrap = move |resp: &[u8], _t: &Target| match (src_ip, dest_ip) {
        (IpAddr::V4(client), IpAddr::V4(dest)) => {
            build_ipv4_udp(dest, dport, client, sport, resp)
        }
        (IpAddr::V6(client), IpAddr::V6(dest)) => {
            build_ipv6_udp(dest, dport, client, sport, resp)
        }
        _ => Vec::new(),
    };
    let key = SocketAddr::new(src_ip, sport);
    let _ = core
        .udp_sessions
        .send(&core, key, sink, &target, data, wrap)
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_udp_roundtrip() {
        let pkt = build_ipv4_udp(
            Ipv4Addr::new(8, 8, 8, 8),
            53,
            Ipv4Addr::new(198, 18, 0, 1),
            53000,
            b"dns-response",
        );
        let ip = parse_ip_packet(&pkt).unwrap();
        assert_eq!(ip.proto, 17);
        assert_eq!(ip.src, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(ip.dst, IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)));
        let (sport, dport, data) = parse_udp(&ip.payload).unwrap();
        assert_eq!((sport, dport), (53, 53000));
        assert_eq!(data, b"dns-response");
    }

    #[test]
    fn ipv6_udp_roundtrip() {
        let src = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        let dst = Ipv6Addr::new(0xfdfe, 0xdcba, 0x9876, 0, 0, 0, 0, 1);
        let pkt = build_ipv6_udp(src, 53, dst, 53000, b"v6-dns-response");
        let ip = parse_ip_packet(&pkt).unwrap();
        assert_eq!(ip.proto, 17);
        assert_eq!(ip.src, IpAddr::V6(src));
        assert_eq!(ip.dst, IpAddr::V6(dst));
        let (sport, dport, data) = parse_udp(&ip.payload).unwrap();
        assert_eq!((sport, dport), (53, 53000));
        assert_eq!(data, b"v6-dns-response");
        // 校验和不能为 0
        assert_ne!(&pkt[46..48], &[0, 0]);
    }
}
