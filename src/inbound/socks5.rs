//! SOCKS5 入站（服务端握手，支持 CONNECT 与 UDP ASSOCIATE）。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::core::Core;
use crate::outbound::{encode_target_addr, Target};

pub async fn handle(mut stream: TcpStream, core: Arc<Core>) -> anyhow::Result<()> {
    // 方法协商。
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        anyhow::bail!("not socks5");
    }
    let nmethods = head[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    if !methods.contains(&0x00) {
        stream.write_all(&[0x05, 0xff]).await?;
        anyhow::bail!("no acceptable auth method");
    }
    stream.write_all(&[0x05, 0x00]).await?;

    // 请求头：VER CMD RSV（ATYP 及后续地址由 parse_addr 读取）。
    let mut req = [0u8; 3];
    stream.read_exact(&mut req).await?;
    match req[1] {
        0x01 => {} // CONNECT
        0x03 => return handle_udp_associate(&mut stream, core).await,
        cmd => {
            stream
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            anyhow::bail!("unsupported socks5 command: {cmd}");
        }
    }
    let target = parse_addr(&mut stream).await?;

    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    core.handle(target, stream).await
}

/// UDP ASSOCIATE：分配 UDP 端口，把 SOCKS5 UDP 数据报转发到目标。
async fn handle_udp_associate(stream: &mut TcpStream, core: Arc<Core>) -> anyhow::Result<()> {
    let _dst = parse_addr(stream).await?;
    let udp = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    let local = udp.local_addr()?;

    let mut resp = vec![0x05, 0x00, 0x00];
    match local.ip() {
        IpAddr::V4(v4) => {
            resp.push(0x01);
            resp.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            resp.push(0x04);
            resp.extend_from_slice(&v6.octets());
        }
    }
    resp.extend_from_slice(&local.port().to_be_bytes());
    stream.write_all(&resp).await?;

    let mut buf = vec![0u8; 65535];
    let mut ctrl = [0u8; 1];
    loop {
        tokio::select! {
            recv = udp.recv_from(&mut buf) => {
                let (n, peer) = recv?;
                if let Some((target, payload)) = parse_udp_datagram(&buf[..n]) {
                    let u = udp.clone();
                    let sink: crate::udp::UdpSink = Arc::new(move |data| {
                        let u = u.clone();
                        tokio::spawn(async move {
                            let _ = u.send_to(&data, peer).await;
                        });
                    });
                    core.udp_sessions
                        .send(&core, peer, sink, &target, payload, build_udp_datagram)
                        .await
                        .ok();
                }
            }
            _ = stream.read(&mut ctrl) => break,
        }
    }
    core.udp_sessions.clear().await;
    Ok(())
}

/// 解析 SOCKS5 UDP 请求头：`[RSV 2B][FRAG 1B][ATYP][ADDR][PORT][DATA]`。
fn parse_udp_datagram(pkt: &[u8]) -> Option<(Target, &[u8])> {
    if pkt.len() < 4 || pkt[2] != 0 {
        return None; // 仅支持非分片。
    }
    let mut off = 3;
    let host = match pkt[off] {
        0x01 => {
            off += 1;
            if off + 4 > pkt.len() {
                return None;
            }
            let host = Ipv4Addr::new(pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]).to_string();
            off += 4;
            host
        }
        0x03 => {
            off += 1;
            let len = *pkt.get(off)? as usize;
            off += 1;
            if off + len > pkt.len() {
                return None;
            }
            let host = String::from_utf8_lossy(&pkt[off..off + len]).to_string();
            off += len;
            host
        }
        0x04 => {
            off += 1;
            if off + 16 > pkt.len() {
                return None;
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&pkt[off..off + 16]);
            off += 16;
            Ipv6Addr::from(b).to_string()
        }
        _ => return None,
    };
    if off + 2 > pkt.len() {
        return None;
    }
    let port = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    off += 2;
    Some((
        Target { host, port },
        &pkt[off..],
    ))
}

/// 构造 SOCKS5 UDP 回包头。
fn build_udp_datagram(data: &[u8], target: &Target) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + 1 + 256 + 2 + data.len());
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&encode_target_addr(target));
    out.extend_from_slice(data);
    out
}

async fn parse_addr(stream: &mut TcpStream) -> anyhow::Result<Target> {
    let mut atyp = [0u8; 1];
    stream.read_exact(&mut atyp).await?;
    let host = match atyp[0] {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize];
            stream.read_exact(&mut b).await?;
            String::from_utf8(b)?
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        a => anyhow::bail!("unsupported atyp: {a}"),
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(Target {
        host,
        port: u16::from_be_bytes(port),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_datagram_roundtrip() {
        let target = Target {
            host: "example.com".into(),
            port: 53,
        };
        let pkt = build_udp_datagram(b"hello", &target);
        let (t, payload) = parse_udp_datagram(&pkt).unwrap();
        assert_eq!(t.host, "example.com");
        assert_eq!(t.port, 53);
        assert_eq!(payload, b"hello");
    }
}
