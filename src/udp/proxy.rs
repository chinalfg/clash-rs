//! UDP 经代理中继：按选中的出站协议封装/解封装 UDP 数据报。
//!
//! 支持 SOCKS5 UDP ASSOCIATE、Shadowsocks AEAD、Shadowsocks 2022 与 WireGuard。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use rand::RngCore;
use shadowsocks_crypto::v2::udp::UdpCipher as Ss2022UdpCipher;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::config::{resolve_host, Proxy};
use crate::outbound::crypto::{evp_bytes_to_key, hkdf_sha1, CipherKind};
use crate::outbound::ss2022::{decode_master_key, Ss2022Method};
use crate::outbound::{encode_target_addr, Target};
use crate::udp::UdpSink;

type WrapResponse = Arc<dyn Fn(&[u8], &Target) -> Vec<u8> + Send + Sync + 'static>;

/// 解析 `[ATYP][ADDR][PORT]`，返回 `(目标地址, 消费字节数)`。
pub fn parse_socks_addr(buf: &[u8]) -> Option<(Target, usize)> {
    let mut off = 1;
    let host = match *buf.first()? {
        0x01 => {
            if off + 4 > buf.len() {
                return None;
            }
            let h = format!(
                "{}.{}.{}.{}",
                buf[off], buf[off + 1], buf[off + 2], buf[off + 3]
            );
            off += 4;
            h
        }
        0x04 => {
            if off + 16 > buf.len() {
                return None;
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&buf[off..off + 16]);
            off += 16;
            IpAddr::from(b).to_string()
        }
        0x03 => {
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
    off += 2;
    Some((Target { host, port }, off))
}

/// 为选中代理创建 UDP 中继会话，返回投递出站数据报的通道。
pub async fn spawn_proxy_session(
    proxy: Proxy,
    target: Target,
    sink: UdpSink,
    wrap_response: WrapResponse,
) -> anyhow::Result<mpsc::UnboundedSender<Vec<u8>>> {
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    match proxy {
        Proxy::Socks5 {
            server,
            port,
            username,
            password,
            ..
        } => {
            let (_ctrl, assoc_addr) =
                socks5_associate(&server, port, username.as_deref(), password.as_deref()).await?;
            let udp = Arc::new(crate::net::bind_udp_for(assoc_addr).await?);
            let recv_udp = udp.clone();
            let t = target.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                while let Ok((n, _)) = recv_udp.recv_from(&mut buf).await {
                    if n < 10 {
                        continue;
                    }
                    let pkt = &buf[..n];
                    if pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
                        continue;
                    }
                    if let Some((_, off)) = parse_socks_addr(&pkt[3..]) {
                        sink(wrap_response(&pkt[3 + off..], &t));
                    }
                }
            });
            let enc_addr = encode_target_addr(&target);
            tokio::spawn(async move {
                let _ctrl = _ctrl;
                while let Some(payload) = rx.recv().await {
                    let mut pkt = Vec::with_capacity(3 + enc_addr.len() + payload.len());
                    pkt.extend_from_slice(&[0, 0, 0]);
                    pkt.extend_from_slice(&enc_addr);
                    pkt.extend_from_slice(&payload);
                    let _ = udp.send_to(&pkt, assoc_addr).await;
                }
            });
        }
        Proxy::Shadowsocks {
            server,
            port,
            cipher,
            password,
            ..
        } => {
            if let Some(method) = Ss2022Method::from_name(&cipher) {
                let master_key = decode_master_key(&password, method.salt_len)?;
                let server_ip = resolve_host(&server).await?;
                let udp = Arc::new(
                    crate::net::bind_udp_for(SocketAddr::new(server_ip, port)).await?,
                );
                let recv_udp = udp.clone();
                let t = target.clone();
                let mk = master_key.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65535];
                    while let Ok((n, _)) = recv_udp.recv_from(&mut buf).await {
                        if n <= method.salt_len + 16 + 16 + 7 {
                            continue;
                        }
                        let salt = &buf[..method.salt_len];
                        let mut pkt = buf[method.salt_len..n].to_vec();
                        let Some(sid_bytes) = pkt.get(..8) else { continue };
                        let sid = u64::from_le_bytes(
                            sid_bytes.try_into().unwrap_or([0u8; 8]),
                        );
                        let dec = Ss2022UdpCipher::new(method.kind, &mk, sid);
                        if !dec.decrypt_packet(salt, &mut pkt) {
                            continue;
                        }
                        // [session_id 8B][timestamp 8B][target addr][payload]
                        if let Some((_, off)) = parse_socks_addr(&pkt[16..]) {
                            sink(wrap_response(&pkt[16 + off..], &t));
                        }
                    }
                });
                let enc_addr = encode_target_addr(&target);
                tokio::spawn(async move {
                    while let Some(payload) = rx.recv().await {
                        let mut salt = vec![0u8; method.salt_len];
                        rand::thread_rng().fill_bytes(&mut salt);
                        let sid = rand::thread_rng().next_u64();
                        let ts = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_secs();
                        let mut plain = Vec::with_capacity(16 + enc_addr.len() + payload.len());
                        plain.extend_from_slice(&sid.to_le_bytes());
                        plain.extend_from_slice(&ts.to_be_bytes());
                        plain.extend_from_slice(&enc_addr);
                        plain.extend_from_slice(&payload);
                        plain.resize(plain.len() + 16, 0);
                        let c = Ss2022UdpCipher::new(method.kind, &master_key, sid);
                        c.encrypt_packet(&salt, &mut plain);
                        let mut out = Vec::with_capacity(salt.len() + plain.len());
                        out.extend_from_slice(&salt);
                        out.extend_from_slice(&plain);
                        let _ = udp.send_to(&out, SocketAddr::new(server_ip, port)).await;
                    }
                });
            } else {
                let kind = CipherKind::from_name(&cipher)
                    .ok_or_else(|| anyhow::anyhow!("unsupported ss cipher: {cipher}"))?;
                let server_ip = resolve_host(&server).await?;
                let udp = Arc::new(
                    crate::net::bind_udp_for(SocketAddr::new(server_ip, port)).await?,
                );
                let recv_udp = udp.clone();
                let t = target.clone();
                let master_key = evp_bytes_to_key(password.as_bytes(), kind.key_len());
                let recv_key = master_key.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65535];
                    while let Ok((n, _)) = recv_udp.recv_from(&mut buf).await {
                        if n <= kind.key_len() + kind.tag_len() + 7 {
                            continue;
                        }
                        let salt = &buf[..kind.key_len()];
                        let subkey = hkdf_sha1(&recv_key, salt, b"ss-subkey", kind.key_len());
                        if let Ok(plain) = kind.decrypt(&subkey, &[0u8; 12], &buf[kind.key_len()..n]) {
                            if let Some((_, off)) = parse_socks_addr(&plain) {
                                sink(wrap_response(&plain[off..], &t));
                            }
                        }
                    }
                });
                let enc_addr = encode_target_addr(&target);
                tokio::spawn(async move {
                    while let Some(payload) = rx.recv().await {
                        let mut salt = vec![0u8; kind.key_len()];
                        rand::thread_rng().fill_bytes(&mut salt);
                        let subkey = hkdf_sha1(&master_key, &salt, b"ss-subkey", kind.key_len());
                        let mut plain = Vec::with_capacity(enc_addr.len() + payload.len());
                        plain.extend_from_slice(&enc_addr);
                        plain.extend_from_slice(&payload);
                        let ct = kind.encrypt(&subkey, &[0u8; 12], &plain);
                        let mut out = Vec::with_capacity(salt.len() + ct.len());
                        out.extend_from_slice(&salt);
                        out.extend_from_slice(&ct);
                        let _ = udp.send_to(&out, SocketAddr::new(server_ip, port)).await;
                    }
                });
            }
        }
        Proxy::Wireguard {
            server,
            port,
            ip,
            private_key,
            public_key,
            preshared_key,
            reserved,
            mtu,
            ..
        } => {
            let node = crate::outbound::wireguard::build_node(
                &server,
                port,
                &ip,
                &private_key,
                &public_key,
                preshared_key.as_deref(),
                reserved.as_deref(),
                mtu,
            )?;
            tokio::spawn(async move {
                while let Some(payload) = rx.recv().await {
                    match crate::outbound::wireguard::send_udp(&node, &target, &payload).await {
                        Ok(Some(resp)) => sink(wrap_response(&resp, &target)),
                        Ok(None) => {}
                        Err(e) => tracing::debug!("wireguard udp relay failed: {e:#}"),
                    }
                }
            });
        }
        _ => anyhow::bail!("udp over this proxy is not implemented yet"),
    }
    Ok(tx)
}

/// 建立 SOCKS5 UDP ASSOCIATE 并返回 TCP 控制连接（持有它保持关联有效）。
async fn socks5_associate(
    server: &str,
    port: u16,
    username: Option<&str>,
    password: Option<&str>,
) -> anyhow::Result<(TcpStream, SocketAddr)> {
    let mut ctrl = TcpStream::connect((server, port)).await?;
    ctrl.write_all(&[0x05, 0x01, if username.is_some() { 0x02 } else { 0x00 }])
        .await?;
    let mut resp = [0u8; 2];
    ctrl.read_exact(&mut resp).await?;
    if resp[1] == 0x02 {
        let u = username.unwrap_or("");
        let p = password.unwrap_or("");
        let mut auth = vec![0x01, u.len() as u8];
        auth.extend_from_slice(u.as_bytes());
        auth.push(p.len() as u8);
        auth.extend_from_slice(p.as_bytes());
        ctrl.write_all(&auth).await?;
        let mut s = [0u8; 2];
        ctrl.read_exact(&mut s).await?;
        if s[1] != 0 {
            anyhow::bail!("socks5 auth failed");
        }
    } else if resp[1] != 0x00 {
        anyhow::bail!("socks5 unsupported auth method: {}", resp[1]);
    }
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut head = [0u8; 4];
    ctrl.read_exact(&mut head).await?;
    if head[1] != 0 {
        anyhow::bail!("socks5 udp associate failed: {}", head[1]);
    }
    let bind_ip = match head[3] {
        0x01 => {
            let mut b = [0u8; 4];
            ctrl.read_exact(&mut b).await?;
            IpAddr::from(b)
        }
        0x04 => {
            let mut b = [0u8; 16];
            ctrl.read_exact(&mut b).await?;
            IpAddr::from(b)
        }
        _ => anyhow::bail!("socks5 unsupported bind address type"),
    };
    let mut pb = [0u8; 2];
    ctrl.read_exact(&mut pb).await?;
    let bind_port = u16::from_be_bytes(pb);
    let ip = if bind_ip.is_unspecified() {
        resolve_host(server).await?
    } else {
        bind_ip
    };
    Ok((ctrl, SocketAddr::new(ip, bind_port)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_socks_addr_v4_and_domain() {
        let mut v4 = vec![0x01, 1, 2, 3, 4, 0x1f, 0x90];
        let (t, off) = parse_socks_addr(&v4).unwrap();
        assert_eq!(t.host, "1.2.3.4");
        assert_eq!(t.port, 8080);
        assert_eq!(off, v4.len());
        v4.extend_from_slice(b"payload");
        assert_eq!(&v4[off..], b"payload");

        let mut dom = vec![0x03, 7];
        dom.extend_from_slice(b"a.b.com");
        dom.extend_from_slice(&[0x00, 0x50]);
        let (t, off) = parse_socks_addr(&dom).unwrap();
        assert_eq!(t.host, "a.b.com");
        assert_eq!(t.port, 80);
        assert_eq!(off, dom.len());
    }
}
