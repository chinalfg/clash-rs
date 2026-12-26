//! Trojan 出站协议（Trojan-Go / Trojan 兼容）。
//!
//! 握手：`SHA224(password).hex() + "\r\n" + cmd(0x01) + [ATYP][ADDR][PORT] + "\r\n"`
//! 必须运行在 TLS 之上，之后为明文双向转发。

use sha2::{Digest, Sha224};
use tokio::io::AsyncWriteExt;

use super::{encode_target_addr, tls, ProxyStream, Target};
use tokio::net::TcpStream;

pub struct TrojanNode {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
}

/// 建立 Trojan 隧道并返回已完成握手的 TLS 流。
pub async fn connect(node: &TrojanNode, target: &Target) -> anyhow::Result<ProxyStream> {
    let tcp = crate::net::tcp_connect((node.server.as_str(), node.port)).await?;
    connect_over(tcp, node, target).await
}

/// 在已有流上建 Trojan 隧道（relay 链式转发用）。
pub async fn connect_over<S>(base: S, node: &TrojanNode, target: &Target) -> anyhow::Result<ProxyStream>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let sni = node.sni.as_deref().unwrap_or(&node.server);
    let stream = tls::connect_any(base, sni, node.skip_cert_verify).await?;
    handshake(stream, &node.password, target).await
}

/// 在已建立的传输流上写 Trojan TCP CONNECT 请求头。
pub async fn handshake<S>(
    stream: S,
    password: &str,
    target: &Target,
) -> anyhow::Result<ProxyStream>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    handshake_cmd(stream, password, target, 0x01).await
}

/// Trojan 请求头，cmd: 0x01=CONNECT，0x03=UDP ASSOCIATE。
pub async fn handshake_cmd<S>(
    mut stream: S,
    password: &str,
    target: &Target,
    cmd: u8,
) -> anyhow::Result<ProxyStream>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let mut hasher = Sha224::new();
    hasher.update(password.as_bytes());
    let hex: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut head = Vec::with_capacity(64);
    head.extend_from_slice(hex.as_bytes());
    head.extend_from_slice(b"\r\n");
    head.push(cmd); // CMD: 1=CONNECT 3=UDP ASSOCIATE
    head.extend_from_slice(&encode_target_addr(target));
    head.extend_from_slice(b"\r\n");
    stream.write_all(&head).await?;
    stream.flush().await?;
    Ok(ProxyStream::Boxed(Box::new(stream)))
}

/// 编码 Trojan UDP 数据报：`[ATYP][ADDR][PORT][Length u16 BE][CRLF][Payload]`。
pub fn encode_udp_packet(target: &Target, payload: &[u8]) -> Vec<u8> {
    let addr = encode_target_addr(target);
    let mut out = Vec::with_capacity(addr.len() + 4 + payload.len());
    out.extend_from_slice(&addr);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(payload);
    out
}

/// 解析 Trojan UDP 数据报头，返回 (目标, 头长, 载荷长)；数据不足返回 None。
pub fn parse_udp_packet_head(buf: &[u8]) -> Option<(Target, usize, usize)> {
    let mut off = 1;
    let host = match *buf.first()? {
        0x01 => {
            if off + 4 > buf.len() {
                return None;
            }
            let h = std::net::Ipv4Addr::new(buf[off], buf[off + 1], buf[off + 2], buf[off + 3])
                .to_string();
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
            std::net::IpAddr::from(b).to_string()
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
    if off + 2 + 2 + 2 > buf.len() {
        return None;
    }
    let port = u16::from_be_bytes([buf[off], buf[off + 1]]);
    off += 2;
    let payload_len = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
    off += 2;
    if &buf[off..off + 2] != b"\r\n" {
        return None;
    }
    off += 2;
    Some((Target { host, port }, off, payload_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_packet_roundtrip() {
        let target = Target {
            host: "example.com".into(),
            port: 53,
        };
        let pkt = encode_udp_packet(&target, b"hello");
        let (t, head_len, payload_len) = parse_udp_packet_head(&pkt).unwrap();
        assert_eq!(t.host, "example.com");
        assert_eq!(t.port, 53);
        assert_eq!(payload_len, 5);
        assert_eq!(&pkt[head_len..], b"hello");

        let target = Target {
            host: "1.2.3.4".into(),
            port: 5353,
        };
        let pkt = encode_udp_packet(&target, b"x");
        assert_eq!(pkt[0], 0x01);
        let (t, head_len, _) = parse_udp_packet_head(&pkt).unwrap();
        assert_eq!(t.host, "1.2.3.4");
        assert_eq!(&pkt[head_len..], b"x");
        assert!(parse_udp_packet_head(&pkt[..3]).is_none());
    }
    /// UDP ASSOCIATE 假服务端：断言 cmd=0x03、数据报格式，回包解析。
    #[tokio::test]
    async fn udp_associate_fake_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let target = Target {
            host: "1.2.3.4".into(),
            port: 5353,
        };
        let server_task = tokio::spawn(async move {
            // 56B hex sha224 + CRLF + cmd + atyp + addr + port + CRLF
            let mut head = [0u8; 56 + 2 + 1 + 1 + 4 + 2 + 2];
            server.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[56..58], b"\r\n");
            assert_eq!(head[58], 0x03); // UDP ASSOCIATE
            assert_eq!(head[59], 0x01); // IPv4
            assert_eq!(&head[60..64], &[1, 2, 3, 4]);
            assert_eq!(&head[64..66], &5353u16.to_be_bytes());
            assert_eq!(&head[66..68], b"\r\n");
            // 读一个数据报并回 echo
            let mut pkt_head = [0u8; 1 + 4 + 2 + 2 + 2];
            server.read_exact(&mut pkt_head).await.unwrap();
            let len = u16::from_be_bytes([pkt_head[7], pkt_head[8]]) as usize;
            assert_eq!(&pkt_head[9..11], b"\r\n");
            let mut payload = vec![0u8; len];
            server.read_exact(&mut payload).await.unwrap();
            assert_eq!(&payload, b"ping");
            let reply = encode_udp_packet(
                &Target {
                    host: "1.2.3.4".into(),
                    port: 5353,
                },
                b"pong",
            );
            server.write_all(&reply).await.unwrap();
            server.flush().await.unwrap();
        });
        let mut stream = handshake_cmd(client, "secret", &target, 0x03).await.unwrap();
        stream
            .write_all(&encode_udp_packet(&target, b"ping"))
            .await
            .unwrap();
        stream.flush().await.unwrap();
        let mut buf = vec![0u8; 64];
        let n = stream.read(&mut buf).await.unwrap();
        let (t, head_len, payload_len) = parse_udp_packet_head(&buf[..n]).unwrap();
        assert_eq!(t.host, "1.2.3.4");
        assert_eq!(&buf[head_len..head_len + payload_len], b"pong");
        server_task.await.unwrap();
    }

}
