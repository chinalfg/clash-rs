//! CNS 出站（jieluojun/mihomo transport/cns，GPL-3.0 同本项目）。
//!
//! TCP：连 server:port 后发伪装 CONNECT 请求：
//! ```text
//! CONNECT <headers.Host 或 "/"> HTTP/1.1
//! <key>: <base64(xor("target_host:port\0", password))>
//! <其余伪装头，排序输出>
//! ```
//! 读到 HTTP 200 后整条流双向 xor（每方向独立 pos 从 0 开始）。
//! xor 算法：`data[i] ^= password[pos] | pos`，pos 在密码长度内循环。
//!
//! UDP：握手同上，但 key 头后多一行 `<flag>`；之后帧格式为
//! `[2B 小端长度(=帧总长-2)][3B 0][atyp 1=v4/3=v6][IP][2B 大端端口][payload]`，
//! 整帧 xor 且写方向 pos 跨帧连续、读方向独立（与整流 xor 等价）。

use std::collections::HashMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use base64::Engine;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use super::Target;
use crate::udp::{UdpSink, WrapResponse};

#[derive(Debug, Clone)]
pub struct CnsNode {
    pub server: String,
    pub port: u16,
    pub key: String,
    pub password: String,
    pub flag: String,
    pub headers: HashMap<String, String>,
}

/// xor 加解密（同一运算）：`data[i] ^= password[pos] | pos`，pos 循环推进。
/// 密码为空时为恒等变换（配置缺 password 的兜底，避免 panic）。
pub fn xor_bytes(data: &mut [u8], password: &[u8], pos: &mut usize) {
    if password.is_empty() {
        return;
    }
    for b in data.iter_mut() {
        *b ^= password[*pos] | (*pos as u8);
        *pos += 1;
        if *pos >= password.len() {
            *pos = 0;
        }
    }
}

/// 加密目标地址：base64(xor("host:port\0"))。
pub fn encrypt_host(host: &str, port: u16, password: &str) -> String {
    let authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut data = authority.into_bytes();
    data.push(0);
    let mut pos = 0;
    xor_bytes(&mut data, password.as_bytes(), &mut pos);
    base64::engine::general_purpose::STANDARD.encode(&data)
}

/// CONNECT 目标行：headers.Host 伪装值（无端口补 :443），缺失用 "/"。
fn connect_target(node: &CnsNode) -> String {
    let host = node
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty());
    match host {
        None => "/".to_string(),
        Some(v) if v == "/" => v,
        Some(v) => {
            let has_port = v
                .rsplit_once(':')
                .map(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok())
                .unwrap_or(false);
            if has_port {
                v
            } else {
                format!("{v}:443")
            }
        }
    }
}

/// 构造 CNS 握手请求报文。
pub fn build_connect_request(node: &CnsNode, target: &Target, udp: bool) -> String {
    let mut req = format!("CONNECT {} HTTP/1.1\r\n", connect_target(node));
    req.push_str(&format!(
        "{}: {}\r\n",
        node.key,
        encrypt_host(&target.host, target.port, &node.password)
    ));
    if udp {
        req.push_str(&format!("{}\r\n", node.flag));
    }
    // 默认头 + 用户 headers 覆盖同名（大小写不敏感），按头名小写排序输出。
    let mut headers: Vec<(String, String)> = vec![
        ("Host".to_string(), node.server.clone()),
        ("DNT".to_string(), "1".to_string()),
        ("Connection".to_string(), "keep-alive".to_string()),
    ];
    for (k, v) in &node.headers {
        headers.retain(|(existing, _)| !existing.eq_ignore_ascii_case(k));
        headers.push((k.clone(), v.clone()));
    }
    headers.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req
}

/// 握手后的 xor 流（读/写方向独立 pos，均从 0 开始）。
pub struct CnsStream<S> {
    inner: S,
    password: Vec<u8>,
    read_pos: usize,
    write_pos: usize,
}

impl<S> CnsStream<S> {
    pub fn new(inner: S, password: &str) -> Self {
        Self {
            inner,
            password: password.as_bytes().to_vec(),
            read_pos: 0,
            write_pos: 0,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CnsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let unfilled = buf.initialize_unfilled();
        let mut inner_buf = ReadBuf::new(unfilled);
        match Pin::new(&mut this.inner).poll_read(cx, &mut inner_buf) {
            Poll::Ready(Ok(())) => {
                let n = inner_buf.filled().len();
                if n > 0 {
                    let filled = &mut inner_buf.filled_mut()[..n];
                    xor_bytes(filled, &this.password, &mut this.read_pos);
                }
                buf.advance(n);
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CnsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // 先在副本上按当前 pos 加密；只有实际写出的字节数推进 pos。
        let mut encrypted = buf.to_vec();
        let mut pos = this.write_pos;
        xor_bytes(&mut encrypted, &this.password, &mut pos);
        match Pin::new(&mut this.inner).poll_write(cx, &encrypted) {
            Poll::Ready(Ok(n)) => {
                // 推进 n 字节对应的 pos（密码为空时 xor 为恒等，pos 不动）。
                if !this.password.is_empty() {
                    this.write_pos = (this.write_pos + n) % this.password.len();
                }
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// 在已有流上做 CNS 握手（relay 叠加用）；逐字节读响应头，不吞后续隧道字节。
pub async fn handshake<S>(mut stream: S, node: &CnsNode, target: &Target, udp: bool) -> anyhow::Result<CnsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = build_connect_request(node, target, udp);
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;
    let mut head: Vec<u8> = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            anyhow::bail!("cns server closed during handshake");
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n") {
            break;
        }
        if head.len() > 64 * 1024 {
            anyhow::bail!("cns handshake response too long");
        }
    }
    let head_text = String::from_utf8_lossy(&head);
    let status_line = head_text.lines().next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if status != 200 {
        anyhow::bail!("cns connect failed: {status_line}");
    }
    Ok(CnsStream::new(stream, &node.password))
}

/// 直连 CNS 服务器并握手（TCP）。
pub async fn connect(node: &CnsNode, target: &Target) -> anyhow::Result<CnsStream<TcpStream>> {
    let tcp = crate::net::tcp_connect((node.server.as_str(), node.port)).await?;
    handshake(tcp, node, target, false).await
}

/// UDP 明文帧（未 xor）：`[2B 小端长度][3B 0][atyp][IP][2B 大端端口][payload]`。
/// 线上字节 = 整帧 xor（pos 跨帧连续），与在 CnsStream 上写明文帧等价。
pub fn encode_udp_frame(ip: IpAddr, port: u16, payload: &[u8]) -> Vec<u8> {
    let ip_bytes: Vec<u8> = match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    let atyp = if ip.is_ipv4() { 1u8 } else { 3u8 };
    // 长度字段 = 帧总长 - 2 = 3(零) + 1(atyp) + IP + 2(端口) + payload。
    let len = 3 + 1 + ip_bytes.len() + 2 + payload.len();
    let mut frame = Vec::with_capacity(2 + len);
    frame.extend_from_slice(&(len as u16).to_le_bytes());
    frame.extend_from_slice(&[0, 0, 0]);
    frame.push(atyp);
    frame.extend_from_slice(&ip_bytes);
    frame.extend_from_slice(&port.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// 解析 UDP 明文帧体（长度字段之后的部分），返回 (源 IP, 源端口, payload)。
pub fn decode_udp_frame_body(body: &[u8]) -> Option<(IpAddr, u16, &[u8])> {
    if body.len() < 3 + 1 + 4 + 2 {
        return None;
    }
    let atyp = body[3];
    let (ip, off) = match atyp {
        1 => (
            IpAddr::from([body[4], body[5], body[6], body[7]]),
            8,
        ),
        3 => {
            if body.len() < 3 + 1 + 16 + 2 {
                return None;
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&body[4..20]);
            (IpAddr::from(b), 20)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([body[off], body[off + 1]]);
    Some((ip, port, &body[off + 2..]))
}

/// CNS UDP 会话：与 udp::proxy::spawn_proxy_session 相同契约，
/// 供 UDP 分发处接线（Proxy::Cns 分支调用本函数）。
pub async fn spawn_udp_session(
    node: CnsNode,
    target: Target,
    sink: UdpSink,
    wrap_response: WrapResponse,
) -> anyhow::Result<mpsc::UnboundedSender<Vec<u8>>> {
    let target_ip = crate::config::resolve_host(&target.host).await?;
    let tcp = crate::net::tcp_connect((node.server.as_str(), node.port)).await?;
    let stream = handshake(tcp, &node, &target, true).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let t = target.clone();
    tokio::spawn(async move {
        loop {
            let mut len_buf = [0u8; 2];
            if reader.read_exact(&mut len_buf).await.is_err() {
                break;
            }
            let len = u16::from_le_bytes(len_buf) as usize;
            if len == 0 || len > 65535 {
                break;
            }
            let mut body = vec![0u8; len];
            if reader.read_exact(&mut body).await.is_err() {
                break;
            }
            if let Some((_ip, _port, payload)) = decode_udp_frame_body(&body) {
                sink(wrap_response(payload, &t));
            }
        }
    });
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(payload) = rx.recv().await {
            let frame = encode_udp_frame(target_ip, target.port, &payload);
            if writer.write_all(&frame).await.is_err() || writer.flush().await.is_err() {
                break;
            }
        }
    });
    Ok(tx)
}

/// 从 Proxy::Cns 构造节点参数（outbound 分发与 UDP 分发共用）。
pub fn node_from_proxy(proxy: &crate::config::Proxy) -> Option<CnsNode> {
    match proxy {
        crate::config::Proxy::Cns {
            server,
            port,
            key,
            password,
            flag,
            headers,
            ..
        } => Some(CnsNode {
            server: server.clone(),
            port: *port,
            key: key.clone(),
            password: password.clone(),
            flag: flag.clone(),
            headers: headers.clone(),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn xor_known_vector_and_roundtrip() {
        // password="ab": pos0: 'a'|0=0x61, pos1: 'b'|1=0x63, pos 回绕 pos0: 0x61...
        let mut data = *b"AAAA";
        let mut pos = 0;
        xor_bytes(&mut data, b"ab", &mut pos);
        assert_eq!(data, [0x20, 0x22, 0x20, 0x22]);
        assert_eq!(pos, 0);
        // 跨调用 pos 连续。
        let mut data2 = *b"A";
        let mut pos = 1;
        xor_bytes(&mut data2, b"ab", &mut pos);
        assert_eq!(data2, [0x22]);
        assert_eq!(pos, 0);
        // 往返。
        let plain = b"hello cns world";
        let mut buf = plain.to_vec();
        let mut p = 0;
        xor_bytes(&mut buf, b"secret", &mut p);
        let mut p = 0;
        xor_bytes(&mut buf, b"secret", &mut p);
        assert_eq!(buf, plain);
    }

    #[test]
    fn encrypt_host_decodes_back() {
        let encoded = encrypt_host("example.com", 443, "pw123");
        let mut raw = base64::engine::general_purpose::STANDARD
            .decode(&encoded)
            .unwrap();
        let mut pos = 0;
        xor_bytes(&mut raw, b"pw123", &mut pos);
        assert_eq!(raw, b"example.com:443\0");
    }

    #[test]
    fn connect_request_layout() {
        let mut headers = HashMap::new();
        headers.insert("Host".to_string(), "front.example.com".to_string());
        let node = CnsNode {
            server: "1.2.3.4".into(),
            port: 443,
            key: "Meng".into(),
            password: "pw".into(),
            flag: "httpUDP".into(),
            headers,
        };
        let target = Target {
            host: "example.com".into(),
            port: 443,
        };
        let req = build_connect_request(&node, &target, false);
        let mut lines = req.lines();
        // 伪装 Host 无端口补 :443。
        assert_eq!(lines.next(), Some("CONNECT front.example.com:443 HTTP/1.1"));
        let key_line = lines.next().unwrap();
        assert!(key_line.starts_with("Meng: "));
        let rest: Vec<&str> = lines.collect();
        // 用户 Host 覆盖默认 Host；排序 connection < dnt < host。
        assert_eq!(
            rest,
            vec![
                "Connection: keep-alive",
                "DNT: 1",
                "Host: front.example.com",
                ""
            ]
        );
        // UDP：key 头后多一行 flag。
        let req = build_connect_request(&node, &target, true);
        let lines: Vec<&str> = req.lines().collect();
        assert_eq!(lines[2], "httpUDP");
        // 无伪装 Host 时 CONNECT / 且默认 Host=server。
        let node2 = CnsNode {
            headers: HashMap::new(),
            ..node.clone()
        };
        let req = build_connect_request(&node2, &target, false);
        assert!(req.starts_with("CONNECT / HTTP/1.1\r\n"));
        assert!(req.contains("Host: 1.2.3.4\r\n"));
    }

    #[test]
    fn udp_frame_layout_and_xor_continuity() {
        let frame = encode_udp_frame("1.2.3.4".parse().unwrap(), 53, b"hi");
        // 总长 2+3+1+4+2+2=14，长度字段 12 小端。
        assert_eq!(&frame[..2], &[12, 0]);
        assert_eq!(&frame[2..5], &[0, 0, 0]);
        assert_eq!(frame[5], 1);
        assert_eq!(&frame[6..10], &[1, 2, 3, 4]);
        assert_eq!(&frame[10..12], &[0, 53]);
        assert_eq!(&frame[12..], b"hi");
        let (ip, port, payload) = decode_udp_frame_body(&frame[2..]).unwrap();
        assert_eq!(ip.to_string(), "1.2.3.4");
        assert_eq!(port, 53);
        assert_eq!(payload, b"hi");
        // 整帧 xor、pos 跨帧连续：两帧拼起来 xor == 分开连续 xor。
        let f2 = encode_udp_frame("1.2.3.4".parse().unwrap(), 53, b"yo");
        let mut joined = frame.clone();
        joined.extend_from_slice(&f2);
        let mut pos = 0;
        xor_bytes(&mut joined, b"pw", &mut pos);
        let mut a = frame.clone();
        let mut b = f2.clone();
        let mut pos = 0;
        xor_bytes(&mut a, b"pw", &mut pos);
        xor_bytes(&mut b, b"pw", &mut pos);
        a.extend_from_slice(&b);
        assert_eq!(joined, a);
    }

    #[tokio::test]
    async fn udp_session_echo() {
        use tokio::net::TcpListener;
        use tokio::sync::mpsc;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = s.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req = String::from_utf8_lossy(&buf).to_string();
            // UDP 握手：key 头后一行 flag。
            assert!(req.contains("\r\nhttpUDP\r\n"), "{req}");
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            // 读一帧（整帧 xor，读 pos 从 0）。
            let mut len_buf = [0u8; 2];
            s.read_exact(&mut len_buf).await.unwrap();
            let mut pos = 0;
            xor_bytes(&mut len_buf, b"pw", &mut pos);
            let len = u16::from_le_bytes(len_buf) as usize;
            let mut body = vec![0u8; len];
            s.read_exact(&mut body).await.unwrap();
            xor_bytes(&mut body, b"pw", &mut pos);
            let (ip, port, payload) = decode_udp_frame_body(&body).unwrap();
            assert_eq!(ip.to_string(), "8.8.8.8");
            assert_eq!(port, 53);
            assert_eq!(payload, b"query");
            // 回一帧（写 pos 独立从 0）。
            let mut frame = encode_udp_frame(ip, port, b"answer");
            let mut pos = 0;
            xor_bytes(&mut frame, b"pw", &mut pos);
            s.write_all(&frame).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        });
        let node = CnsNode {
            server: addr.ip().to_string(),
            port: addr.port(),
            key: "Meng".into(),
            password: "pw".into(),
            flag: "httpUDP".into(),
            headers: HashMap::new(),
        };
        let target = Target {
            host: "8.8.8.8".into(),
            port: 53,
        };
        let (tx_done, mut rx_done) = mpsc::unbounded_channel::<Vec<u8>>();
        let sink: UdpSink = Arc::new(move |data| {
            let _ = tx_done.send(data);
        });
        let wrap: WrapResponse = Arc::new(|data, _| data.to_vec());
        let tx = spawn_udp_session(node, target, sink, wrap).await.unwrap();
        tx.send(b"query".to_vec()).unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(3), rx_done.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, b"answer");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn tcp_handshake_and_xor_echo() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            // 读请求头。
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = s.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req = String::from_utf8_lossy(&buf).to_string();
            assert!(req.starts_with("CONNECT front.example.com:443 HTTP/1.1\r\n"), "{req}");
            assert!(req.contains("\r\nMeng: "));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            // 之后 xor 流：读 4 字节解密后加密回送（双方向 pos 独立从 0）。
            let mut data = [0u8; 4];
            s.read_exact(&mut data).await.unwrap();
            let mut pos = 0;
            xor_bytes(&mut data, b"pw", &mut pos);
            assert_eq!(&data, b"ping");
            let mut reply = *b"pong";
            let mut pos = 0;
            xor_bytes(&mut reply, b"pw", &mut pos);
            s.write_all(&reply).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        });
        let mut headers = HashMap::new();
        headers.insert("Host".to_string(), "front.example.com".to_string());
        let node = CnsNode {
            server: addr.ip().to_string(),
            port: addr.port(),
            key: "Meng".into(),
            password: "pw".into(),
            flag: "httpUDP".into(),
            headers,
        };
        let target = Target {
            host: "example.com".into(),
            port: 443,
        };
        let mut stream = connect(&node, &target).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        server.await.unwrap();
    }
}
