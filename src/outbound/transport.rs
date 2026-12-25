//! 通用传输层：ws / h2 / grpc(Gun) / httpupgrade，VMess/VLESS/Trojan 共用。
//!
//! - h2：Xray/mihomo HTTP/2 传输，单个 PUT 请求的请求体上行、响应体下行，
//!   `:authority` 取 h2-opts.host 首项（缺省由上层填 servername/server），
//!   path 缺省 `/`。
//! - grpc：Gun 传输，POST `/{service-name}/Tun`，每条消息为
//!   `[0x00][4B 长度][protobuf field1 bytes]`；支持 max-connections /
//!   min-streams / max-streams 连接池复用与 ping-interval 保活。
//! - httpupgrade：HTTP/1.1 Upgrade 握手后裸流（无 WS 分帧），等价于
//!   mihomo ws-opts 的 v2ray-http-upgrade。
//! - ws：WebSocket 二进制帧（meta-protocol 实现，含 early data）。

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::config::{GrpcOpts, H2Opts, HttpUpgradeOpts, WsOpts};

/// 传输方式（network 字段归一化）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    Tcp,
    Ws,
    H2,
    Grpc,
    HttpUpgrade,
    Xhttp,
    /// TCP + HTTP 伪装头（network: http）。
    HttpMasquerade,
}

impl TransportKind {
    pub fn parse(network: Option<&str>) -> anyhow::Result<Self> {
        let n = network
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        Ok(match n.as_str() {
            "tcp" | "raw" | "none" => Self::Tcp,
            "ws" | "websocket" => Self::Ws,
            "h2" | "http2" => Self::H2,
            "grpc" | "gun" => Self::Grpc,
            "httpupgrade" | "http-upgrade" | "http_upgrade" => Self::HttpUpgrade,
            "xhttp" | "splithttp" => Self::Xhttp,
            "http" => Self::HttpMasquerade,
            other => anyhow::bail!(
                "unsupported transport network: {other} (supported: tcp/ws/h2/grpc/httpupgrade/xhttp/http)"
            ),
        })
    }

    /// 该传输在 TLS 握手时应宣告的 ALPN（None 表示用节点配置/默认）。
    pub fn alpn(&self) -> Option<Vec<String>> {
        match self {
            Self::H2 | Self::Grpc => Some(vec!["h2".to_string()]),
            Self::Ws | Self::HttpUpgrade => Some(vec!["http/1.1".to_string()]),
            _ => None,
        }
    }
}

/// 一次传输叠加所需的全部选项（由上层从节点配置组装）。
#[derive(Clone, Default)]
pub struct TransportOpts {
    pub kind: Option<TransportKind>,
    pub ws_opts: Option<WsOpts>,
    pub h2_opts: Option<H2Opts>,
    pub grpc_opts: Option<GrpcOpts>,
    pub http_upgrade_opts: Option<HttpUpgradeOpts>,
}

impl TransportOpts {
    pub fn kind(&self) -> TransportKind {
        self.kind.unwrap_or(TransportKind::Tcp)
    }
}

/// 在已叠加安全层（或明文）的 base 流上叠加传输层。
///
/// - `authority`：ws Host / grpc :authority 的缺省值（servername 或 server:port）。
/// - `scheme`：https / http（h2/grpc 的 :scheme）。
/// - `pool_key`：grpc 连接池键；None 表示不复用（relay 前一跳等场景，
///   物理连接不唯一时必须传 None）。
pub async fn apply(
    base: meta_protocol::BoxStream,
    opts: &TransportOpts,
    authority: &str,
    scheme: &str,
    pool_key: Option<String>,
) -> anyhow::Result<meta_protocol::BoxStream> {
    match opts.kind() {
        TransportKind::Tcp | TransportKind::HttpMasquerade => Ok(base),
        TransportKind::Ws => {
            let ws = opts.ws_opts.clone().unwrap_or_default().to_meta();
            let (stream, _) = meta_protocol::websocket::connect(base, authority, &ws, &[]).await?;
            Ok(stream)
        }
        TransportKind::HttpUpgrade => {
            let up = opts.http_upgrade_opts.clone().unwrap_or_default();
            // host 优先取 http-upgrade-opts.host，其次 headers.Host，最后 authority。
            let host = up
                .host
                .clone()
                .filter(|v| !v.trim().is_empty())
                .or_else(|| {
                    up.headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                        .map(|(_, v)| v.clone())
                })
                .unwrap_or_else(|| authority.to_string());
            let mut ws = meta_config::WsOptions {
                path: up
                    .path
                    .clone()
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| "/".to_string()),
                v2ray_http_upgrade: true,
                ..Default::default()
            };
            ws.headers.insert("Host".to_string(), host);
            for (k, v) in &up.headers {
                if !k.eq_ignore_ascii_case("host") {
                    ws.headers.insert(k.clone(), v.clone());
                }
            }
            let (stream, _) =
                meta_protocol::websocket::connect(base, authority, &ws, &[]).await?;
            Ok(stream)
        }
        TransportKind::H2 => {
            let h2 = opts.h2_opts.clone().unwrap_or_default();
            let host = h2
                .host
                .iter()
                .map(|v| v.trim().to_string())
                .find(|v| !v.is_empty())
                .unwrap_or_else(|| authority.to_string());
            let path = normalize_path(h2.path.as_deref());
            h2_connect(base, scheme, &host, &path, &h2.headers).await
        }
        TransportKind::Grpc => {
            let grpc = opts.grpc_opts.clone().unwrap_or_default();
            grpc_connect(base, scheme, authority, &grpc, pool_key).await
        }
        TransportKind::Xhttp => {
            anyhow::bail!("xhttp transport is handled by the xhttp module, not transport::apply")
        }
    }
}

fn normalize_path(path: Option<&str>) -> String {
    let p = path.map(str::trim).filter(|v| !v.is_empty()).unwrap_or("/");
    if p.starts_with('/') {
        p.to_string()
    } else {
        format!("/{p}")
    }
}

// ---------------- h2 ----------------

async fn h2_connect(
    base: meta_protocol::BoxStream,
    scheme: &str,
    host: &str,
    path: &str,
    headers: &HashMap<String, String>,
) -> anyhow::Result<meta_protocol::BoxStream> {
    let (mut sender, connection) = h2::client::handshake(base).await?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::debug!("h2 transport connection closed: {e}");
        }
    });
    let mut builder = http::Request::builder()
        .method(http::Method::PUT)
        .uri(format!("{scheme}://{host}{path}"))
        .header(http::header::ACCEPT_ENCODING, "identity");
    let mut entries: Vec<(&String, &String)> = headers.iter().collect();
    entries.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));
    for (k, v) in entries {
        if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("accept-encoding") {
            continue;
        }
        builder = builder.header(k.as_str(), v.as_str());
    }
    let request = builder.body(())?;
    sender = sender.ready().await?;
    let (response, send) = sender.send_request(request, false)?;
    Ok(Box::new(H2Stream {
        _sender: sender,
        send,
        response: Some(response),
        recv: None,
        pending: Bytes::new(),
        closed: false,
        send_closed: false,
    }))
}

/// HTTP/2 单请求双向流：请求体上行、响应体下行。
struct H2Stream {
    _sender: h2::client::SendRequest<Bytes>,
    send: h2::SendStream<Bytes>,
    response: Option<h2::client::ResponseFuture>,
    recv: Option<h2::RecvStream>,
    pending: Bytes,
    closed: bool,
    send_closed: bool,
}

impl AsyncRead for H2Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.pending.is_empty() {
            let n = out.remaining().min(self.pending.len());
            let chunk = self.pending.split_to(n);
            out.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        if self.closed {
            return Poll::Ready(Ok(()));
        }
        if self.recv.is_none() {
            let response = ready!(
                Pin::new(self.response.as_mut().expect("h2 response future"))
                    .poll(cx)
            )
            .map_err(io::Error::other)?;
            if !response.status().is_success() {
                return Poll::Ready(Err(io::Error::other(format!(
                    "h2 transport rejected: {}",
                    response.status()
                ))));
            }
            self.recv = Some(response.into_body());
            self.response = None;
        }
        let recv = self.recv.as_mut().unwrap();
        match ready!(Pin::new(&mut *recv).poll_data(cx)) {
            Some(Ok(data)) => {
                let _ = recv.flow_control().release_capacity(data.len());
                self.pending = data;
                self.poll_read(cx, out)
            }
            Some(Err(e)) => Poll::Ready(Err(io::Error::other(e))),
            None => {
                self.closed = true;
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.send_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let n = buf.len().min(64 * 1024);
        self.send.reserve_capacity(n);
        while self.send.capacity() < n {
            match ready!(self.send.poll_capacity(cx)) {
                Some(Ok(_)) => {}
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            }
        }
        self.send
            .send_data(Bytes::copy_from_slice(&buf[..n]), false)
            .map_err(io::Error::other)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.send_closed {
            self.send_closed = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

// ---------------- grpc (Gun) ----------------

fn varint(mut value: usize, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

fn decode_varint(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut value = 0usize;
    for (i, byte) in bytes.iter().copied().take(10).enumerate() {
        value |= usize::from(byte & 0x7f) << (i * 7);
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
    }
    None
}

/// Gun 消息帧：`[0x00][4B BE 长度][0x0a][varint 长度][载荷]`。
pub fn gun_frame(payload: &[u8]) -> Bytes {
    let mut proto = Vec::with_capacity(payload.len() + 10);
    proto.push(0x0a);
    varint(payload.len(), &mut proto);
    proto.extend_from_slice(payload);
    let mut frame = Vec::with_capacity(proto.len() + 5);
    frame.push(0);
    frame.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    frame.extend(proto);
    Bytes::from(frame)
}

#[derive(Clone)]
struct GrpcPhysical {
    id: u64,
    sender: h2::client::SendRequest<Bytes>,
    active: Arc<AtomicUsize>,
}

fn grpc_pool() -> &'static Mutex<HashMap<String, Vec<GrpcPhysical>>> {
    static POOL: OnceLock<Mutex<HashMap<String, Vec<GrpcPhysical>>>> = OnceLock::new();
    POOL.get_or_init(Default::default)
}

fn grpc_remove(key: &str, id: u64) {
    let mut pool = grpc_pool().lock().unwrap();
    if let Some(list) = pool.get_mut(key) {
        list.retain(|p| p.id != id);
        if list.is_empty() {
            pool.remove(key);
        }
    }
}

/// 是否复用最闲的物理连接（与 mihomo gun 池语义一致）：
/// max-connections>0 时连接数未达上限且最闲负载 >= min-streams 则新开；
/// 否则负载 < max-streams（或 max-streams=0 不限）时复用。
fn reuse_least_loaded(load: usize, connections: usize, opts: &GrpcOpts) -> bool {
    if load == 0 {
        return true;
    }
    let max_conn = opts.max_connections.unwrap_or(0);
    if max_conn > 0 {
        connections >= max_conn || load < opts.min_streams.unwrap_or(0)
    } else {
        let max_streams = opts.max_streams.unwrap_or(0);
        max_streams == 0 || load < max_streams
    }
}

async fn grpc_connect(
    base: meta_protocol::BoxStream,
    scheme: &str,
    authority: &str,
    opts: &GrpcOpts,
    pool_key: Option<String>,
) -> anyhow::Result<meta_protocol::BoxStream> {
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    let mut incoming = Some(base);
    let (mut sender, active) = loop {
        if let Some(key) = &pool_key {
            let pooled = {
                let pool = grpc_pool().lock().unwrap();
                pool.get(key).and_then(|list| {
                    let least = list.iter().min_by_key(|p| p.active.load(Ordering::Relaxed))?;
                    let load = least.active.load(Ordering::Relaxed);
                    reuse_least_loaded(load, list.len(), opts).then(|| least.clone())
                })
            };
            if let Some(physical) = pooled {
                physical.active.fetch_add(1, Ordering::Relaxed);
                match physical.sender.ready().await {
                    Ok(sender) => {
                        drop(incoming.take());
                        break (sender, physical.active.clone());
                    }
                    Err(_) => {
                        physical.active.fetch_sub(1, Ordering::Relaxed);
                        grpc_remove(key, physical.id);
                        continue;
                    }
                }
            }
        }
        let stream = incoming
            .take()
            .ok_or_else(|| anyhow::anyhow!("grpc transport stream consumed"))?;
        let (sender, mut connection) = h2::client::handshake(stream).await?;
        let active = Arc::new(AtomicUsize::new(1));
        if let Some(key) = &pool_key {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            grpc_pool()
                .lock()
                .unwrap()
                .entry(key.clone())
                .or_default()
                .push(GrpcPhysical {
                    id,
                    sender: sender.clone(),
                    active: active.clone(),
                });
            if let Some(interval) = opts.ping_interval.filter(|v| *v > 0) {
                if let Some(mut ping) = connection.ping_pong() {
                    tokio::spawn(async move {
                        let mut timer = tokio::time::interval(Duration::from_secs(interval));
                        loop {
                            timer.tick().await;
                            if ping.ping(h2::Ping::opaque()).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
            let cleanup_key = key.clone();
            tokio::spawn(async move {
                if let Err(e) = connection.await {
                    tracing::debug!("grpc transport connection closed: {e}");
                }
                grpc_remove(&cleanup_key, id);
            });
        } else {
            tokio::spawn(async move {
                let _ = connection.await;
            });
        }
        break (sender.ready().await?, active);
    };
    let user_agent = opts
        .user_agent
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("grpc-go/1.36.0");
    let request = http::Request::post(format!("{scheme}://{authority}{}", opts.path()))
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .header(http::header::USER_AGENT, user_agent)
        .header("te", "trailers")
        .body(())?;
    let (response, send) = sender.send_request(request, false)?;
    Ok(Box::new(GrpcStream {
        _sender: sender,
        send,
        response: Some(response),
        recv: None,
        incoming: Vec::new(),
        payload: Vec::new(),
        payload_at: 0,
        closed: false,
        send_closed: false,
        active,
    }))
}

struct GrpcStream {
    _sender: h2::client::SendRequest<Bytes>,
    send: h2::SendStream<Bytes>,
    response: Option<h2::client::ResponseFuture>,
    recv: Option<h2::RecvStream>,
    incoming: Vec<u8>,
    payload: Vec<u8>,
    payload_at: usize,
    closed: bool,
    send_closed: bool,
    active: Arc<AtomicUsize>,
}

impl Drop for GrpcStream {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
    }
}

impl GrpcStream {
    /// 从 incoming 解析一条 Gun 消息到 payload；Ok(true)=已解析。
    fn parse(&mut self) -> io::Result<bool> {
        if self.incoming.len() < 5 {
            return Ok(false);
        }
        if self.incoming[0] != 0 {
            return Err(io::Error::other("compressed gRPC messages are unsupported"));
        }
        let length = u32::from_be_bytes(self.incoming[1..5].try_into().unwrap()) as usize;
        if length > 16 * 1024 * 1024 {
            return Err(io::Error::other("oversized gRPC message"));
        }
        if self.incoming.len() < 5 + length {
            return Ok(false);
        }
        let proto = &self.incoming[5..5 + length];
        if proto.first() != Some(&0x0a) {
            return Err(io::Error::other("invalid Gun protobuf message"));
        }
        let (payload_len, prefix) = decode_varint(&proto[1..])
            .ok_or_else(|| io::Error::other("invalid Gun protobuf length"))?;
        let start = 1 + prefix;
        if start + payload_len != proto.len() {
            return Err(io::Error::other("invalid Gun protobuf payload"));
        }
        self.payload = proto[start..].to_vec();
        self.payload_at = 0;
        self.incoming.drain(..5 + length);
        Ok(true)
    }
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.payload_at < self.payload.len() {
            let n = out.remaining().min(self.payload.len() - self.payload_at);
            out.put_slice(&self.payload[self.payload_at..self.payload_at + n]);
            self.payload_at += n;
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.parse()? {
                if self.payload.is_empty() {
                    continue;
                }
                return self.poll_read(cx, out);
            }
            if self.closed {
                return Poll::Ready(Ok(()));
            }
            if self.recv.is_none() {
                let response = ready!(
                    Pin::new(self.response.as_mut().expect("grpc response future")).poll(cx)
                )
                .map_err(io::Error::other)?;
                if !response.status().is_success() {
                    return Poll::Ready(Err(io::Error::other(format!(
                        "grpc transport rejected: {}",
                        response.status()
                    ))));
                }
                self.recv = Some(response.into_body());
                self.response = None;
            }
            let recv = self.recv.as_mut().unwrap();
            match ready!(Pin::new(&mut *recv).poll_data(cx)) {
                Some(Ok(data)) => {
                    let _ = recv.flow_control().release_capacity(data.len());
                    self.incoming.extend_from_slice(&data);
                }
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                None => self.closed = true,
            }
        }
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.send_closed {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let n = buf.len().min(16 * 1024);
        let frame = gun_frame(&buf[..n]);
        self.send.reserve_capacity(frame.len());
        while self.send.capacity() < frame.len() {
            match ready!(self.send.poll_capacity(cx)) {
                Some(Ok(_)) => {}
                Some(Err(e)) => return Poll::Ready(Err(io::Error::other(e))),
                None => return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())),
            }
        }
        self.send.send_data(frame, false).map_err(io::Error::other)?;
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.send_closed {
            self.send_closed = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn kind_parse_and_alpn() {
        assert_eq!(TransportKind::parse(None).unwrap(), TransportKind::Tcp);
        assert_eq!(TransportKind::parse(Some("h2")).unwrap(), TransportKind::H2);
        assert_eq!(
            TransportKind::parse(Some("httpupgrade")).unwrap(),
            TransportKind::HttpUpgrade
        );
        assert_eq!(
            TransportKind::parse(Some("http-upgrade")).unwrap(),
            TransportKind::HttpUpgrade
        );
        assert!(TransportKind::parse(Some("mkcp")).is_err());
        assert_eq!(TransportKind::Grpc.alpn().unwrap(), vec!["h2".to_string()]);
        assert_eq!(
            TransportKind::HttpUpgrade.alpn().unwrap(),
            vec!["http/1.1".to_string()]
        );
    }

    #[test]
    fn gun_frame_shape() {
        let frame = gun_frame(b"hello");
        assert_eq!(&frame[..7], &[0, 0, 0, 0, 7, 0x0a, 5]);
        assert_eq!(&frame[7..], b"hello");
    }

    /// 本地 h2 服务端：断言 PUT/authority/path，回显请求体。
    #[tokio::test]
    async fn h2_put_echo() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server).await.unwrap();
            let (request, mut respond) = conn.accept().await.unwrap().unwrap();
            assert_eq!(request.method(), http::Method::PUT);
            assert_eq!(request.uri().path(), "/h2path");
            assert_eq!(request.uri().authority().unwrap(), "front.example");
            assert_eq!(request.uri().scheme_str(), Some("https"));
            let handler = tokio::spawn(async move {
                let mut body = request.into_body();
                let response = http::Response::builder().status(200).body(()).unwrap();
                let mut send = respond.send_response(response, false).unwrap();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    let size = chunk.len();
                    send.send_data(chunk, false).unwrap();
                    body.flow_control().release_capacity(size).unwrap();
                }
                send.send_data(Bytes::new(), true).unwrap();
            });
            tokio::pin!(handler);
            loop {
                tokio::select! {
                    r = &mut handler => { r.unwrap(); break; }
                    incoming = conn.accept() => assert!(incoming.is_none()),
                }
            }
        });
        let opts = TransportOpts {
            kind: Some(TransportKind::H2),
            h2_opts: Some(H2Opts {
                host: vec!["front.example".to_string()],
                path: Some("/h2path".to_string()),
                headers: HashMap::new(),
            }),
            ..Default::default()
        };
        let mut stream = apply(Box::new(client), &opts, "origin.example:443", "https", None)
            .await
            .unwrap();
        stream.write_all(b"ping-h2").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 7];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping-h2");
        stream.shutdown().await.unwrap();
        // 等服务端读到 END_STREAM 并回 END_STREAM，避免 drop 时 RST 抢跑。
        let mut eof = [0u8; 1];
        // 服务端关连接与 END_STREAM 到达存在竞态，EOF 或 BrokenPipe 均可。
        match stream.read(&mut eof).await {
            Ok(0) => {}
            Ok(n) => panic!("unexpected extra data: {n}"),
            Err(_) => {}
        }
        drop(stream);
        server_task.await.unwrap();
    }

    /// 本地 Gun 服务端：断言路径/头，回显消息载荷；第二次连接走池复用。
    #[tokio::test]
    async fn grpc_gun_echo_and_pool_reuse() {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::handshake(server).await.unwrap();
            let mut streams = 0;
            while let Some(accepted) = conn.accept().await {
                let (request, mut respond) = accepted.unwrap();
                streams += 1;
                assert_eq!(request.uri().path(), "/mysvc/Tun");
                assert_eq!(
                    request.headers()[http::header::CONTENT_TYPE],
                    "application/grpc"
                );
                tokio::spawn(async move {
                    let mut body = request.into_body();
                    let response = http::Response::builder().status(200).body(()).unwrap();
                    let mut send = respond.send_response(response, false).unwrap();
                    while let Some(chunk) = body.data().await {
                        let chunk = chunk.unwrap();
                        let size = chunk.len();
                        send.send_data(chunk, false).unwrap();
                        body.flow_control().release_capacity(size).unwrap();
                    }
                    let _ = send.send_data(Bytes::new(), true);
                });
                if streams == 2 {
                    // 第二条流已建立（池复用同一物理连接）；继续驱动连接
                    // 一段时间等回显完成（不能 sleep 阻塞 h2 驱动）。
                    let deadline = tokio::time::sleep(Duration::from_secs(2));
                    tokio::pin!(deadline);
                    loop {
                        tokio::select! {
                            _ = &mut deadline => break,
                            incoming = conn.accept() => {
                                if incoming.is_none() { break; }
                            }
                        }
                    }
                    break;
                }
            }
            streams
        });
        let opts = TransportOpts {
            kind: Some(TransportKind::Grpc),
            grpc_opts: Some(GrpcOpts {
                service_name: Some("mysvc".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let key = Some("test-grpc-pool".to_string());
        let mut s1 = apply(Box::new(client), &opts, "front.example", "https", key.clone())
            .await
            .unwrap();
        s1.write_all(b"one").await.unwrap();
        let mut buf = [0u8; 3];
        s1.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"one");
        // 第二次拨号给一条不会被使用的 duplex，池复用时应被丢弃。
        let (client2, _server2) = tokio::io::duplex(1024);
        let mut s2 = apply(Box::new(client2), &opts, "front.example", "https", key)
            .await
            .unwrap();
        s2.write_all(b"two").await.unwrap();
        s2.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"two");
        drop(s1);
        drop(s2);
        assert_eq!(server_task.await.unwrap(), 2);
    }

    /// httpupgrade：断言请求头，101 后裸流回显。
    #[tokio::test]
    async fn httpupgrade_raw_echo() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = server.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&chunk[..n]);
            }
            let head = String::from_utf8_lossy(&buf).to_string();
            assert!(head.starts_with("GET /up HTTP/1.1\r\n"), "{head}");
            assert!(head.contains("Host: front.example\r\n"), "{head}");
            assert!(head.contains("Connection: Upgrade\r\n"), "{head}");
            assert!(head.contains("Upgrade: websocket\r\n"), "{head}");
            assert!(head.contains("X-Test: 1\r\n"), "{head}");
            assert!(!head.contains("Sec-WebSocket-Key"), "{head}");
            server
                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
                .await
                .unwrap();
            let mut data = [0u8; 4];
            server.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ping");
            server.write_all(b"pong").await.unwrap();
            server.flush().await.unwrap();
        });
        let mut headers = HashMap::new();
        headers.insert("X-Test".to_string(), "1".to_string());
        let opts = TransportOpts {
            kind: Some(TransportKind::HttpUpgrade),
            http_upgrade_opts: Some(HttpUpgradeOpts {
                host: Some("front.example".to_string()),
                path: Some("/up".to_string()),
                headers,
            }),
            ..Default::default()
        };
        let mut stream = apply(Box::new(client), &opts, "origin.example:443", "https", None)
            .await
            .unwrap();
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        server_task.await.unwrap();
    }
}

// ---------------- v2ray mux.cool（ss v2ray-plugin mux:true） ----------------

/// mux.cool 单子连接流（与 mihomo transport/v2ray-plugin Mux 兼容）：
/// 首写前置 New 帧（ID 0、目标 127.0.0.1:0，插件服务端忽略目标转发到
/// SS 后端），之后每写一帧 Keep+Data，读时解析帧、跳过 KeepAlive/非 Data。
pub fn mux_cool(stream: meta_protocol::BoxStream) -> meta_protocol::BoxStream {
    // New 帧：[metaLen u16][ID 2B][StatusNew][OptionNone][NetType TCP]
    //         [Port u16][AddrType IPv4][127.0.0.1]
    let mut head = Vec::with_capacity(16);
    head.extend_from_slice(&[0, 0]); // metaLen 占位
    head.extend_from_slice(&[0, 0]); // ID
    head.push(0x01); // SessionStatusNew
    head.push(0x00); // OptionNone
    head.push(0x01); // TCP
    head.extend_from_slice(&0u16.to_be_bytes()); // Port 0
    head.push(0x01); // IPv4
    head.extend_from_slice(&[127, 0, 0, 1]);
    let meta_len = (head.len() - 2) as u16;
    head[..2].copy_from_slice(&meta_len.to_be_bytes());
    Box::new(MuxStream {
        inner: stream,
        outgoing: head,
        outgoing_at: 0,
        incoming: Vec::new(),
        payload: Vec::new(),
        payload_at: 0,
        closed: false,
        shutdown_sent: false,
    })
}

struct MuxStream {
    inner: meta_protocol::BoxStream,
    outgoing: Vec<u8>,
    outgoing_at: usize,
    incoming: Vec<u8>,
    payload: Vec<u8>,
    payload_at: usize,
    closed: bool,
    shutdown_sent: bool,
}

impl MuxStream {
    /// 解析 incoming 中一帧；Ok(true)=payload 已就绪，Ok(false)=需更多数据，
    /// closed 置位表示收到 End 帧。
    fn parse_frame(&mut self) -> io::Result<bool> {
        if self.incoming.len() < 2 {
            return Ok(false);
        }
        let meta_len = u16::from_be_bytes([self.incoming[0], self.incoming[1]]) as usize;
        if meta_len > 512 {
            return Err(io::Error::other("mux.cool invalid meta length"));
        }
        if self.incoming.len() < 2 + meta_len {
            return Ok(false);
        }
        // meta: [ID 2B][Status][Option][...]
        if meta_len < 4 {
            return Err(io::Error::other("mux.cool meta too short"));
        }
        let status = self.incoming[4];
        let option = self.incoming[5];
        match status {
            0x04 => {
                // KeepAlive：整帧只有 meta。
                self.incoming.drain(..2 + meta_len);
                return self.parse_frame();
            }
            0x03 => {
                // End
                self.incoming.drain(..2 + meta_len);
                self.closed = true;
                return Ok(false);
            }
            _ => {}
        }
        if option != 0x01 {
            // OptionNone/Error：无数据段（New 帧的地址段已含在 meta 内）。
            self.incoming.drain(..2 + meta_len);
            return self.parse_frame();
        }
        // Data：meta 后 [dataLen u16][data]
        if self.incoming.len() < 2 + meta_len + 2 {
            return Ok(false);
        }
        let data_len = u16::from_be_bytes([
            self.incoming[2 + meta_len],
            self.incoming[2 + meta_len + 1],
        ]) as usize;
        if self.incoming.len() < 2 + meta_len + 2 + data_len {
            return Ok(false);
        }
        self.payload = self.incoming[2 + meta_len + 2..2 + meta_len + 2 + data_len].to_vec();
        self.payload_at = 0;
        self.incoming.drain(..2 + meta_len + 2 + data_len);
        Ok(true)
    }

    fn poll_flush_outgoing(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.outgoing_at < self.outgoing.len() {
            match ready!(Pin::new(&mut self.inner).poll_write(cx, &self.outgoing[self.outgoing_at..])) {
                Ok(0) => return Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
                Ok(n) => self.outgoing_at += n,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        self.outgoing.clear();
        self.outgoing_at = 0;
        Pin::new(&mut self.inner).poll_flush(cx)
    }
}

impl AsyncRead for MuxStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.payload_at < self.payload.len() {
            let n = out.remaining().min(self.payload.len() - self.payload_at);
            out.put_slice(&self.payload[self.payload_at..self.payload_at + n]);
            self.payload_at += n;
            return Poll::Ready(Ok(()));
        }
        loop {
            if self.parse_frame()? {
                if self.payload.is_empty() {
                    continue;
                }
                return self.poll_read(cx, out);
            }
            if self.closed {
                return Poll::Ready(Ok(()));
            }
            let mut tmp = [0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut tmp);
            match ready!(Pin::new(&mut self.inner).poll_read(cx, &mut rb)) {
                Ok(()) => {
                    if rb.filled().is_empty() {
                        self.closed = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.incoming.extend_from_slice(rb.filled());
                }
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }
}

impl AsyncWrite for MuxStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // 先把待发字节（New 帧/上一帧残余）发完。
        ready!(self.poll_flush_outgoing(cx))?;
        let n = buf.len().min(16 * 1024);
        let mut frame = Vec::with_capacity(8 + n);
        frame.extend_from_slice(&4u16.to_be_bytes()); // metaLen
        frame.extend_from_slice(&[0, 0]); // ID
        frame.push(0x02); // SessionStatusKeep
        frame.push(0x01); // OptionData
        frame.extend_from_slice(&(n as u16).to_be_bytes());
        frame.extend_from_slice(&buf[..n]);
        self.outgoing = frame;
        self.outgoing_at = 0;
        // 尽量当场发完；发不完的残余由下次 write/flush 继续（数据已入队，
        // 对调用方报告 n 已消费，与 mihomo 一次 Write 一帧语义一致）。
        match self.poll_flush_outgoing(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(n)),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_outgoing(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown_sent {
            self.shutdown_sent = true;
            // End 帧追加到待发队列尾。
            self.outgoing
                .extend_from_slice(&[0, 4, 0, 0, 0x03, 0x00]);
        }
        ready!(self.poll_flush_outgoing(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// TCP HTTP 伪装：发出请求头后立刻返回可读写流，服务端响应头在后台
/// 桥接任务里读掉（等响应头再发协议头会与部分服务端死锁）。
pub async fn http_masquerade(
    mut base: meta_protocol::BoxStream,
    request: String,
) -> anyhow::Result<meta_protocol::BoxStream> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    base.write_all(request.as_bytes()).await?;
    base.flush().await?;
    let (mut rd, mut wr) = tokio::io::split(base);
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (mut server_rd, mut server_wr) = tokio::io::split(server);
    tokio::spawn(async move {
        let _ = tokio::io::copy(&mut server_rd, &mut wr).await;
        let _ = wr.shutdown().await;
    });
    tokio::spawn(async move {
        let mut buf = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];
        loop {
            match rd.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let extra = buf.split_off(pos + 4);
                        if !extra.is_empty() && server_wr.write_all(&extra).await.is_err() {
                            return;
                        }
                        break;
                    }
                    if buf.len() > 32 * 1024 {
                        return;
                    }
                }
            }
        }
        let _ = tokio::io::copy(&mut rd, &mut server_wr).await;
        let _ = server_wr.shutdown().await;
    });
    Ok(Box::new(client))
}

#[cfg(test)]
mod mux_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// mux.cool：首写带 New 帧，后续 Keep+Data；读跳过 KeepAlive 并解析 Data/End。
    #[tokio::test]
    async fn mux_cool_frames() {
        let (client, mut server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            // New 帧 + 首个 Data 帧
            let mut buf = vec![0u8; 14 + 8 + 4];
            server.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf[..2], &[0, 12]); // metaLen
            assert_eq!(&buf[2..4], &[0, 0]); // ID
            assert_eq!(buf[4], 0x01); // New
            assert_eq!(buf[5], 0x00); // OptionNone
            assert_eq!(buf[6], 0x01); // TCP
            assert_eq!(&buf[7..9], &[0, 0]); // port 0
            assert_eq!(buf[9], 0x01); // IPv4
            assert_eq!(&buf[10..14], &[127, 0, 0, 1]);
            assert_eq!(&buf[14..16], &[0, 4]); // metaLen
            assert_eq!(buf[18], 0x02); // Keep
            assert_eq!(buf[19], 0x01); // OptionData
            assert_eq!(&buf[20..22], &[0, 4]);
            assert_eq!(&buf[22..26], b"ping");
            // 回 KeepAlive + Data(pong) + End
            let mut resp = Vec::new();
            resp.extend_from_slice(&[0, 4, 0, 0, 0x04, 0x00]); // KeepAlive
            resp.extend_from_slice(&[0, 4, 0, 0, 0x02, 0x01, 0, 4]);
            resp.extend_from_slice(b"pong");
            resp.extend_from_slice(&[0, 4, 0, 0, 0x03, 0x00]); // End
            server.write_all(&resp).await.unwrap();
            server.flush().await.unwrap();
        });
        let mut stream = mux_cool(Box::new(client));
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        let mut eof = [0u8; 1];
        assert_eq!(stream.read(&mut eof).await.unwrap(), 0);
        server_task.await.unwrap();
    }
}
