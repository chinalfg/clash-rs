//! XHTTP 传输（Xray XHTTP / SplitHTTP 兼容，mihomo xhttp-opts）。
//!
//! 三种模式：
//! - `stream-one`：单个 POST 请求体上行、响应体下行（REALITY 常用）。
//! - `stream-up`：单个流式 POST 上行 + 独立 GET 下行，同 sessionId 关联。
//! - `packet-up`：上行切成带序号的 POST（`path/sessionId/seq`），GET 下行，
//!   兼容性最好（CDN/HTTP/1.1）。
//! `auto` 按 Xray 客户端规则：REALITY -> stream-one（有 download-settings
//! 时 stream-up），TLS -> stream-up，其余 -> packet-up。
//!
//! HTTP 版本由外层 TLS ALPN 决定（h2 -> HTTP/2，http/1.1 或无 TLS ->
//! HTTP/1.1）；h3 不支持，配置 alpn=[h3] 时上层应报错。每个请求带
//! `Referer: https://host/path?x_padding=XXX...` padding（长度取
//! x-padding-bytes 范围随机，缺省 100-1000），stream-up/stream-one 的
//! POST 带 `Content-Type: application/grpc`（no-grpc-header 可关）。

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config::XhttpOpts;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HttpVer {
    Http1,
    Http2,
}

/// 拨号函数：每次调用建立一条新的物理连接（TCP + 可选 TLS/Reality/ShadowTLS），
/// 返回流与协商出的 HTTP 版本。
pub type DialFn = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = anyhow::Result<(meta_protocol::BoxStream, HttpVer)>> + Send>>
        + Send
        + Sync,
>;

/// 永不拨号的占位 DialFn（单流 stream-one 场景，leg.dial 不会被调用）。
pub fn unused_dial() -> DialFn {
    Arc::new(|| {
        Box::pin(async { anyhow::bail!("xhttp dial not available in single-stream mode") })
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    PacketUp,
    StreamUp,
    StreamOne,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum AutoHint {
    Reality,
    Tls,
    Plain,
}

pub fn resolve_mode(opts: &XhttpOpts, hint: AutoHint) -> anyhow::Result<Mode> {
    let mode = opts
        .mode
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("auto")
        .to_ascii_lowercase();
    Ok(match mode.as_str() {
        "packet-up" => Mode::PacketUp,
        "stream-up" => Mode::StreamUp,
        "stream-one" => Mode::StreamOne,
        "auto" => match hint {
            AutoHint::Reality => {
                if opts.download_settings.is_some() {
                    Mode::StreamUp
                } else {
                    Mode::StreamOne
                }
            }
            AutoHint::Tls => Mode::StreamUp,
            AutoHint::Plain => Mode::PacketUp,
        },
        other => anyhow::bail!("unsupported xhttp mode: {other}"),
    })
}

/// 一条腿（上行或下行）的参数。
#[derive(Clone)]
pub struct Leg {
    pub dial: DialFn,
    pub opts: XhttpOpts,
    /// Host 头 / :authority（xhttp-opts.host 缺省时由上层填 servername/server）。
    pub host: String,
    /// scheme（https/http，仅 h2 :scheme 与 Referer 用）。
    pub scheme: String,
    /// XMUX 池键（reuse-settings 存在时上层给出；None 不跨流复用）。
    pub pool_key: Option<String>,
}

const DEFAULT_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";

fn base_path(opts: &XhttpOpts) -> String {
    let p = opts
        .path
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("/");
    let p = if p.starts_with('/') {
        p.to_string()
    } else {
        format!("/{p}")
    };
    // Xray 服务端按带尾斜杠的 path 注册（/xh -> /xh/），客户端须规范化，
    // 否则 stream-one POST /xh 返回 404。
    if p.ends_with('/') {
        p
    } else {
        format!("{p}/")
    }
}

fn session_path(opts: &XhttpOpts, session_id: &str) -> String {
    let base = base_path(opts);
    if base.ends_with('/') {
        format!("{base}{session_id}")
    } else {
        format!("{base}/{session_id}")
    }
}

fn padding_value(opts: &XhttpOpts) -> String {
    let (min, max) = opts.padding_range();
    let (min, max) = (min.max(1), max.max(min.max(1)));
    let len = if min == max {
        min
    } else {
        min + rand::random::<usize>() % (max - min + 1)
    };
    "X".repeat(len)
}

fn referer(leg: &Leg) -> String {
    let path = base_path(&leg.opts);
    let sep = if path.contains('?') { '&' } else { '?' };
    format!(
        "{}://{}{}{}x_padding={}",
        leg.scheme,
        leg.host,
        path,
        sep,
        padding_value(&leg.opts)
    )
}

/// 组装请求头（不含 Host/:authority 与 Content-Length/Transfer-Encoding）。
fn request_headers(leg: &Leg, grpc_content_type: bool) -> Vec<(String, String)> {
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut push = |headers: &mut Vec<(String, String)>, k: &str, v: String| {
        let lk = k.to_ascii_lowercase();
        if !seen.contains(&lk) {
            seen.push(lk);
            headers.push((k.to_string(), v));
        }
    };
    // 用户自定义头优先。
    let mut custom: Vec<(&String, &String)> = leg.opts.headers.iter().collect();
    custom.sort_by(|a, b| a.0.cmp(b.0));
    for (k, v) in custom {
        if k.eq_ignore_ascii_case("host") {
            continue;
        }
        push(&mut headers, k, v.clone());
    }
    push(&mut headers, "User-Agent", DEFAULT_UA.to_string());
    push(&mut headers, "Referer", referer(leg));
    if grpc_content_type && !leg.opts.no_grpc_header {
        push(&mut headers, "Content-Type", "application/grpc".to_string());
    }
    headers
}

fn new_session_id() -> String {
    // UUID v4 形式随机 sessionId（Xray 用 uuid.NewString）。
    let mut b = [0u8; 16];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15]
    )
}

// ---------- HTTP/1.1 ----------

struct H1Conn<S> {
    stream: S,
    buf: VecDeque<u8>,
}

impl<S: tokio::io::AsyncRead + Unpin> H1Conn<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            buf: VecDeque::new(),
        }
    }

    async fn fill(&mut self) -> anyhow::Result<usize> {
        let mut tmp = [0u8; 16 * 1024];
        let n = self.stream.read(&mut tmp).await?;
        self.buf.extend(&tmp[..n]);
        Ok(n)
    }

    async fn read_line(&mut self) -> anyhow::Result<String> {
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=pos).collect();
                return Ok(String::from_utf8_lossy(&line).trim_end().to_string());
            }
            if self.fill().await? == 0 {
                anyhow::bail!("xhttp http/1.1 connection closed");
            }
            if self.buf.len() > 64 * 1024 {
                anyhow::bail!("xhttp http/1.1 header line too long");
            }
        }
    }

    async fn read_exact_into(&mut self, out: &mut Vec<u8>, mut n: usize) -> anyhow::Result<()> {
        while n > 0 {
            if !self.buf.is_empty() {
                let take = self.buf.len().min(n);
                out.extend(self.buf.drain(..take));
                n -= take;
            } else if self.fill().await? == 0 {
                anyhow::bail!("xhttp http/1.1 body truncated");
            }
        }
        Ok(())
    }

}

impl<S: tokio::io::AsyncWrite + Unpin> H1Conn<S> {
    /// 写请求头。body_kind: None=无体，Some(None)=chunked，Some(Some(len))=定长。
    async fn write_head(
        &mut self,
        method: &str,
        path: &str,
        leg: &Leg,
        grpc_content_type: bool,
        body_kind: Option<Option<usize>>,
    ) -> anyhow::Result<()> {
        let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {}\r\n", leg.host);
        for (k, v) in request_headers(leg, grpc_content_type) {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        match body_kind {
            Some(Some(len)) => head.push_str(&format!("Content-Length: {len}\r\n")),
            Some(None) => head.push_str("Transfer-Encoding: chunked\r\n"),
            None => {}
        }
        head.push_str("Connection: close\r\n\r\n");
        self.stream.write_all(head.as_bytes()).await?;
        self.stream.flush().await?;
        Ok(())
    }
}

impl<S: tokio::io::AsyncRead + Unpin> H1Conn<S> {
    /// 读响应头，返回 (status, headers 小写键)。
    async fn read_head(&mut self) -> anyhow::Result<(u16, HashMap<String, String>)> {
        let status_line = self.read_line().await?;
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| anyhow::anyhow!("xhttp invalid http/1.1 response: {status_line}"))?;
        let mut headers = HashMap::new();
        loop {
            let line = self.read_line().await?;
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        Ok((status, headers))
    }

    /// 把响应体泵到 writer，直到体结束。
    async fn pump_body<W: AsyncWriteExt + Unpin>(
        &mut self,
        headers: &HashMap<String, String>,
        writer: &mut W,
    ) -> anyhow::Result<()> {
        let chunked = headers
            .get("transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);
        if chunked {
            loop {
                let line = self.read_line().await?;
                let size_str = line.split(';').next().unwrap_or("").trim();
                let size = usize::from_str_radix(size_str, 16)
                    .map_err(|_| anyhow::anyhow!("xhttp invalid chunk size: {line}"))?;
                if size == 0 {
                    // trailers 直到空行。
                    loop {
                        let trailer = self.read_line().await?;
                        if trailer.is_empty() {
                            break;
                        }
                    }
                    break;
                }
                let mut remaining = size;
                while remaining > 0 {
                    let mut chunk = Vec::new();
                    let take = remaining.min(64 * 1024);
                    self.read_exact_into(&mut chunk, take).await?;
                    writer.write_all(&chunk).await?;
                    remaining -= take;
                }
                writer.flush().await?;
                // chunk 后 CRLF。
                let mut crlf = Vec::new();
                self.read_exact_into(&mut crlf, 2).await?;
            }
        } else if let Some(len) = headers
            .get("content-length")
            .and_then(|v| v.parse::<usize>().ok())
        {
            let mut remaining = len;
            while remaining > 0 {
                let mut chunk = Vec::new();
                let take = remaining.min(64 * 1024);
                self.read_exact_into(&mut chunk, take).await?;
                writer.write_all(&chunk).await?;
                remaining -= take;
            }
            writer.flush().await?;
        } else {
            // 无定长：读到连接关闭。
            if !self.buf.is_empty() {
                let chunk: Vec<u8> = self.buf.drain(..).collect();
                writer.write_all(&chunk).await?;
            }
            tokio::io::copy(&mut self.stream, writer).await?;
        }
        Ok(())
    }
}

// ---------- HTTP/2 ----------

struct H2Physical {
    sender: h2::client::SendRequest<Bytes>,
    active: Arc<AtomicUsize>,
}

fn h2_pool() -> &'static Mutex<HashMap<String, Vec<H2Physical>>> {
    static POOL: OnceLock<Mutex<HashMap<String, Vec<H2Physical>>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

struct H2Guard {
    active: Arc<AtomicUsize>,
}
impl Drop for H2Guard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::Relaxed);
    }
}

async fn h2_connect(
    stream: meta_protocol::BoxStream,
) -> anyhow::Result<h2::client::SendRequest<Bytes>> {
    let (sender, connection) = h2::client::handshake(stream).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    Ok(sender)
}

/// 取一条 h2 物理连接：XMUX 池中有空闲额度则复用，否则新拨并入池。
async fn h2_sender(leg: &Leg) -> anyhow::Result<(h2::client::SendRequest<Bytes>, Option<H2Guard>)> {
    if let Some(key) = &leg.pool_key {
        let max_concurrency = leg
            .opts
            .reuse_settings
            .as_ref()
            .map(|r| r.max_concurrency())
            .filter(|v| *v > 0)
            .unwrap_or(16);
        let mut pool = h2_pool().lock().unwrap();
        if let Some(list) = pool.get_mut(key) {
            list.retain(|p| {
                // SendRequest 在连接关闭后 poll_ready 报错；这里只按活跃数筛选，
                // 真正失效在 send_request 时暴露并由上层报错。
                p.active.load(Ordering::Relaxed) < max_concurrency
            });
            if let Some(p) = list
                .iter()
                .min_by_key(|p| p.active.load(Ordering::Relaxed))
            {
                p.active.fetch_add(1, Ordering::Relaxed);
                return Ok((
                    p.sender.clone(),
                    Some(H2Guard {
                        active: p.active.clone(),
                    }),
                ));
            }
        }
    }
    let (stream, ver) = (leg.dial)().await?;
    if ver != HttpVer::Http2 {
        anyhow::bail!("xhttp expected HTTP/2 but ALPN negotiated HTTP/1.1");
    }
    let sender = h2_connect(stream).await?;
    if let Some(key) = &leg.pool_key {
        let max_connections = leg
            .opts
            .reuse_settings
            .as_ref()
            .map(|r| r.max_connections())
            .filter(|v| *v > 0)
            .unwrap_or(usize::MAX);
        let active = Arc::new(AtomicUsize::new(1));
        let mut pool = h2_pool().lock().unwrap();
        let list = pool.entry(key.clone()).or_default();
        if list.len() < max_connections {
            list.push(H2Physical {
                sender: sender.clone(),
                active: active.clone(),
            });
        }
        return Ok((sender, Some(H2Guard { active })));
    }
    Ok((sender, None))
}

fn h2_request(
    leg: &Leg,
    method: &str,
    path: &str,
    grpc_content_type: bool,
) -> anyhow::Result<http::Request<()>> {
    let uri = format!("{}://{}{}", leg.scheme, leg.host, path);
    let mut builder = http::Request::builder().method(method).uri(uri);
    for (k, v) in request_headers(leg, grpc_content_type) {
        builder = builder.header(k, v);
    }
    Ok(builder.body(())?)
}

async fn h2_pump_body<W: AsyncWriteExt + Unpin>(
    mut recv: h2::RecvStream,
    writer: &mut W,
) -> anyhow::Result<()> {
    while let Some(chunk) = recv.data().await {
        let chunk = chunk?;
        let len = chunk.len();
        writer.write_all(&chunk).await?;
        writer.flush().await?;
        let _ = recv.flow_control().release_capacity(len);
    }
    Ok(())
}

async fn h2_send_all(
    send: &mut h2::SendStream<Bytes>,
    data: &[u8],
    end_stream: bool,
) -> anyhow::Result<()> {
    let mut rest = data;
    while !rest.is_empty() {
        let take = rest.len().min(64 * 1024);
        send.reserve_capacity(take);
        let capacity = std::future::poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or_else(|| anyhow::anyhow!("xhttp h2 stream closed"))??;
        let n = take.min(capacity);
        if n == 0 {
            continue;
        }
        let last = end_stream && n == rest.len();
        send.send_data(Bytes::copy_from_slice(&rest[..n]), last)?;
        rest = &rest[n..];
    }
    if end_stream && data.is_empty() {
        send.send_data(Bytes::new(), true)?;
    }
    Ok(())
}

// ---------- 组装 ----------

fn check_status(status: u16, what: &str) -> anyhow::Result<()> {
    if status == 200 {
        Ok(())
    } else {
        anyhow::bail!("xhttp {what} request failed with HTTP {status}")
    }
}

/// 建立 XHTTP 流。download 为 None 时下行与上行同腿（stream-one 忽略 download）。
pub async fn connect(
    up: Leg,
    download: Option<Leg>,
    hint: AutoHint,
) -> anyhow::Result<meta_protocol::BoxStream> {
    let mode = resolve_mode(&up.opts, hint)?;
    let session_id = new_session_id();
    let down_leg = download.unwrap_or_else(|| up.clone());
    let (client, server) = tokio::io::duplex(256 * 1024);
    let (mut up_read, mut down_write) = tokio::io::split(server);

    match mode {
        Mode::StreamOne => {
            // 先拨号确定 HTTP 版本。
            let (stream, ver) = (up.dial)().await?;
            match ver {
                HttpVer::Http1 => {
                    let mut conn = H1Conn::new(stream);
                    conn.write_head("POST", &base_path(&up.opts), &up, true, Some(None))
                        .await?;
                    // 上行泵：duplex -> chunked 请求体。
                    let buf = std::mem::take(&mut conn.buf);
                    let (read_half, write_half) = tokio::io::split(conn.stream);
                    let mut conn = H1Conn {
                        stream: read_half,
                        buf,
                    };
                    // 服务端等首包 body 才回响应头：头校验放进下行任务与
                    // 上行泵并发，connect 不阻塞等头（非 200 时关下行，
                    // 错误以 EOF 暴露给内层协议握手）。
                    tokio::spawn(async move {
                        let head = tokio::time::timeout(
                            Duration::from_secs(30),
                            conn.read_head(),
                        )
                        .await;
                        if let Ok(Ok((status, headers))) = head {
                            if check_status(status, "stream-one").is_ok() {
                                let _ = conn.pump_body(&headers, &mut down_write).await;
                            }
                        }
                        let _ = down_write.shutdown().await;
                    });
                    tokio::spawn(async move {
                        let mut writer = write_half;
                        let mut buf = vec![0u8; 64 * 1024];
                        loop {
                            match up_read.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    let head = format!("{n:x}\r\n");
                                    if writer.write_all(head.as_bytes()).await.is_err()
                                        || writer.write_all(&buf[..n]).await.is_err()
                                        || writer.write_all(b"\r\n").await.is_err()
                                        || writer.flush().await.is_err()
                                    {
                                        break;
                                    }
                                }
                            }
                        }
                        let _ = writer.write_all(b"0\r\n\r\n").await;
                        let _ = writer.flush().await;
                    });
                }
                HttpVer::Http2 => {
                    // 已拨号的 stream 直接建 h2（不走池，避免多拨一条）。
                    let mut sender = h2_connect(stream).await?;
                    let req = h2_request(&up, "POST", &base_path(&up.opts), true)?;
                    let (resp_fut, mut send) = sender.send_request(req, false)?;
                    tokio::spawn(async move {
                        if let Ok(Ok(resp)) =
                            tokio::time::timeout(Duration::from_secs(30), resp_fut).await
                        {
                            if check_status(resp.status().as_u16(), "stream-one").is_ok() {
                                let _ =
                                    h2_pump_body(resp.into_body(), &mut down_write).await;
                            }
                        }
                        let _ = down_write.shutdown().await;
                    });
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 64 * 1024];
                        loop {
                            match up_read.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if h2_send_all(&mut send, &buf[..n], false).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                        let _ = h2_send_all(&mut send, &[], true).await;
                    });
                }
            }
        }
        Mode::StreamUp | Mode::PacketUp => {
            // 下行 GET 先行（证明 session 建立、暴露路径错误）。
            let down_path = session_path(&down_leg.opts, &session_id);
            // 先拨下行确定版本；上行同版本处理（packet-up 每 POST 独立拨号时再确认）。
            let (down_stream, ver) = (down_leg.dial)().await?;
            match ver {
                HttpVer::Http1 => {
                    let mut conn = H1Conn::new(down_stream);
                    conn.write_head("GET", &down_path, &down_leg, false, None)
                        .await?;
                    tokio::spawn(async move {
                        let head = tokio::time::timeout(
                            Duration::from_secs(30),
                            conn.read_head(),
                        )
                        .await;
                        if let Ok(Ok((status, headers))) = head {
                            if check_status(status, "download").is_ok() {
                                let _ = conn.pump_body(&headers, &mut down_write).await;
                            }
                        }
                        let _ = down_write.shutdown().await;
                    });
                    if mode == Mode::StreamUp {
                        let (up_stream, up_ver) = (up.dial)().await?;
                        if up_ver != HttpVer::Http1 {
                            anyhow::bail!("xhttp upload/download HTTP version mismatch");
                        }
                        let mut uconn = H1Conn::new(up_stream);
                        uconn
                            .write_head(
                                "POST",
                                &session_path(&up.opts, &session_id),
                                &up,
                                true,
                                Some(None),
                            )
                            .await?;
                        let (mut resp_read, write_half) = tokio::io::split(uconn.stream);
                        tokio::spawn(async move {
                            // POST 响应头/体丢弃。
                            let mut sink = tokio::io::sink();
                            let _ = tokio::io::copy(&mut resp_read, &mut sink).await;
                        });
                        tokio::spawn(async move {
                            let mut writer = write_half;
                            let mut buf = vec![0u8; 64 * 1024];
                            loop {
                                match up_read.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        let head = format!("{n:x}\r\n");
                                        if writer.write_all(head.as_bytes()).await.is_err()
                                            || writer.write_all(&buf[..n]).await.is_err()
                                            || writer.write_all(b"\r\n").await.is_err()
                                            || writer.flush().await.is_err()
                                        {
                                            break;
                                        }
                                    }
                                }
                            }
                            let _ = writer.write_all(b"0\r\n\r\n").await;
                            let _ = writer.flush().await;
                        });
                    } else {
                        spawn_packet_up_h1(up, session_id, up_read);
                    }
                }
                HttpVer::Http2 => {
                    let mut down_sender = h2_connect(down_stream).await?;
                    let req = h2_request(&down_leg, "GET", &down_path, false)?;
                    let (resp_fut, _send) = down_sender.send_request(req, true)?;
                    // 下行物理连接可与上行共用（同腿时）；download 独立腿时上行另拨。
                    let same_leg = down_leg.pool_key == up.pool_key
                        && down_leg.host == up.host
                        && base_path(&down_leg.opts) == base_path(&up.opts);
                    tokio::spawn(async move {
                        if let Ok(Ok(resp)) =
                            tokio::time::timeout(Duration::from_secs(30), resp_fut).await
                        {
                            if check_status(resp.status().as_u16(), "download").is_ok() {
                                let _ =
                                    h2_pump_body(resp.into_body(), &mut down_write).await;
                            }
                        }
                        let _ = down_write.shutdown().await;
                    });
                    if mode == Mode::StreamUp {
                        let (mut sender, guard) = if same_leg {
                            (down_sender, None)
                        } else {
                            h2_sender(&up).await?
                        };
                        let req =
                            h2_request(&up, "POST", &session_path(&up.opts, &session_id), true)?;
                        let (resp_fut, mut send) = sender.send_request(req, false)?;
                        tokio::spawn(async move {
                            let _guard = guard;
                            if let Ok(resp) = resp_fut.await {
                                let mut sink = tokio::io::sink();
                                let _ = h2_pump_body(resp.into_body(), &mut sink).await;
                            }
                        });
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 64 * 1024];
                            loop {
                                match up_read.read(&mut buf).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if h2_send_all(&mut send, &buf[..n], false).await.is_err()
                                        {
                                            return;
                                        }
                                    }
                                }
                            }
                            let _ = h2_send_all(&mut send, &[], true).await;
                        });
                    } else {
                        let (sender, guard) = if same_leg {
                            (down_sender, None)
                        } else {
                            h2_sender(&up).await?
                        };
                        spawn_packet_up_h2(up, session_id, up_read, sender, guard);
                    }
                }
            }
        }
    }
    Ok(Box::new(client))
}

/// 在已有单条流上建 XHTTP（relay 前置跳）：仅 stream-one 可行。
pub async fn connect_over_single(
    stream: meta_protocol::BoxStream,
    ver: HttpVer,
    leg: &Leg,
    hint: AutoHint,
) -> anyhow::Result<meta_protocol::BoxStream> {
    let mode = resolve_mode(&leg.opts, hint)?;
    if mode != Mode::StreamOne {
        anyhow::bail!(
            "xhttp {mode:?} needs multiple HTTP connections and cannot run over a relay hop stream (use stream-one)"
        );
    }
    let dial_leg = leg.clone();
    let slot = Arc::new(Mutex::new(Some((stream, ver))));
    let dial: DialFn = Arc::new(move || {
        let taken = slot.lock().unwrap().take();
        Box::pin(async move {
            taken.ok_or_else(|| anyhow::anyhow!("xhttp single stream already used"))
        })
    });
    let mut leg2 = dial_leg;
    leg2.dial = dial;
    leg2.pool_key = None;
    connect(leg2, None, hint).await
}

fn spawn_packet_up_h1(
    up: Leg,
    session_id: String,
    mut up_read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
) {
    tokio::spawn(async move {
        let max_post = up
            .opts
            .sc_max_each_post_bytes
            .filter(|v| *v > 0)
            .unwrap_or(1_000_000)
            .min(256 * 1024);
        let interval = up.opts.sc_min_posts_interval_ms.unwrap_or(0);
        let mut seq: u64 = 0;
        let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        let mut buf = vec![0u8; max_post];
        loop {
            let n = match up_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let data = buf[..n].to_vec();
            let permit = semaphore.clone().acquire_owned().await;
            let leg = up.clone();
            let path = format!("{}/{}", session_path(&up.opts, &session_id), seq);
            seq += 1;
            tokio::spawn(async move {
                let _permit = permit;
                let _ = packet_post_h1(&leg, &path, &data).await;
            });
            if interval > 0 {
                tokio::time::sleep(Duration::from_millis(interval)).await;
            }
        }
        // 空 POST 通知服务端上行结束。
        let path = format!("{}/{}", session_path(&up.opts, &session_id), seq);
        let _ = packet_post_h1(&up, &path, &[]).await;
    });
}

async fn packet_post_h1(leg: &Leg, path: &str, data: &[u8]) -> anyhow::Result<()> {
    let (stream, ver) = (leg.dial)().await?;
    if ver != HttpVer::Http1 {
        anyhow::bail!("xhttp packet-up expected HTTP/1.1");
    }
    let mut conn = H1Conn::new(stream);
    conn.write_head("POST", path, leg, false, Some(Some(data.len())))
        .await?;
    conn.stream.write_all(data).await?;
    conn.stream.flush().await?;
    let (status, headers) = conn.read_head().await?;
    check_status(status, "packet-up")?;
    let mut sink = tokio::io::sink();
    conn.pump_body(&headers, &mut sink).await?;
    Ok(())
}

fn spawn_packet_up_h2(
    up: Leg,
    session_id: String,
    mut up_read: tokio::io::ReadHalf<tokio::io::DuplexStream>,
    sender: h2::client::SendRequest<Bytes>,
    guard: Option<H2Guard>,
) {
    tokio::spawn(async move {
        let _guard = guard;
        let max_post = up
            .opts
            .sc_max_each_post_bytes
            .filter(|v| *v > 0)
            .unwrap_or(1_000_000)
            .min(256 * 1024);
        let interval = up.opts.sc_min_posts_interval_ms.unwrap_or(0);
        let mut seq: u64 = 0;
        let semaphore = Arc::new(tokio::sync::Semaphore::new(8));
        let mut buf = vec![0u8; max_post];
        loop {
            let n = match up_read.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let data = buf[..n].to_vec();
            let permit = semaphore.clone().acquire_owned().await;
            let leg = up.clone();
            let mut sender = sender.clone();
            let path = format!("{}/{}", session_path(&up.opts, &session_id), seq);
            seq += 1;
            tokio::spawn(async move {
                let _permit = permit;
                let _ = packet_post_h2(&leg, &mut sender, &path, &data).await;
            });
            if interval > 0 {
                tokio::time::sleep(Duration::from_millis(interval)).await;
            }
        }
        let path = format!("{}/{}", session_path(&up.opts, &session_id), seq);
        let mut sender = sender;
        let _ = packet_post_h2(&up, &mut sender, &path, &[]).await;
    });
}

async fn packet_post_h2(
    leg: &Leg,
    sender: &mut h2::client::SendRequest<Bytes>,
    path: &str,
    data: &[u8],
) -> anyhow::Result<()> {
    let req = h2_request(leg, "POST", path, false)?;
    let (resp_fut, mut send) = sender.send_request(req, data.is_empty())?;
    if !data.is_empty() {
        h2_send_all(&mut send, data, true).await?;
    }
    let resp = resp_fut.await?;
    check_status(resp.status().as_u16(), "packet-up")?;
    let mut sink = tokio::io::sink();
    h2_pump_body(resp.into_body(), &mut sink).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(mode: &str) -> XhttpOpts {
        XhttpOpts {
            mode: Some(mode.to_string()),
            path: Some("/api/".to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn mode_resolution() {
        assert_eq!(resolve_mode(&opts("packet-up"), AutoHint::Tls).unwrap(), Mode::PacketUp);
        assert_eq!(resolve_mode(&opts("stream-one"), AutoHint::Plain).unwrap(), Mode::StreamOne);
        assert_eq!(resolve_mode(&opts("auto"), AutoHint::Reality).unwrap(), Mode::StreamOne);
        assert_eq!(resolve_mode(&opts("auto"), AutoHint::Tls).unwrap(), Mode::StreamUp);
        assert_eq!(resolve_mode(&opts("auto"), AutoHint::Plain).unwrap(), Mode::PacketUp);
        assert!(resolve_mode(&opts("bogus"), AutoHint::Plain).is_err());
        let mut o = opts("auto");
        o.download_settings = Some(Box::default());
        assert_eq!(resolve_mode(&o, AutoHint::Reality).unwrap(), Mode::StreamUp);
    }

    #[test]
    fn paths_and_padding() {
        let o = opts("auto");
        assert_eq!(session_path(&o, "abc"), "/api/abc");
        let mut o2 = opts("auto");
        o2.path = Some("/api".to_string());
        assert_eq!(session_path(&o2, "abc"), "/api/abc");
        assert_eq!(base_path(&o2), "/api/");
        let p = padding_value(&o);
        assert!((100..=1000).contains(&p.len()));
        assert!(p.chars().all(|c| c == 'X'));
        let sid = new_session_id();
        assert_eq!(sid.len(), 36);
    }
}
