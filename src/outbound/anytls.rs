//! AnyTLS 出站（anytls-go 协议 v2，兼容 v1 服务端）。
//!
//! 线格式：TLS 之上先发 `sha256(password) + u16be padding0_len + padding0`，
//! 随后是帧协议 `[cmd 1B][streamId u32be][len u16be][data]`：
//! cmdWaste=0、cmdSYN=1、cmdPSH=2、cmdFIN=3、cmdSettings=4、cmdAlert=5、
//! cmdUpdatePaddingScheme=6、cmdSYNACK=7、cmdHeartRequest=8、
//! cmdHeartResponse=9、cmdServerSettings=10。
//! 首帧必须是 cmdSettings（v/client/padding-md5），之后 cmdSYN 开流、
//! cmdPSH 首包为 SOCKS5 形式目标地址。UDP 走 sing-box UDP-over-TCP v2
//! （目标为魔术域名 `sp.v2.udp-over-tcp.arpa`，见 udp::proxy）。
//!
//! Session 复用遵循参考实现：打开流时从空闲池取一个 session（取走），
//! 流关闭后归还；后台按 idle-session-check-interval 清理超时空闲 session，
//! 保留 min-idle-session 个。Padding scheme 按协议默认表应用到前 stop 个
//! TLS 写包，服务端 cmdUpdatePaddingScheme 会更新后续 session 的 scheme。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use md5::{Digest as _, Md5};
use rand::RngCore;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Notify};

use crate::config::ShadowTlsOpts;

use super::{encode_target_addr, tls, Target};

const CMD_WASTE: u8 = 0;
const CMD_SYN: u8 = 1;
const CMD_PSH: u8 = 2;
const CMD_FIN: u8 = 3;
const CMD_SETTINGS: u8 = 4;
const CMD_ALERT: u8 = 5;
const CMD_UPDATE_PADDING: u8 = 6;
const CMD_SYNACK: u8 = 7;
const CMD_HEART_REQ: u8 = 8;
const CMD_HEART_RESP: u8 = 9;
const CMD_SERVER_SETTINGS: u8 = 10;

pub const DEFAULT_PADDING_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

/// AnyTLS 节点参数。
#[derive(Clone)]
pub struct AnytlsNode {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: Option<String>,
    pub skip_cert_verify: bool,
    pub alpn: Vec<String>,
    pub client_fingerprint: Option<String>,
    pub idle_check_secs: u64,
    pub idle_timeout_secs: u64,
    pub min_idle_session: usize,
    pub disable_reuse: bool,
    pub client_metadata: Option<String>,
    pub shadow_tls_opts: Option<ShadowTlsOpts>,
}

impl AnytlsNode {
    fn effective_sni(&self) -> &str {
        self.sni
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or(&self.server)
    }
    fn pool_key(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.password.as_bytes());
        let pw = hex(&h.finalize());
        format!(
            "{}:{}|{}|{}|{:?}|{:?}|{}|{}|{}|{}|{:?}",
            self.server,
            self.port,
            self.effective_sni(),
            self.skip_cert_verify,
            self.alpn,
            self.client_fingerprint,
            pw,
            self.idle_check_secs,
            self.idle_timeout_secs,
            self.min_idle_session,
            self.shadow_tls_opts
                .as_ref()
                .map(|o| format!("{:?}/{:?}/{:?}", o.version, o.host, o.password.as_ref().map(|p| {
                    let mut h = Sha256::new();
                    h.update(p.as_bytes());
                    hex(&h.finalize())
                }))),
        )
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 参考实现把 <=5 秒的 idle 参数钳制为 30 秒。
pub fn clamp_idle(secs: Option<u64>, default: u64) -> u64 {
    match secs {
        Some(v) if v <= 5 => 30,
        Some(v) => v,
        None => default,
    }
}

// ---------- Padding scheme ----------

#[derive(Debug, Clone, PartialEq)]
enum PadEntry {
    Range(usize, usize),
    Check,
}

#[derive(Debug, Clone)]
pub struct PaddingScheme {
    raw: String,
    stop: usize,
    rules: HashMap<usize, Vec<PadEntry>>,
}

impl PaddingScheme {
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        let mut stop = 0usize;
        let mut rules = HashMap::new();
        for line in raw.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| anyhow::anyhow!("invalid padding scheme line: {line}"))?;
            let k = k.trim();
            let v = v.trim();
            if k == "stop" {
                stop = v.parse().map_err(|_| anyhow::anyhow!("invalid padding stop: {v}"))?;
                continue;
            }
            let idx: usize = k
                .parse()
                .map_err(|_| anyhow::anyhow!("invalid padding index: {k}"))?;
            let mut entries = Vec::new();
            for part in v.split(',') {
                let part = part.trim();
                if part == "c" {
                    entries.push(PadEntry::Check);
                } else if let Some((a, b)) = part.split_once('-') {
                    let a: usize = a.trim().parse().map_err(|_| anyhow::anyhow!("invalid padding range: {part}"))?;
                    let b: usize = b.trim().parse().map_err(|_| anyhow::anyhow!("invalid padding range: {part}"))?;
                    entries.push(PadEntry::Range(a.min(b), a.max(b)));
                } else {
                    let a: usize = part.parse().map_err(|_| anyhow::anyhow!("invalid padding entry: {part}"))?;
                    entries.push(PadEntry::Range(a, a));
                }
            }
            rules.insert(idx, entries);
        }
        Ok(Self {
            raw: raw.to_string(),
            stop,
            rules,
        })
    }

    pub fn md5_hex(&self) -> String {
        let mut h = Md5::new();
        h.update(self.raw.as_bytes());
        hex(&h.finalize())
    }

    /// packet0 的 padding0 长度（规则 0 的首个区间随机取值；无规则为 0）。
    fn padding0_len(&self) -> usize {
        match self.rules.get(&0).and_then(|r| r.first()) {
            Some(PadEntry::Range(a, b)) => rand_range(*a, *b),
            _ => 0,
        }
    }

    /// 把一次逻辑写按 scheme 切分/填充为若干 TLS 写包。
    fn apply(&self, packet_idx: usize, data: &[u8]) -> Vec<Vec<u8>> {
        if packet_idx >= self.stop {
            return vec![data.to_vec()];
        }
        let Some(entries) = self.rules.get(&packet_idx) else {
            return vec![data.to_vec()];
        };
        let mut segments = Vec::new();
        let mut rest = data;
        for entry in entries {
            match entry {
                PadEntry::Check => {
                    if rest.is_empty() {
                        return segments;
                    }
                }
                PadEntry::Range(a, b) => {
                    let size = rand_range(*a, *b);
                    if rest.len() >= size {
                        segments.push(rest[..size].to_vec());
                        rest = &rest[size..];
                    } else {
                        let mut seg = rest.to_vec();
                        let need = size.saturating_sub(seg.len());
                        if need >= 7 {
                            seg.extend_from_slice(&waste_frame(need - 7));
                        }
                        if !seg.is_empty() {
                            segments.push(seg);
                        }
                        rest = &[];
                    }
                }
            }
        }
        if !rest.is_empty() {
            segments.push(rest.to_vec());
        }
        if segments.is_empty() {
            segments.push(Vec::new());
        }
        segments
    }
}

fn rand_range(a: usize, b: usize) -> usize {
    if a >= b {
        return a;
    }
    a + (rand::random::<usize>() % (b - a + 1))
}

fn waste_frame(payload_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + payload_len);
    out.push(CMD_WASTE);
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&(payload_len as u16).to_be_bytes());
    let start = out.len();
    out.resize(start + payload_len, 0);
    rand::thread_rng().fill_bytes(&mut out[start..]);
    out
}

pub fn encode_frame(cmd: u8, sid: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + data.len());
    out.push(cmd);
    out.extend_from_slice(&sid.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

// ---------- Session ----------

enum StreamEvent {
    Data(Vec<u8>),
    Fin,
}

struct StreamShared {
    synack: Mutex<Option<Result<(), String>>>,
    got_data: AtomicBool,
    finished: AtomicBool,
    notify: Notify,
}

struct StreamEntry {
    tx: mpsc::Sender<StreamEvent>,
    shared: Arc<StreamShared>,
}

enum WriteMsg {
    /// 认证包（packet0，已含 padding0），原样写。
    Auth(Vec<u8>),
    /// 普通逻辑写，按 padding scheme 处理。
    Data(Vec<u8>),
    Close,
}

struct Session {
    write_tx: mpsc::UnboundedSender<WriteMsg>,
    streams: Arc<Mutex<HashMap<u32, StreamEntry>>>,
    next_sid: AtomicU32,
    closed: AtomicBool,
    peer_version: AtomicU8,
    version_notify: Notify,
    last_active: Mutex<Instant>,
    seq: u64,
    scheme_slot: Arc<Mutex<PaddingScheme>>,
    settings_sent: AtomicBool,
}

static NEXT_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

impl Session {
    fn touch(&self) {
        *self.last_active.lock().unwrap() = Instant::now();
    }
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
    fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.write_tx.send(WriteMsg::Close);
            let entries: Vec<_> = self.streams.lock().unwrap().drain().collect();
            for (_, e) in entries {
                e.shared.finished.store(true, Ordering::Release);
                e.shared.notify.notify_waiters();
                let _ = e.tx.try_send(StreamEvent::Fin);
            }
        }
    }
}

struct Pool {
    idle: Vec<Arc<Session>>,
    scheme: Arc<Mutex<PaddingScheme>>,
    cleanup_started: bool,
}

fn pools() -> &'static Mutex<HashMap<String, Pool>> {
    static POOLS: OnceLock<Mutex<HashMap<String, Pool>>> = OnceLock::new();
    POOLS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn scheme_slot(key: &str) -> Arc<Mutex<PaddingScheme>> {
    let mut map = pools().lock().unwrap();
    let pool = map.entry(key.to_string()).or_insert_with(|| Pool {
        idle: Vec::new(),
        scheme: Arc::new(Mutex::new(
            PaddingScheme::parse(DEFAULT_PADDING_SCHEME).expect("default scheme"),
        )),
        cleanup_started: false,
    });
    pool.scheme.clone()
}

fn checkout_idle(key: &str) -> Option<Arc<Session>> {
    let mut map = pools().lock().unwrap();
    let pool = map.get_mut(key)?;
    // 取最新归还的可用 session（参考实现取 seq 最大者）。
    while let Some(pos) = pool
        .idle
        .iter()
        .enumerate()
        .max_by_key(|(_, s)| s.seq)
        .map(|(i, _)| i)
    {
        let s = pool.idle.remove(pos);
        if !s.is_closed() {
            return Some(s);
        }
    }
    None
}

fn return_idle(key: &str, session: Arc<Session>, node: &AnytlsNode) {
    if session.is_closed() || node.disable_reuse {
        session.close();
        return;
    }
    session.touch();
    let start_cleanup = {
        let mut map = pools().lock().unwrap();
        let pool = map.entry(key.to_string()).or_insert_with(|| Pool {
            idle: Vec::new(),
            scheme: session.scheme_slot.clone(),
            cleanup_started: false,
        });
        pool.idle.push(session);
        if pool.cleanup_started {
            false
        } else {
            pool.cleanup_started = true;
            true
        }
    };
    if start_cleanup {
        let key = key.to_string();
        let check = Duration::from_secs(node.idle_check_secs.max(1));
        let timeout = Duration::from_secs(node.idle_timeout_secs);
        let min_idle = node.min_idle_session;
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(check);
            tick.tick().await;
            loop {
                tick.tick().await;
                let mut to_close = Vec::new();
                {
                    let mut map = pools().lock().unwrap();
                    let Some(pool) = map.get_mut(&key) else { return };
                    pool.idle.retain(|s| !s.is_closed());
                    // 保留最新 min_idle 个，其余超时者关闭。
                    pool.idle.sort_by_key(|s| s.seq);
                    let keep_from = pool.idle.len().saturating_sub(min_idle);
                    let mut kept = Vec::new();
                    for (i, s) in pool.idle.drain(..).enumerate() {
                        let idle_for = s.last_active.lock().unwrap().elapsed();
                        if i >= keep_from || idle_for < timeout {
                            kept.push(s);
                        } else {
                            to_close.push(s);
                        }
                    }
                    pool.idle = kept;
                }
                for s in to_close {
                    s.close();
                }
            }
        });
    }
}

/// 拨号并完成 TLS（可选 ShadowTLS 包装在 TLS 之外、浏览器指纹走 BoringSSL 栈）。
async fn dial_tls(
    base: Option<meta_protocol::BoxStream>,
    node: &AnytlsNode,
) -> anyhow::Result<meta_protocol::BoxStream> {
    let base: meta_protocol::BoxStream = match base {
        Some(b) => b,
        None => Box::new(crate::net::tcp_connect((node.server.as_str(), node.port)).await?),
    };
    let base = match &node.shadow_tls_opts {
        Some(opts) if opts.enabled() => {
            super::shadowtls::wrap(base, opts, node.effective_sni(), node.client_fingerprint.as_deref())
                .await?
        }
        _ => base,
    };
    let alpn: Vec<String> = if node.alpn.is_empty() {
        vec!["h2".to_string(), "http/1.1".to_string()]
    } else {
        node.alpn.clone()
    };
    if let Some(fp) = node
        .client_fingerprint
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
    {
        let config = meta_protocol::tls::TlsConnectConfig {
            server_name: node.effective_sni().to_string(),
            alpn,
            verify_cert: !node.skip_cert_verify,
            fingerprint: meta_protocol::tls::TlsFingerprint::parse(fp)?,
            reality: None,
        };
        let clock = Arc::new(meta_protocol::tls::Clock::default());
        return meta_protocol::tls::SecureConnector::new(clock)
            .connect(base, &config)
            .await;
    }
    let (stream, _) =
        tls::connect_any_alpn(base, node.effective_sni(), node.skip_cert_verify, &alpn, false)
            .await?;
    Ok(Box::new(stream))
}

async fn new_session(
    base: Option<meta_protocol::BoxStream>,
    node: &AnytlsNode,
    scheme: Arc<Mutex<PaddingScheme>>,
) -> anyhow::Result<Arc<Session>> {
    let stream = dial_tls(base, node).await?;
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (write_tx, mut write_rx) = mpsc::unbounded_channel::<WriteMsg>();
    let session = Arc::new(Session {
        write_tx: write_tx.clone(),
        streams: Arc::new(Mutex::new(HashMap::new())),
        next_sid: AtomicU32::new(1),
        closed: AtomicBool::new(false),
        peer_version: AtomicU8::new(0),
        version_notify: Notify::new(),
        last_active: Mutex::new(Instant::now()),
        seq: NEXT_SEQ.fetch_add(1, Ordering::Relaxed),
        scheme_slot: scheme.clone(),
        settings_sent: AtomicBool::new(false),
    });

    // 写任务：串行化所有帧写并应用 padding scheme。
    {
        let session = session.clone();
        let scheme = scheme.clone();
        tokio::spawn(async move {
            let mut packet_idx = 0usize;
            while let Some(msg) = write_rx.recv().await {
                let segments: Vec<Vec<u8>> = match msg {
                    WriteMsg::Auth(bytes) => {
                        packet_idx = 1;
                        vec![bytes]
                    }
                    WriteMsg::Data(bytes) => {
                        let scheme = scheme.lock().unwrap().clone();
                        let segs = scheme.apply(packet_idx, &bytes);
                        packet_idx += 1;
                        segs
                    }
                    WriteMsg::Close => break,
                };
                let mut failed = false;
                for seg in segments {
                    if seg.is_empty() {
                        continue;
                    }
                    if writer.write_all(&seg).await.is_err() || writer.flush().await.is_err() {
                        failed = true;
                        break;
                    }
                }
                if failed {
                    break;
                }
            }
            let _ = writer.shutdown().await;
            session.close();
        });
    }

    // 读任务：分发帧到各流，处理控制帧。
    {
        let session = session.clone();
        tokio::spawn(async move {
            loop {
                let mut head = [0u8; 7];
                if reader.read_exact(&mut head).await.is_err() {
                    break;
                }
                let cmd = head[0];
                let sid = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
                let len = u16::from_be_bytes([head[5], head[6]]) as usize;
                let mut data = vec![0u8; len];
                if len > 0 && reader.read_exact(&mut data).await.is_err() {
                    break;
                }
                session.touch();
                match cmd {
                    CMD_WASTE => {}
                    CMD_PSH => {
                        let entry = session.streams.lock().unwrap().get(&sid).map(|e| {
                            (e.tx.clone(), e.shared.clone())
                        });
                        if let Some((tx, shared)) = entry {
                            shared.got_data.store(true, Ordering::Release);
                            shared.notify.notify_waiters();
                            if tx.send(StreamEvent::Data(data)).await.is_err() {
                                session.streams.lock().unwrap().remove(&sid);
                            }
                        }
                    }
                    CMD_FIN => {
                        if let Some(e) = session.streams.lock().unwrap().remove(&sid) {
                            e.shared.finished.store(true, Ordering::Release);
                            e.shared.notify.notify_waiters();
                            let _ = e.tx.try_send(StreamEvent::Fin);
                        }
                    }
                    CMD_SYNACK => {
                        let entry = session.streams.lock().unwrap().get(&sid).map(|e| e.shared.clone());
                        if let Some(shared) = entry {
                            let result = if data.is_empty() {
                                Ok(())
                            } else {
                                Err(String::from_utf8_lossy(&data).into_owned())
                            };
                            *shared.synack.lock().unwrap() = Some(result);
                            shared.notify.notify_waiters();
                        }
                    }
                    CMD_HEART_REQ => {
                        let _ = session
                            .write_tx
                            .send(WriteMsg::Data(encode_frame(CMD_HEART_RESP, 0, &[])));
                    }
                    CMD_HEART_RESP => {}
                    CMD_UPDATE_PADDING => {
                        if let Ok(text) = std::str::from_utf8(&data) {
                            if let Ok(new_scheme) = PaddingScheme::parse(text) {
                                *session.scheme_slot.lock().unwrap() = new_scheme;
                            }
                        }
                    }
                    CMD_SERVER_SETTINGS => {
                        let text = String::from_utf8_lossy(&data);
                        for line in text.lines() {
                            if let Some(v) = line.trim().strip_prefix("v=") {
                                if let Ok(v) = v.trim().parse::<u8>() {
                                    session.peer_version.store(v, Ordering::Release);
                                }
                            }
                        }
                        if session.peer_version.load(Ordering::Acquire) == 0 {
                            session.peer_version.store(1, Ordering::Release);
                        }
                        session.version_notify.notify_waiters();
                    }
                    CMD_ALERT => {
                        tracing::warn!(
                            "anytls alert: {}",
                            String::from_utf8_lossy(&data)
                        );
                        break;
                    }
                    _ => {}
                }
            }
            session.close();
        });
    }

    // 认证包 packet0。
    let padding0_len = scheme.lock().unwrap().padding0_len();
    let mut auth = Vec::with_capacity(34 + padding0_len);
    let mut h = Sha256::new();
    h.update(node.password.as_bytes());
    auth.extend_from_slice(&h.finalize());
    auth.extend_from_slice(&(padding0_len as u16).to_be_bytes());
    let start = auth.len();
    auth.resize(start + padding0_len, 0);
    rand::thread_rng().fill_bytes(&mut auth[start..]);
    session
        .write_tx
        .send(WriteMsg::Auth(auth))
        .map_err(|_| anyhow::anyhow!("anytls session closed during auth"))?;
    Ok(session)
}

fn settings_frame(node: &AnytlsNode, scheme: &PaddingScheme) -> Vec<u8> {
    let client = node
        .client_metadata
        .as_deref()
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or("dance-rs");
    let text = format!("v=2\nclient={client}\npadding-md5={}", scheme.md5_hex());
    encode_frame(CMD_SETTINGS, 0, text.as_bytes())
}

/// 在 session 上打开一条到 target 的流。
async fn open_stream(
    session: Arc<Session>,
    node: &AnytlsNode,
    target: &Target,
) -> anyhow::Result<AnytlsStream> {
    if session.is_closed() {
        anyhow::bail!("anytls session closed");
    }
    let sid = session.next_sid.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = mpsc::channel::<StreamEvent>(256);
    let shared = Arc::new(StreamShared {
        synack: Mutex::new(None),
        got_data: AtomicBool::new(false),
        finished: AtomicBool::new(false),
        notify: Notify::new(),
    });
    session.streams.lock().unwrap().insert(
        sid,
        StreamEntry {
            tx,
            shared: shared.clone(),
        },
    );

    let mut out = Vec::new();
    if !session.settings_sent.swap(true, Ordering::AcqRel) {
        let scheme = session.scheme_slot.lock().unwrap().clone();
        out.extend_from_slice(&settings_frame(node, &scheme));
    }
    out.extend_from_slice(&encode_frame(CMD_SYN, sid, &[]));
    out.extend_from_slice(&encode_frame(CMD_PSH, sid, &encode_target_addr(target)));
    if session.write_tx.send(WriteMsg::Data(out)).is_err() {
        session.streams.lock().unwrap().remove(&sid);
        anyhow::bail!("anytls session closed");
    }
    session.touch();

    // 短宽限等待 SYNACK（v2）/ 首包数据 / FIN 后乐观返回：v1 服务端不发
    // SYNACK；UoT 等服务端要等首包数据才回 SYNACK，阻塞等待会死锁。
    // SYNACK 错误仍会经流的读/写暴露。
    let started = Instant::now();
    loop {
        {
            let synack = shared.synack.lock().unwrap().clone();
            match synack {
                Some(Ok(())) => break,
                Some(Err(e)) => {
                    session.streams.lock().unwrap().remove(&sid);
                    anyhow::bail!("anytls stream open failed: {e}");
                }
                None => {}
            }
        }
        if shared.got_data.load(Ordering::Acquire) || shared.finished.load(Ordering::Acquire) {
            break;
        }
        if session.is_closed() {
            session.streams.lock().unwrap().remove(&sid);
            anyhow::bail!("anytls session closed before stream open");
        }
        if started.elapsed() > Duration::from_millis(600) {
            break;
        }
        tokio::select! {
            _ = shared.notify.notified() => {}
            _ = session.version_notify.notified() => {}
            _ = tokio::time::sleep(Duration::from_millis(50)) => {}
        }
    }

    Ok(AnytlsStream {
        session,
        sid,
        rx,
        shared,
        read_buf: VecDeque::new(),
        read_eof: false,
        write_closed: false,
        fin_sent: false,
        pool_key: None,
        node: node.clone(),
    })
}

/// 建立 AnyTLS 流（直连拨号，session 入池复用）。
pub async fn connect(node: &AnytlsNode, target: &Target) -> anyhow::Result<meta_protocol::BoxStream> {
    let key = node.pool_key();
    let scheme = scheme_slot(&key);
    let (session, from_pool) = match if node.disable_reuse {
        None
    } else {
        checkout_idle(&key)
    } {
        Some(s) => (s, true),
        None => (new_session(None, node, scheme).await?, false),
    };
    match open_stream(session.clone(), node, target).await {
        Ok(mut stream) => {
            if !node.disable_reuse {
                stream.pool_key = Some(key);
            }
            Ok(Box::new(stream))
        }
        Err(e) => {
            // 复用的 session 可能已失效：关掉它并用新 session 重试一次。
            if from_pool {
                // 复用 session 可能已失效；新 session 失败则直接报错。
                session.close();
                let fresh = new_session(None, node, scheme_slot(&key)).await?;
                let mut stream = open_stream(fresh, node, target).await?;
                if !node.disable_reuse {
                    stream.pool_key = Some(key);
                }
                return Ok(Box::new(stream));
            }
            Err(e)
        }
    }
}

/// 在已有流上建 AnyTLS（relay 前置跳；不入池）。
pub async fn connect_over(
    base: meta_protocol::BoxStream,
    node: &AnytlsNode,
    target: &Target,
) -> anyhow::Result<meta_protocol::BoxStream> {
    let key = node.pool_key();
    let scheme = scheme_slot(&key);
    let session = new_session(Some(base), node, scheme).await?;
    let stream = open_stream(session, node, target).await?;
    Ok(Box::new(stream))
}

/// 一条 AnyTLS 逻辑流。
pub struct AnytlsStream {
    session: Arc<Session>,
    sid: u32,
    rx: mpsc::Receiver<StreamEvent>,
    shared: Arc<StreamShared>,
    read_buf: VecDeque<u8>,
    read_eof: bool,
    write_closed: bool,
    fin_sent: bool,
    pool_key: Option<String>,
    node: AnytlsNode,
}

impl AnytlsStream {
    fn send_fin(&mut self) {
        if !self.fin_sent {
            self.fin_sent = true;
            let _ = self
                .session
                .write_tx
                .send(WriteMsg::Data(encode_frame(CMD_FIN, self.sid, &[])));
        }
    }
}

impl Drop for AnytlsStream {
    fn drop(&mut self) {
        self.send_fin();
        self.session.streams.lock().unwrap().remove(&self.sid);
        if let Some(key) = self.pool_key.take() {
            return_idle(&key, self.session.clone(), &self.node);
        } else if self.session.streams.lock().unwrap().is_empty() {
            // 非池化 session 无其他流时直接关闭，避免悬挂 TLS 连接。
            self.session.close();
        }
    }
}

impl AsyncRead for AnytlsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            let chunk: Vec<u8> = self.read_buf.drain(..n).collect();
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        if self.read_eof {
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(StreamEvent::Data(data))) => {
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    self.read_buf.extend(&data[n..]);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(StreamEvent::Fin)) | Poll::Ready(None) => {
                self.read_eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for AnytlsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls stream write closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // SYNACK 错误在首次写时也暴露，避免向已失败流写数据。
        if let Some(Err(e)) = self.shared.synack.lock().unwrap().clone() {
            return Poll::Ready(Err(io::Error::other(format!(
                "anytls stream open failed: {e}"
            ))));
        }
        let mut out = Vec::with_capacity(buf.len() + 7 * (buf.len() / 65535 + 1));
        for chunk in buf.chunks(65535) {
            out.extend_from_slice(&encode_frame(CMD_PSH, self.sid, chunk));
        }
        let _ = cx;
        match self.session.write_tx.send(WriteMsg::Data(out)) {
            Ok(()) => {
                self.session.touch();
                Poll::Ready(Ok(buf.len()))
            }
            Err(_) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "anytls session closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_closed = true;
        self.send_fin();
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_layout() {
        let f = encode_frame(CMD_PSH, 0x01020304, b"hi");
        assert_eq!(f, vec![2, 1, 2, 3, 4, 0, 2, b'h', b'i']);
    }

    #[test]
    fn default_scheme_parses_and_pads() {
        let scheme = PaddingScheme::parse(DEFAULT_PADDING_SCHEME).unwrap();
        assert_eq!(scheme.stop, 8);
        assert_eq!(scheme.padding0_len(), 30);
        // packet1 目标 100-400：短数据被 waste 填充到区间内。
        let segs = scheme.apply(1, b"hello");
        assert_eq!(segs.len(), 1);
        assert!((100..=400).contains(&segs[0].len()), "len={}", segs[0].len());
        assert_eq!(&segs[0][..5], b"hello");
        assert_eq!(segs[0][5], CMD_WASTE);
        // packet2 首段 400-500 后 c 检查：数据已耗尽则停止。
        let segs = scheme.apply(2, b"x");
        assert_eq!(segs.len(), 1);
        assert!((400..=500).contains(&segs[0].len()));
        // 超过 stop 不填充。
        let segs = scheme.apply(8, b"hello");
        assert_eq!(segs, vec![b"hello".to_vec()]);
        // 长数据切分后剩余原样发出。
        let data = vec![7u8; 2000];
        let segs = scheme.apply(1, &data);
        let total: usize = segs.iter().map(|s| s.len()).sum();
        assert_eq!(total, 2000);
    }

    #[test]
    fn scheme_md5_stable() {
        let scheme = PaddingScheme::parse(DEFAULT_PADDING_SCHEME).unwrap();
        assert_eq!(scheme.md5_hex().len(), 32);
        let other = PaddingScheme::parse("stop=1\n0=10-10").unwrap();
        assert_ne!(scheme.md5_hex(), other.md5_hex());
    }

    #[test]
    fn idle_clamp() {
        assert_eq!(clamp_idle(None, 30), 30);
        assert_eq!(clamp_idle(Some(0), 30), 30);
        assert_eq!(clamp_idle(Some(5), 30), 30);
        assert_eq!(clamp_idle(Some(60), 30), 60);
    }
}
