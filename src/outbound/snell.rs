//! Snell 出站协议 v1-v5（Surge Snell，mihomo 配置兼容）。
//!
//! 线格式要点（独立实现，参考公开协议说明与 mihomo 字段语义）：
//! - 密钥派生：`Argon2id(psk, salt16, t=3, m=8KiB, p=1, out=32)`，salt 每方向
//!   明文发送一次；nonce 为 12 字节小端计数器，每次 AEAD 操作递增。
//! - v1：ChaCha20-Poly1305；v2/v3：AES-128-GCM；三者均为 Shadowsocks AEAD
//!   分帧 `[seal(u16be len)][seal(payload)]`，零长 chunk 为半关闭信号。
//! - v4/v5：AES-128-GCM + 7 字节帧头 `[04 00 00 padLen payloadLen]`，
//!   padding 与密文偶数下标字节互换，首帧带 256-511 字节初始 padding，
//!   记录大小按参考实现的动态策略增长。v5 服务端与 v4 客户端线兼容，
//!   故 version=5 按 v4 发送（v5 的 QUIC 模式不在此实现）。
//! - 请求头 `[01][cmd][clientID len=0][host len][host][port]`，cmd：
//!   connect=1、connect-v2（reuse）=5、UDP associate=6；回复首字节
//!   0=成功、2=错误（后跟错误码与消息）。
//! - reuse：v2 恒复用，v4/v5 需 `reuse: true`；池上限 10、空闲 15 秒，
//!   仅当本地零 chunk 已发且对端零 chunk 已达时才回池。
//! - obfs-opts：http / tls 为 simple-obfs 伪装，shadow-tls 走既有包装层。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Nonce as GcmNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use super::shadowtls::{self, ShadowTlsParams};
use super::Target;
use crate::config::{Proxy, SnellObfsOpts};

const MAX_PAYLOAD: usize = 0x3fff;
const SALT_LEN: usize = 16;
const TAG_LEN: usize = 16;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const POOL_MAX: usize = 10;
const POOL_IDLE: Duration = Duration::from_secs(15);

const CMD_CONNECT: u8 = 1;
const CMD_CONNECT_V2: u8 = 5;
const CMD_UDP: u8 = 6;

#[derive(Debug, Clone)]
pub struct SnellNode {
    pub server: String,
    pub port: u16,
    pub psk: String,
    /// 配置里写的版本（0/None 已归一为 1；5 保留原值，线格式映射到 4）。
    pub version: u8,
    pub udp: bool,
    pub reuse: bool,
    pub obfs_opts: Option<SnellObfsOpts>,
    pub client_fingerprint: Option<String>,
}

impl SnellNode {
    /// 实际线格式版本：5 -> 4。
    pub fn wire_version(&self) -> u8 {
        if self.version == 5 {
            4
        } else {
            self.version
        }
    }

    pub fn reuse_effective(&self) -> bool {
        self.wire_version() == 2 || (self.wire_version() == 4 && self.reuse)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        match self.version {
            1..=5 => {}
            6 => anyhow::bail!(
                "snell version 6 is not supported yet (v1-v5 supported; v5 uses the v4-compatible wire format)"
            ),
            v => anyhow::bail!("invalid snell version: {v} (expected 1-5)"),
        }
        if self.psk.is_empty() {
            anyhow::bail!("snell node requires psk");
        }
        if let Some(opts) = &self.obfs_opts {
            match opts.mode.as_deref().map(str::trim).unwrap_or("") {
                "" | "http" | "tls" | "shadow-tls" | "shadowtls" => {}
                other => anyhow::bail!(
                    "unsupported snell obfs mode: {other} (supported: http / tls / shadow-tls)"
                ),
            }
        }
        Ok(())
    }

    fn obfs_mode(&self) -> &str {
        self.obfs_opts
            .as_ref()
            .and_then(|o| o.mode.as_deref())
            .map(str::trim)
            .unwrap_or("")
    }

    fn obfs_host(&self) -> String {
        self.obfs_opts
            .as_ref()
            .and_then(|o| o.host.clone())
            .filter(|h| !h.trim().is_empty())
            .unwrap_or_else(|| "bing.com".to_string())
    }

    fn pool_key(&self) -> String {
        let mut h = Sha256::new();
        h.update(self.psk.as_bytes());
        let psk_hash = hex(&h.finalize()[..8]);
        let opts = self.obfs_opts.clone().unwrap_or_default();
        let mut h2 = Sha256::new();
        h2.update(opts.password.as_deref().unwrap_or_default().as_bytes());
        format!(
            "{}:{}:{}:v{}:{}:{}:{}:{}:{:?}:{}",
            self.server,
            self.port,
            psk_hash,
            self.wire_version(),
            self.obfs_mode(),
            self.obfs_host(),
            hex(&h2.finalize()[..8]),
            opts.version.unwrap_or(2),
            opts.alpn,
            self.client_fingerprint.as_deref().unwrap_or_default(),
        )
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// 从 Proxy::Snell 构造节点参数（含 v6 专属字段校验）。
pub fn node_from_proxy(proxy: &Proxy) -> Option<anyhow::Result<SnellNode>> {
    match proxy {
        Proxy::Snell {
            server,
            port,
            psk,
            userkey,
            udp,
            version,
            reuse,
            mode,
            obfs_opts,
            client_fingerprint,
            ..
        } => {
            let version = version.unwrap_or(1);
            if userkey.as_deref().is_some_and(|k| !k.is_empty()) && version != 6 {
                return Some(Err(anyhow::anyhow!(
                    "snell userkey is only supported on version 6"
                )));
            }
            if mode.as_deref().is_some_and(|m| !m.trim().is_empty()) && version != 6 {
                return Some(Err(anyhow::anyhow!(
                    "snell mode is only supported on version 6"
                )));
            }
            let node = SnellNode {
                server: server.clone(),
                port: *port,
                psk: psk.clone(),
                version,
                udp: *udp,
                reuse: *reuse,
                obfs_opts: obfs_opts.clone(),
                client_fingerprint: client_fingerprint.clone(),
            };
            Some(node.validate().map(|_| node))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 密钥派生与 AEAD
// ---------------------------------------------------------------------------

fn derive_key(psk: &[u8], salt: &[u8; SALT_LEN], key_len: usize) -> Vec<u8> {
    let params = argon2::Params::new(8, 3, 1, Some(32)).expect("snell argon2 params");
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = [0u8; 32];
    argon
        .hash_password_into(psk, salt, &mut out)
        .expect("snell argon2 kdf");
    out[..key_len].to_vec()
}

enum AeadKind {
    ChaCha(ChaCha20Poly1305),
    Aes(Aes128Gcm),
}

impl AeadKind {
    fn new(version: u8, psk: &[u8], salt: &[u8; SALT_LEN]) -> Self {
        if version == 1 {
            let key = derive_key(psk, salt, 32);
            AeadKind::ChaCha(ChaCha20Poly1305::new_from_slice(&key).expect("chacha key"))
        } else {
            let key = derive_key(psk, salt, 16);
            AeadKind::Aes(Aes128Gcm::new_from_slice(&key).expect("aes key"))
        }
    }

    fn seal(&self, nonce: &[u8; 12], plain: &[u8]) -> Vec<u8> {
        match self {
            AeadKind::ChaCha(c) => c
                .encrypt(ChaChaNonce::from_slice(nonce), plain)
                .expect("chacha seal"),
            AeadKind::Aes(c) => c
                .encrypt(GcmNonce::from_slice(nonce), plain)
                .expect("aes-gcm seal"),
        }
    }

    fn open(&self, nonce: &[u8; 12], cipher: &[u8]) -> io::Result<Vec<u8>> {
        let r = match self {
            AeadKind::ChaCha(c) => c.decrypt(ChaChaNonce::from_slice(nonce), cipher),
            AeadKind::Aes(c) => c.decrypt(GcmNonce::from_slice(nonce), cipher),
        };
        r.map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "snell aead open failed"))
    }
}

fn increment_nonce(nonce: &mut [u8; 12]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// 加密流核心（可回池复用）
// ---------------------------------------------------------------------------

struct EncState {
    aead: AeadKind,
    nonce: [u8; 12],
    salt: [u8; SALT_LEN],
    salt_sent: bool,
    // v4 动态记录大小
    initial_padding: usize,
    payload_limit: usize,
    last_write: Option<Instant>,
}

struct DecState {
    aead: AeadKind,
    nonce: [u8; 12],
}

enum ReadState {
    Salt,
    Header,
    Payload { cipher_len: usize, pad_len: usize },
    ZeroChunk,
    Failed,
}

pub struct SnellCore {
    inner: meta_protocol::BoxStream,
    version: u8,
    psk: Vec<u8>,
    enc: Option<EncState>,
    dec: Option<DecState>,
    read_state: ReadState,
    raw: VecDeque<u8>,
    /// 已解密的 chunk/frame 队列（包边界保留，UDP 用）。
    plain: VecDeque<Vec<u8>>,
    plain_offset: usize,
    write_raw: VecDeque<u8>,
    reply_done: bool,
    /// 懒回复读取状态：0 首字节，1 错误头，2 错误消息。
    reply_stage: u8,
    reply_head: [u8; 2],
    reply_off: usize,
    reply_msg: Vec<u8>,
}

impl SnellCore {
    fn new(inner: meta_protocol::BoxStream, node: &SnellNode) -> Self {
        Self {
            inner,
            version: node.wire_version(),
            psk: node.psk.as_bytes().to_vec(),
            enc: None,
            dec: None,
            read_state: ReadState::Salt,
            raw: VecDeque::new(),
            plain: VecDeque::new(),
            plain_offset: 0,
            write_raw: VecDeque::new(),
            reply_done: false,
            reply_stage: 0,
            reply_head: [0; 2],
            reply_off: 0,
            reply_msg: Vec::new(),
        }
    }

    fn ensure_enc(&mut self) -> &mut EncState {
        if self.enc.is_none() {
            let mut salt = [0u8; SALT_LEN];
            rand::thread_rng().fill_bytes(&mut salt);
            let aead = AeadKind::new(self.version, &self.psk, &salt);
            let initial_padding = 0x100 + (rand::thread_rng().next_u32() % 0x100) as usize;
            self.enc = Some(EncState {
                aead,
                nonce: [0u8; 12],
                salt,
                salt_sent: false,
                initial_padding,
                payload_limit: 0,
                last_write: None,
            });
        }
        self.enc.as_mut().unwrap()
    }

    /// 加密一个 chunk/frame 并追加到 write_raw。payload 为空表示零 chunk。
    fn queue_frame(&mut self, payload: &[u8]) {
        debug_assert!(payload.len() <= MAX_PAYLOAD);
        let version = self.version;
        let enc = self.ensure_enc();
        let mut frame = Vec::with_capacity(SALT_LEN + 64 + payload.len());
        if !enc.salt_sent {
            frame.extend_from_slice(&enc.salt);
            enc.salt_sent = true;
        }
        if version >= 4 {
            let pad_len = if frame.len() == SALT_LEN && !payload.is_empty() {
                enc.initial_padding
            } else {
                0
            };
            let mut header = [0u8; 7];
            header[0] = 4;
            header[3..5].copy_from_slice(&(pad_len as u16).to_be_bytes());
            header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
            let header_cipher = enc.aead.seal(&enc.nonce, &header);
            increment_nonce(&mut enc.nonce);
            frame.extend_from_slice(&header_cipher);
            if !payload.is_empty() {
                let mut payload_cipher = enc.aead.seal(&enc.nonce, payload);
                increment_nonce(&mut enc.nonce);
                if pad_len > 0 {
                    let mut padding = make_v4_padding(&payload_cipher, pad_len);
                    swap_padding(&mut padding, &mut payload_cipher);
                    frame.extend_from_slice(&padding);
                }
                frame.extend_from_slice(&payload_cipher);
            }
        } else {
            let len_cipher = enc.aead.seal(&enc.nonce, &(payload.len() as u16).to_be_bytes());
            increment_nonce(&mut enc.nonce);
            frame.extend_from_slice(&len_cipher);
            if !payload.is_empty() {
                let payload_cipher = enc.aead.seal(&enc.nonce, payload);
                increment_nonce(&mut enc.nonce);
                frame.extend_from_slice(&payload_cipher);
            }
        }
        self.write_raw.extend(frame);
    }

    /// v4 下一次写入的 payload 上限（动态记录大小，复刻参考策略）。
    fn next_payload_limit(&mut self) -> usize {
        if self.version < 4 {
            return MAX_PAYLOAD;
        }
        let enc = self.ensure_enc();
        let now = Instant::now();
        let limit = match enc.last_write {
            None => 1460usize.saturating_sub(55 + enc.initial_padding).max(1),
            Some(t) if now.duration_since(t) > Duration::from_secs(30) => 1460 - 39,
            Some(_) => enc.payload_limit,
        };
        enc.last_write = Some(now);
        enc.payload_limit = (limit + 1460 - 39).min(MAX_PAYLOAD);
        limit.clamp(1, MAX_PAYLOAD)
    }

    fn queue_write(&mut self, buf: &[u8]) {
        let mut off = 0;
        while off < buf.len() {
            let limit = self.next_payload_limit();
            let end = (off + limit).min(buf.len());
            self.queue_frame(&buf[off..end]);
            off = end;
        }
    }

    fn queue_packet(&mut self, packet: &[u8]) -> io::Result<()> {
        if packet.len() > MAX_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "snell packet too large",
            ));
        }
        // 包帧不走动态记录切分，整包一帧；但仍更新 v4 写时间避免误判空闲。
        if self.version >= 4 {
            let enc = self.ensure_enc();
            enc.last_write = Some(Instant::now());
        }
        self.queue_frame(packet);
        Ok(())
    }

    fn poll_flush_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_raw.is_empty() {
            let (front, _) = self.write_raw.as_slices();
            match Pin::new(&mut self.inner).poll_write(cx, front) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "snell write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    self.write_raw.drain(..n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    /// 尝试从 raw 缓冲解析一个帧；Ok(true)=已产出 plain 或零 chunk，
    /// Ok(false)=数据不足。零 chunk 时 read_state=ZeroChunk。
    fn try_parse_frame(&mut self) -> io::Result<bool> {
        loop {
            match self.read_state {
                ReadState::Salt => {
                    if self.raw.len() < SALT_LEN {
                        return Ok(false);
                    }
                    let mut salt = [0u8; SALT_LEN];
                    for b in salt.iter_mut() {
                        *b = self.raw.pop_front().unwrap();
                    }
                    self.dec = Some(DecState {
                        aead: AeadKind::new(self.version, &self.psk, &salt),
                        nonce: [0u8; 12],
                    });
                    self.read_state = ReadState::Header;
                }
                ReadState::Header => {
                    let header_cipher_len = if self.version >= 4 { 7 + TAG_LEN } else { 2 + TAG_LEN };
                    if self.raw.len() < header_cipher_len {
                        return Ok(false);
                    }
                    let cipher: Vec<u8> = self.raw.drain(..header_cipher_len).collect();
                    let dec = self.dec.as_mut().expect("dec after salt");
                    let header = dec.aead.open(&dec.nonce, &cipher)?;
                    increment_nonce(&mut dec.nonce);
                    if self.version >= 4 {
                        if header.len() != 7 || header[0] != 4 {
                            self.read_state = ReadState::Failed;
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "snell v4 invalid frame header",
                            ));
                        }
                        let pad_len = u16::from_be_bytes([header[3], header[4]]) as usize;
                        let payload_len = u16::from_be_bytes([header[5], header[6]]) as usize;
                        if payload_len == 0 {
                            if pad_len != 0 {
                                self.read_state = ReadState::Failed;
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "snell v4 zero chunk with padding",
                                ));
                            }
                            self.read_state = ReadState::ZeroChunk;
                            return Ok(true);
                        }
                        if payload_len > MAX_PAYLOAD || pad_len > MAX_PAYLOAD {
                            self.read_state = ReadState::Failed;
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "snell v4 frame too large",
                            ));
                        }
                        self.read_state = ReadState::Payload {
                            cipher_len: payload_len + TAG_LEN,
                            pad_len,
                        };
                    } else {
                        let payload_len = u16::from_be_bytes([header[0], header[1]]) as usize & MAX_PAYLOAD;
                        if payload_len == 0 {
                            self.read_state = ReadState::ZeroChunk;
                            return Ok(true);
                        }
                        self.read_state = ReadState::Payload {
                            cipher_len: payload_len + TAG_LEN,
                            pad_len: 0,
                        };
                    }
                }
                ReadState::Payload { cipher_len, pad_len } => {
                    if self.raw.len() < pad_len + cipher_len {
                        return Ok(false);
                    }
                    let mut frame: Vec<u8> = self.raw.drain(..pad_len + cipher_len).collect();
                    if pad_len > 0 {
                        let (padding, payload_cipher) = frame.split_at_mut(pad_len);
                        swap_padding(padding, payload_cipher);
                    }
                    let payload_cipher = &frame[pad_len..];
                    let dec = self.dec.as_mut().expect("dec after salt");
                    let plain = dec.aead.open(&dec.nonce, payload_cipher)?;
                    increment_nonce(&mut dec.nonce);
                    self.read_state = ReadState::Header;
                    self.plain.push_back(plain);
                    return Ok(true);
                }
                ReadState::ZeroChunk => return Ok(true),
                ReadState::Failed => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "snell stream failed",
                    ))
                }
            }
        }
    }

    /// 填充一个解密帧到 plain 队列（或到达零 chunk）。
    fn poll_fill_frame(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match self.try_parse_frame() {
                Ok(true) => return Poll::Ready(Ok(())),
                Ok(false) => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            let mut tmp = [0u8; 16384];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "snell connection closed",
                        )));
                    }
                    self.raw.extend(filled.iter().copied());
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }

    #[cfg(test)]
    async fn fill_frame(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_fill_frame(cx)).await
    }

    async fn flush_write(&mut self) -> io::Result<()> {
        std::future::poll_fn(|cx| self.poll_flush_write(cx)).await
    }

    /// 读恰好 n 字节明文（跨帧拼接），零 chunk 视为 EOF。
    #[cfg(test)]
    async fn read_exact_plain(&mut self, out: &mut [u8]) -> io::Result<()> {
        let mut off = 0;
        while off < out.len() {
            if self.plain.is_empty() {
                if matches!(self.read_state, ReadState::ZeroChunk) {
                    return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "snell zero chunk"));
                }
                self.fill_frame().await?;
                continue;
            }
            let front = self.plain.front().unwrap();
            let avail = front.len() - self.plain_offset;
            let n = avail.min(out.len() - off);
            out[off..off + n].copy_from_slice(&front[self.plain_offset..self.plain_offset + n]);
            self.plain_offset += n;
            off += n;
            if self.plain_offset >= front.len() {
                self.plain.pop_front();
                self.plain_offset = 0;
            }
        }
        Ok(())
    }

    fn poll_read_exact_plain(
        &mut self,
        cx: &mut Context<'_>,
        out: &mut [u8],
        off: &mut usize,
    ) -> Poll<io::Result<()>> {
        while *off < out.len() {
            if self.plain.is_empty() {
                if matches!(self.read_state, ReadState::ZeroChunk) {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "snell zero chunk",
                    )));
                }
                match self.poll_fill_frame(cx) {
                    Poll::Ready(Ok(())) => continue,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            let front = self.plain.front().unwrap();
            let avail = front.len() - self.plain_offset;
            let n = avail.min(out.len() - *off);
            out[*off..*off + n]
                .copy_from_slice(&front[self.plain_offset..self.plain_offset + n]);
            self.plain_offset += n;
            *off += n;
            if self.plain_offset >= front.len() {
                self.plain.pop_front();
                self.plain_offset = 0;
            }
        }
        Poll::Ready(Ok(()))
    }

    /// 消费服务端回复字节（0=成功，2=错误）。懒读取：真实 snell-server
    /// 在收到首个应用数据前可能不回回复，急切读取会死锁（与 mihomo 一致
    /// 改为首读时消费，写方向先行）。
    fn poll_consume_reply(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.reply_done {
            return Poll::Ready(Ok(()));
        }
        loop {
            match self.reply_stage {
                0 => {
                    let mut b = [0u8; 1];
                    let mut off = self.reply_off;
                    match self.poll_read_exact_plain(cx, &mut b, &mut off) {
                        Poll::Ready(Ok(())) => {
                            self.reply_off = 0;
                            match b[0] {
                                0 => {
                                    self.reply_done = true;
                                    return Poll::Ready(Ok(()));
                                }
                                2 => self.reply_stage = 1,
                                other => {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        format!("snell unsupported reply command: {other}"),
                                    )))
                                }
                            }
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => {
                            self.reply_off = off;
                            return Poll::Pending;
                        }
                    }
                }
                1 => {
                    let mut head = self.reply_head;
                    let mut off = self.reply_off;
                    match self.poll_read_exact_plain(cx, &mut head, &mut off) {
                        Poll::Ready(Ok(())) => {
                            self.reply_head = head;
                            self.reply_off = 0;
                            self.reply_msg = vec![0u8; head[1] as usize];
                            self.reply_stage = 2;
                        }
                        Poll::Ready(Err(e)) => {
                            self.reply_head = head;
                            self.reply_off = off;
                            return Poll::Ready(Err(e));
                        }
                        Poll::Pending => {
                            self.reply_head = head;
                            self.reply_off = off;
                            return Poll::Pending;
                        }
                    }
                }
                _ => {
                    let mut msg = std::mem::take(&mut self.reply_msg);
                    let mut off = self.reply_off;
                    let result = self.poll_read_exact_plain(cx, &mut msg, &mut off);
                    self.reply_msg = msg;
                    self.reply_off = off;
                    match result {
                        Poll::Ready(Ok(())) => {
                            self.reply_done = true;
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::ConnectionRefused,
                                format!(
                                    "snell server reported code: {}, message: {}",
                                    self.reply_head[0],
                                    String::from_utf8_lossy(&self.reply_msg)
                                ),
                            )));
                        }
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
        }
    }

    /// 读取服务端回复字节（0=成功，2=错误）。
    #[cfg(test)]
    async fn read_reply(&mut self) -> anyhow::Result<()> {
        std::future::poll_fn(|cx| self.poll_consume_reply(cx)).await?;
        Ok(())
    }

    fn poll_read_packet(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<Vec<u8>>> {
        loop {
            if let Some(front) = self.plain.pop_front() {
                let packet = front[self.plain_offset..].to_vec();
                self.plain_offset = 0;
                return std::task::Poll::Ready(Ok(packet));
            }
            if matches!(self.read_state, ReadState::ZeroChunk) {
                return std::task::Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "snell zero chunk",
                )));
            }
            match self.poll_fill_frame(cx) {
                std::task::Poll::Ready(Ok(())) => continue,
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        }
    }

    /// 读一个完整包（UDP 用，保留帧边界）。
    #[cfg(test)]
    async fn read_packet(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(front) = self.plain.pop_front() {
                let packet = front[self.plain_offset..].to_vec();
                self.plain_offset = 0;
                return Ok(packet);
            }
            if matches!(self.read_state, ReadState::ZeroChunk) {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "snell zero chunk"));
            }
            self.fill_frame().await?;
        }
    }

    /// 为下一次 reuse 请求重置回复/零 chunk 状态（salt/nonce 继续）。
    fn reset_for_reuse(&mut self) {
        self.reply_done = false;
        self.reply_stage = 0;
        self.reply_off = 0;
        self.reply_msg.clear();
        if matches!(self.read_state, ReadState::ZeroChunk) {
            self.read_state = ReadState::Header;
        }
        self.plain.clear();
        self.plain_offset = 0;
    }
}

fn swap_padding(padding: &mut [u8], payload_cipher: &mut [u8]) {
    let limit = padding.len().min(payload_cipher.len());
    let mut i = 0;
    while i < limit {
        std::mem::swap(&mut padding[i], &mut payload_cipher[i]);
        i += 2;
    }
}

/// v4 首帧 padding：按参考策略调整比特分布（目标 ones/zeros 比 1.6 或 0.4）。
fn make_v4_padding(payload_cipher: &[u8], pad_len: usize) -> Vec<u8> {
    let mut rng = rand::thread_rng();
    let random_padding = |rng: &mut rand::rngs::ThreadRng| {
        let mut p = vec![0u8; pad_len];
        rng.fill_bytes(&mut p);
        p
    };
    let counted = payload_cipher.len() & !3;
    let ones: usize = payload_cipher[..counted]
        .iter()
        .map(|b| b.count_ones() as usize)
        .sum();
    let zeros = 8 * counted - ones;
    if zeros == 0 {
        return random_padding(&mut rng);
    }
    let ratio = ones as f64 / zeros as f64;
    if !(0.5..1.6).contains(&ratio) {
        return random_padding(&mut rng);
    }
    let base = if zeros < ones { 0.4 } else { 1.6 };
    let jitter = (rng.next_u32() as f64) / (u32::MAX as f64) / 10.0;
    let target_ratio = base + jitter;
    let total_bits = 8 * (pad_len + payload_cipher.len());
    let target_ones =
        (total_bits as f64 * (target_ratio / (target_ratio + 1.0)) - ones as f64) as i64;
    if target_ones < 0 || target_ones as usize > 8 * pad_len {
        return random_padding(&mut rng);
    }
    // 生成恰好 target_ones 个 1 比特并洗牌。
    let total = 8 * pad_len;
    let mut bits = vec![0u8; total];
    for b in bits.iter_mut().take(target_ones as usize) {
        *b = 1;
    }
    for i in (1..total).rev() {
        let j = (rng.next_u32() as usize) % (i + 1);
        bits.swap(i, j);
    }
    let mut padding = vec![0u8; pad_len];
    for (i, bit) in bits.iter().enumerate() {
        if *bit == 1 {
            padding[i / 8] |= 1 << (i % 8);
        }
    }
    padding
}

// ---------------------------------------------------------------------------
// simple-obfs http / tls 包装流
// ---------------------------------------------------------------------------

struct HttpObfsStream {
    inner: meta_protocol::BoxStream,
    host: String,
    port: u16,
    first_write: bool,
    first_read: bool,
    read_buf: VecDeque<u8>,
    write_buf: VecDeque<u8>,
}

impl HttpObfsStream {
    fn poll_flush_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            let (front, _) = self.write_buf.as_slices();
            match Pin::new(&mut self.inner).poll_write(cx, front) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "obfs write zero")))
                }
                Poll::Ready(Ok(n)) => {
                    self.write_buf.drain(..n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }
}

impl AsyncRead for HttpObfsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.first_read {
            loop {
                if let Some(pos) = find_subslice(self.read_buf.make_contiguous(), b"\r\n\r\n") {
                    self.read_buf.drain(..pos + 4);
                    self.first_read = false;
                    break;
                }
                if self.read_buf.len() > 64 * 1024 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "simple-obfs http response header too large",
                    )));
                }
                let mut tmp = [0u8; 4096];
                let mut rb = ReadBuf::new(&mut tmp);
                match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        if rb.filled().is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "simple-obfs http response closed before headers",
                            )));
                        }
                        self.read_buf.extend(rb.filled().iter().copied());
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
        if !self.read_buf.is_empty() {
            let n = self.read_buf.len().min(buf.remaining());
            let data: Vec<u8> = self.read_buf.drain(..n).collect();
            buf.put_slice(&data);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for HttpObfsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_buf.len() > 256 * 1024 {
            match self.poll_flush_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        if self.first_write {
            self.first_write = false;
            let mut key = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut key);
            use base64::Engine;
            let key_b64 = base64::engine::general_purpose::URL_SAFE.encode(key);
            let host_header = if self.port == 80 {
                self.host.clone()
            } else {
                format!("{}:{}", self.host, self.port)
            };
            let ua = format!(
                "curl/7.{}.{}",
                rand::thread_rng().next_u32() % 54,
                rand::thread_rng().next_u32() % 2
            );
            let header = format!(
                "GET http://{}/ HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nContent-Length: {}\r\n\r\n",
                self.host,
                host_header,
                ua,
                key_b64,
                buf.len()
            );
            self.write_buf.extend(header.as_bytes());
        }
        self.write_buf.extend(buf.iter().copied());
        let _ = self.poll_flush_buf(cx);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_buf(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

struct TlsObfsStream {
    inner: meta_protocol::BoxStream,
    host: String,
    first_write: bool,
    /// 首个响应需丢弃 105 字节，之后每条记录丢弃 3 字节头再读长度。
    discard_remaining: usize,
    record_remaining: Option<usize>,
    raw: VecDeque<u8>,
    write_buf: VecDeque<u8>,
}

impl TlsObfsStream {
    fn poll_flush_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            let (front, _) = self.write_buf.as_slices();
            match Pin::new(&mut self.inner).poll_write(cx, front) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::WriteZero, "obfs write zero")))
                }
                Poll::Ready(Ok(n)) => {
                    self.write_buf.drain(..n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }
}

impl AsyncRead for TlsObfsStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            // 丢弃伪 ServerHello / 记录头。
            if self.discard_remaining > 0 {
                let n = self.discard_remaining.min(self.raw.len());
                self.raw.drain(..n);
                self.discard_remaining -= n;
                if self.discard_remaining > 0 {
                    // 需要更多数据
                } else {
                    continue;
                }
            } else if self.record_remaining.is_none() {
                if self.raw.len() >= 2 {
                    let len = u16::from_be_bytes([self.raw[0], self.raw[1]]) as usize;
                    self.raw.drain(..2);
                    self.record_remaining = Some(len);
                    continue;
                }
            } else {
                let remain = self.record_remaining.unwrap();
                if remain == 0 {
                    self.record_remaining = None;
                    self.discard_remaining = 3;
                    continue;
                }
                if !self.raw.is_empty() {
                    let n = remain.min(self.raw.len()).min(buf.remaining());
                    let data: Vec<u8> = self.raw.drain(..n).collect();
                    buf.put_slice(&data);
                    self.record_remaining = Some(remain - n);
                    return Poll::Ready(Ok(()));
                }
            }
            let mut tmp = [0u8; 16384];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "simple-obfs tls connection closed",
                        )));
                    }
                    self.raw.extend(rb.filled().iter().copied());
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for TlsObfsStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_buf.len() > 256 * 1024 {
            match self.poll_flush_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        for chunk in buf.chunks(16384) {
            if self.first_write {
                self.first_write = false;
                let hello = make_client_hello(chunk, &self.host);
                self.write_buf.extend(hello);
            } else {
                self.write_buf.extend([0x17, 0x03, 0x03]);
                self.write_buf.extend((chunk.len() as u16).to_be_bytes());
                self.write_buf.extend(chunk.iter().copied());
            }
        }
        let _ = self.poll_flush_buf(cx);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush_buf(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.poll_flush_buf(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

/// simple-obfs tls 伪 ClientHello：首写数据藏在 session ticket 扩展里。
fn make_client_hello(data: &[u8], host: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(217 + data.len() + host.len());
    out.push(22);
    out.extend([0x03, 0x01]);
    out.extend(((212 + data.len() + host.len()) as u16).to_be_bytes());
    out.push(1);
    out.push(0);
    out.extend(((208 + data.len() + host.len()) as u16).to_be_bytes());
    out.extend([0x03, 0x03]);
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    out.extend(ts.to_be_bytes());
    let mut random = [0u8; 28];
    rand::thread_rng().fill_bytes(&mut random);
    out.extend(random);
    out.push(32);
    let mut session_id = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut session_id);
    out.extend(session_id);
    out.extend([0x00, 0x38]);
    out.extend([
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0,
        0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67,
        0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00,
        0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
    ]);
    out.extend([0x01, 0x00]);
    out.extend(((79 + data.len() + host.len()) as u16).to_be_bytes());
    // session ticket 扩展承载首写数据
    out.extend([0x00, 0x23]);
    out.extend((data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    // SNI 扩展
    out.extend([0x00, 0x00]);
    out.extend(((host.len() + 5) as u16).to_be_bytes());
    out.extend(((host.len() + 3) as u16).to_be_bytes());
    out.push(0);
    out.extend((host.len() as u16).to_be_bytes());
    out.extend(host.as_bytes());
    out.extend([0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02]);
    out.extend([
        0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18,
    ]);
    out.extend([
        0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05,
        0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03,
        0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
    ]);
    out.extend([0x00, 0x16, 0x00, 0x00]);
    out.extend([0x00, 0x17, 0x00, 0x00]);
    out
}

// ---------------------------------------------------------------------------
// 连接池（reuse）
// ---------------------------------------------------------------------------

fn pool() -> &'static Mutex<HashMap<String, Vec<(Instant, SnellCore)>>> {
    static POOL: OnceLock<Mutex<HashMap<String, Vec<(Instant, SnellCore)>>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn pool_checkout(key: &str) -> Option<SnellCore> {
    let mut guard = pool().lock().ok()?;
    let list = guard.get_mut(key)?;
    while let Some((at, core)) = list.pop() {
        if at.elapsed() <= POOL_IDLE {
            return Some(core);
        }
        // 过期连接直接丢弃（drop 关闭 TCP）。
        drop(core);
    }
    None
}

fn pool_checkin(key: String, core: SnellCore) {
    if let Ok(mut guard) = pool().lock() {
        let list = guard.entry(key).or_default();
        // 清理过期项，避免池里堆积死连接。
        list.retain(|(at, _)| at.elapsed() <= POOL_IDLE);
        if list.len() < POOL_MAX {
            list.push((Instant::now(), core));
        }
    }
}

// ---------------------------------------------------------------------------
// 对外流与连接建立
// ---------------------------------------------------------------------------

pub struct SnellStream {
    core: Option<SnellCore>,
    pool_key: Option<String>,
    reusable: bool,
    header_committed: bool,
    local_zero_sent: bool,
    peer_zero: bool,
    failed: bool,
    shutdown_queued: bool,
}

impl SnellStream {
    fn new(core: SnellCore, pool_key: Option<String>, reusable: bool) -> Self {
        Self {
            core: Some(core),
            pool_key,
            reusable,
            header_committed: false,
            local_zero_sent: false,
            peer_zero: false,
            failed: false,
            shutdown_queued: false,
        }
    }

    fn core_mut(&mut self) -> &mut SnellCore {
        self.core.as_mut().expect("snell core present")
    }
}

impl AsyncRead for SnellStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.peer_zero {
            return Poll::Ready(Ok(()));
        }
        // 懒回复：首读先消费回复字节（写方向已可先行发送应用数据）。
        match self.core_mut().poll_consume_reply(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                self.failed = true;
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        loop {
            let core = self.core_mut();
            if !core.plain.is_empty() {
                let front = core.plain.front().unwrap();
                let avail = front.len() - core.plain_offset;
                let n = avail.min(buf.remaining());
                buf.put_slice(&front[core.plain_offset..core.plain_offset + n]);
                core.plain_offset += n;
                if core.plain_offset >= front.len() {
                    core.plain.pop_front();
                    core.plain_offset = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if matches!(core.read_state, ReadState::ZeroChunk) {
                self.peer_zero = true;
                return Poll::Ready(Ok(()));
            }
            match core.poll_fill_frame(cx) {
                Poll::Ready(Ok(())) => continue,
                Poll::Ready(Err(e)) => {
                    self.failed = true;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for SnellStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.shutdown_queued {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "snell write after shutdown",
            )));
        }
        if self.core_mut().write_raw.len() > 512 * 1024 {
            match self.core_mut().poll_flush_write(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    self.failed = true;
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        self.core_mut().queue_write(buf);
        match self.core_mut().poll_flush_write(cx) {
            Poll::Ready(Err(e)) => {
                self.failed = true;
                Poll::Ready(Err(e))
            }
            _ => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.core_mut().poll_flush_write(cx) {
            Poll::Ready(Err(e)) => {
                self.failed = true;
                Poll::Ready(Err(e))
            }
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.shutdown_queued {
            self.shutdown_queued = true;
            // 零 chunk 为半关闭信号（reuse 与非 reuse 均发送，读侧继续排空）。
            self.core_mut().queue_frame(&[]);
            self.local_zero_sent = true;
        }
        match self.core_mut().poll_flush_write(cx) {
            Poll::Ready(Err(e)) => {
                self.failed = true;
                Poll::Ready(Err(e))
            }
            other => other,
        }
    }
}

impl Drop for SnellStream {
    fn drop(&mut self) {
        if self.reusable
            && self.header_committed
            && self.local_zero_sent
            && self.peer_zero
            && !self.failed
        {
            if let (Some(key), Some(mut core)) = (self.pool_key.take(), self.core.take()) {
                core.reset_for_reuse();
                pool_checkin(key, core);
            }
        }
        // 其余情况 core 随 drop 关闭底层 TCP。
    }
}

async fn dial_core(node: &SnellNode, via: Option<meta_protocol::BoxStream>) -> anyhow::Result<SnellCore> {
    let base: meta_protocol::BoxStream = match via {
        Some(stream) => stream,
        None => Box::new(crate::net::tcp_connect((node.server.as_str(), node.port)).await?),
    };
    let wrapped: meta_protocol::BoxStream = match node.obfs_mode() {
        "" => base,
        "http" => Box::new(HttpObfsStream {
            inner: base,
            host: node.obfs_host(),
            port: node.port,
            first_write: true,
            first_read: true,
            read_buf: VecDeque::new(),
            write_buf: VecDeque::new(),
        }),
        "tls" => Box::new(TlsObfsStream {
            inner: base,
            host: node.obfs_host(),
            first_write: true,
            discard_remaining: 105,
            record_remaining: None,
            raw: VecDeque::new(),
            write_buf: VecDeque::new(),
        }),
        "shadow-tls" | "shadowtls" => {
            let opts = node.obfs_opts.clone().unwrap_or_default();
            let params = ShadowTlsParams {
                version: opts.version.unwrap_or(2),
                password: opts.password.clone().unwrap_or_default(),
                host: opts
                    .host
                    .clone()
                    .filter(|h| !h.trim().is_empty())
                    .unwrap_or_else(|| node.server.clone()),
                alpn: opts.alpn.clone(),
                skip_cert_verify: opts.skip_cert_verify,
                strict_mode: opts.strict_mode,
                client_fingerprint: opts
                    .client_fingerprint
                    .clone()
                    .or_else(|| node.client_fingerprint.clone()),
            };
            shadowtls::wrap_params(base, &params).await?
        }
        other => anyhow::bail!("unsupported snell obfs mode: {other}"),
    };
    Ok(SnellCore::new(wrapped, node))
}

fn request_header(cmd: u8, target: Option<&Target>) -> anyhow::Result<Vec<u8>> {
    let mut buf = vec![1u8, cmd, 0];
    if let Some(target) = target {
        let host = target.host.as_bytes();
        if host.len() > 255 {
            anyhow::bail!("snell target host too long");
        }
        buf.push(host.len() as u8);
        buf.extend_from_slice(host);
        buf.extend(target.port.to_be_bytes());
    }
    Ok(buf)
}

async fn handshake_tcp(
    core: &mut SnellCore,
    node: &SnellNode,
    target: &Target,
) -> anyhow::Result<()> {
    let cmd = if node.reuse_effective() {
        CMD_CONNECT_V2
    } else {
        CMD_CONNECT
    };
    let header = request_header(cmd, Some(target))?;
    core.queue_write(&header);
    core.flush_write().await?;
    // 回复懒读取（首读消费）：真实服务端收到首个应用数据前可能不回复。
    Ok(())
}

/// 建立 Snell TCP 连接到 target。
pub async fn connect(node: &SnellNode, target: &Target) -> anyhow::Result<meta_protocol::BoxStream> {
    connect_inner(node, target, None).await
}

/// 在已有流（relay 前一跳）之上建立 Snell 连接（不回池）。
pub async fn connect_over(
    via: meta_protocol::BoxStream,
    node: &SnellNode,
    target: &Target,
) -> anyhow::Result<meta_protocol::BoxStream> {
    connect_inner(node, target, Some(via)).await
}

async fn connect_inner(
    node: &SnellNode,
    target: &Target,
    via: Option<meta_protocol::BoxStream>,
) -> anyhow::Result<meta_protocol::BoxStream> {
    node.validate()?;
    let reusable = via.is_none() && node.reuse_effective();
    let pool_key = if reusable { Some(node.pool_key()) } else { None };

    // 先试池中连接；握手失败（尚未发送应用数据）时换新连接重试一次。
    if let Some(key) = &pool_key {
        if let Some(mut core) = pool_checkout(key) {
            match tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake_tcp(&mut core, node, target)).await {
                Ok(Ok(())) => {
                    let mut stream = SnellStream::new(core, pool_key.clone(), true);
                    stream.header_committed = true;
                    return Ok(Box::new(stream));
                }
                Ok(Err(e)) => {
                    tracing::debug!("snell pooled connection failed, retrying fresh: {e:#}");
                    drop(core);
                }
                Err(_) => {
                    tracing::debug!("snell pooled connection handshake timed out, retrying fresh");
                    drop(core);
                }
            }
        }
    }

    let core = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut core = dial_core(node, via).await?;
        handshake_tcp(&mut core, node, target).await?;
        anyhow::Ok(core)
    })
    .await
    .map_err(|_| anyhow::anyhow!("snell handshake timed out"))??;
    let mut stream = SnellStream::new(core, pool_key, reusable);
    stream.header_committed = true;
    Ok(Box::new(stream))
}

// ---------------------------------------------------------------------------
// UDP-over-TCP
// ---------------------------------------------------------------------------

pub struct SnellUdp {
    core: SnellCore,
}

impl SnellUdp {
    pub async fn send_packet(&mut self, target: &Target, payload: &[u8]) -> anyhow::Result<()> {
        let packet = encode_udp_packet(target, payload)?;
        self.core.queue_packet(&packet)?;
        self.core.flush_write().await?;
        Ok(())
    }

    pub async fn recv_packet(&mut self) -> anyhow::Result<(Target, Vec<u8>)> {
        std::future::poll_fn(|cx| self.poll_recv_packet(cx)).await
    }

    pub fn poll_recv_packet(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<anyhow::Result<(Target, Vec<u8>)>> {
        match self.core.poll_consume_reply(cx) {
            std::task::Poll::Ready(Ok(())) => {}
            std::task::Poll::Ready(Err(e)) => {
                return std::task::Poll::Ready(Err(e.into()));
            }
            std::task::Poll::Pending => return std::task::Poll::Pending,
        }
        match self.core.poll_read_packet(cx) {
            std::task::Poll::Ready(Ok(packet)) => {
                std::task::Poll::Ready(decode_udp_response(&packet))
            }
            std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e.into())),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

/// 建立 Snell UDP associate（v3+）。
pub async fn connect_udp(node: &SnellNode) -> anyhow::Result<SnellUdp> {
    node.validate()?;
    if node.wire_version() < 3 {
        anyhow::bail!(
            "snell version {} does not support UDP (requires version >= 3)",
            node.version
        );
    }
    let core = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        let mut core = dial_core(node, None).await?;
        let header = request_header(CMD_UDP, None)?;
        core.queue_write(&header);
        core.flush_write().await?;
        // 回复懒读取：首个回包前消费（与 TCP 一致，避免等回复死锁）。
        anyhow::Ok(core)
    })
    .await
    .map_err(|_| anyhow::anyhow!("snell udp handshake timed out"))??;
    Ok(SnellUdp { core })
}

/// 客户端 -> 服务端 UDP 包：`[01][地址][载荷]`，地址为 snell 自有格式。
pub fn encode_udp_packet(target: &Target, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(32 + payload.len());
    buf.push(0x01);
    match target.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            buf.extend([0x00, 0x04]);
            buf.extend(v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            buf.extend([0x00, 0x06]);
            buf.extend(v6.octets());
        }
        Err(_) => {
            let host = target.host.as_bytes();
            if host.is_empty() || host.len() > 255 {
                anyhow::bail!("snell udp target host invalid");
            }
            buf.push(host.len() as u8);
            buf.extend_from_slice(host);
        }
    }
    buf.extend(target.port.to_be_bytes());
    buf.extend_from_slice(payload);
    if buf.len() > MAX_PAYLOAD {
        anyhow::bail!("snell udp payload too large: {} bytes", payload.len());
    }
    Ok(buf)
}

/// 服务端 -> 客户端 UDP 包：`[04|06][IP][port][载荷]`。
pub fn decode_udp_response(packet: &[u8]) -> anyhow::Result<(Target, Vec<u8>)> {
    if packet.is_empty() {
        anyhow::bail!("snell udp response empty");
    }
    let (host, off) = match packet[0] {
        0x04 => {
            if packet.len() < 1 + 4 + 2 {
                anyhow::bail!("snell udp response too short");
            }
            (
                IpAddr::from([packet[1], packet[2], packet[3], packet[4]]).to_string(),
                5,
            )
        }
        0x06 => {
            if packet.len() < 1 + 16 + 2 {
                anyhow::bail!("snell udp response too short");
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&packet[1..17]);
            (IpAddr::from(b).to_string(), 17)
        }
        other => anyhow::bail!("snell udp response invalid ip version: {other}"),
    };
    let port = u16::from_be_bytes([packet[off], packet[off + 1]]);
    Ok((
        Target { host, port },
        packet[off + 2..].to_vec(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn node(version: u8) -> SnellNode {
        SnellNode {
            server: "127.0.0.1".into(),
            port: 0,
            psk: "test-psk".into(),
            version,
            udp: true,
            reuse: true,
            obfs_opts: None,
            client_fingerprint: None,
        }
    }

    #[test]
    fn kdf_deterministic_and_key_sizes() {
        let salt = [7u8; 16];
        assert_eq!(derive_key(b"psk", &salt, 32).len(), 32);
        assert_eq!(derive_key(b"psk", &salt, 16), derive_key(b"psk", &salt, 32)[..16]);
        assert_ne!(derive_key(b"psk", &salt, 32), derive_key(b"psk2", &salt, 32));
    }

    #[test]
    fn udp_packet_codec() {
        let t = Target { host: "1.2.3.4".into(), port: 53 };
        let p = encode_udp_packet(&t, b"hi").unwrap();
        assert_eq!(p, vec![1, 0, 4, 1, 2, 3, 4, 0, 53, b'h', b'i']);
        let t = Target { host: "example.com".into(), port: 443 };
        let p = encode_udp_packet(&t, b"x").unwrap();
        assert_eq!(p[1], 11);
        assert_eq!(&p[2..13], b"example.com");
        let (src, payload) = decode_udp_response(&[4, 5, 6, 7, 8, 0, 53, b'o', b'k']).unwrap();
        assert_eq!(src.host, "5.6.7.8");
        assert_eq!(src.port, 53);
        assert_eq!(payload, b"ok");
    }

    #[test]
    fn v4_padding_swap_roundtrip() {
        let mut cipher: Vec<u8> = (0..100u8).collect();
        let original = cipher.clone();
        let mut padding = make_v4_padding(&cipher, 300);
        let padding_original = padding.clone();
        swap_padding(&mut padding, &mut cipher);
        assert_ne!(cipher, original);
        swap_padding(&mut padding, &mut cipher);
        assert_eq!(cipher, original);
        assert_eq!(padding, padding_original);
    }

    #[test]
    fn client_hello_layout() {
        let hello = make_client_hello(b"DATA", "bing.com");
        assert_eq!(hello[0], 22);
        let record_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
        assert_eq!(record_len + 5, hello.len());
        assert!(hello.windows(4).any(|w| w == b"DATA"));
        assert!(hello.windows(8).any(|w| w == b"bing.com"));
    }

    /// 假服务端：用同一套帧编解码扮演 snell server，验证 v1-v4 握手/回显/零 chunk。
    /// （真实服务端冒烟另行手动执行，见模块头注。）
    #[tokio::test]
    async fn fake_server_echo_all_versions() {
        for version in [1u8, 2, 3, 4, 5] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_node = node(version);
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut core = SnellCore::new(Box::new(tcp), &server_node);
                core.reply_done = true;
                // 读请求头（首帧明文即请求头）
                let header = core.read_packet().await.unwrap();
                assert_eq!(header[0], 1);
                let expected_cmd = if server_node.reuse_effective() { 5 } else { 1 };
                assert_eq!(header[1], expected_cmd, "version {version}");
                assert_eq!(header[2], 0);
                let host_len = header[3] as usize;
                assert_eq!(&header[4..4 + host_len], b"example.com");
                // 回复成功 + 回显一帧
                core.queue_write(&[0]);
                core.flush_write().await.unwrap();
                let data = core.read_packet().await.unwrap();
                assert_eq!(data, b"ping");
                core.queue_write(b"pong");
                core.flush_write().await.unwrap();
                // 等客户端零 chunk 后回零 chunk
                let _ = core.read_packet().await;
                core.queue_frame(&[]);
                core.flush_write().await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
            });
            let mut client_node = node(version);
            client_node.port = addr.port();
            let target = Target { host: "example.com".into(), port: 80 };
            let mut stream = connect(&client_node, &target).await.unwrap();
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong", "version {version}");
            stream.shutdown().await.unwrap();
            let mut extra = [0u8; 1];
            let n = stream.read(&mut extra).await.unwrap();
            assert_eq!(n, 0, "version {version} expected EOF after zero chunk");
            drop(stream);
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn fake_server_udp_v3_v4() {
        for version in [3u8, 4] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server_node = node(version);
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut core = SnellCore::new(Box::new(tcp), &server_node);
                core.reply_done = true;
                let header = core.read_packet().await.unwrap();
                assert_eq!(header, vec![1, 6, 0]);
                core.queue_write(&[0]);
                core.flush_write().await.unwrap();
                let packet = core.read_packet().await.unwrap();
                assert_eq!(packet[0], 1);
                // 回包：[04][1.2.3.4][53][pong]
                let mut resp = vec![4, 1, 2, 3, 4, 0, 53];
                resp.extend_from_slice(b"pong");
                core.queue_packet(&resp).unwrap();
                core.flush_write().await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
            });
            let mut client_node = node(version);
            client_node.port = addr.port();
            let mut udp = connect_udp(&client_node).await.unwrap();
            let target = Target { host: "1.2.3.4".into(), port: 53 };
            udp.send_packet(&target, b"ping").await.unwrap();
            let (src, payload) = udp.recv_packet().await.unwrap();
            assert_eq!(src.host, "1.2.3.4");
            assert_eq!(payload, b"pong");
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn udp_rejected_for_v1_v2() {
        for version in [1u8, 2] {
            let err = connect_udp(&node(version)).await.err().unwrap();
            assert!(err.to_string().contains("does not support UDP"), "{err}");
        }
    }
}
