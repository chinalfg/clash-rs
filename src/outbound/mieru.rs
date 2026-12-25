//! Mieru 出站协议（独立实现，线格式按 mieru 官方协议文档）。
//!
//! 要点：
//! - 密钥：`PBKDF2-HMAC-SHA256(SHA256(password\0username), SHA256(rounded_time_be64), 64, 32)`，
//!   时间按 2 分钟取整；每段 metadata 带当前分钟时间戳。
//! - AEAD XChaCha20-Poly1305；nonce 末 4 字节为用户提示
//!   `SHA256(username || nonce[..16])[..4]`。
//! - TCP 传输隐式 nonce（首段带 nonce，之后每加密一次大端递增）；
//!   UDP 传输每包带 nonce，metadata 与 payload 共用同一 nonce。
//! - 会话层：openSessionRequest/Response、data、ack、close，序号与累计 ACK、
//!   接收窗口、UDP 重传/心跳；会话流内是 SOCKS5 请求/回复，UDP associate
//!   用 packet-over-stream 帧封装 SOCKS5 UDP 包。
//! - traffic-pattern：base64 protobuf，含 tcpFragment/nonce/padding/lowEntropy；
//!   未显式给出的字段按官方隐式生成算法（seed/hostname 哈希）补齐。
//! - multiplexing 按因子概率复用 underlay；handshake-mode NO_WAIT 延迟
//!   SOCKS 请求到首写并与应用数据合并。

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Notify;

use super::{encode_target_addr, Target};
use crate::config::Proxy;

const METADATA_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const STREAM_OVERHEAD: usize = 64; // metadata + 2*tag
const PACKET_OVERHEAD: usize = 88; // nonce + metadata + 2*tag
const MAX_PDU_STREAM: usize = 32768;
const UDP_MTU: usize = 1400;
const MAX_OPEN_PAYLOAD: usize = 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// 隐式 traffic-pattern 哈希中使用的 mieru 版本串（与当前官方客户端一致）。
const MIERU_VERSION: &str = "3.41.0";

// 协议类型
const PROTO_OPEN_SESSION_REQUEST: u8 = 2;
const PROTO_OPEN_SESSION_RESPONSE: u8 = 3;
const PROTO_CLOSE_SESSION_REQUEST: u8 = 4;
const PROTO_CLOSE_SESSION_RESPONSE: u8 = 5;
const PROTO_DATA_C2S: u8 = 6;
const PROTO_DATA_S2C: u8 = 7;
const PROTO_ACK_C2S: u8 = 8;
const PROTO_ACK_S2C: u8 = 9;
const PROTO_DATA_C2S_LOW_ENTROPY: u8 = 10;
const PROTO_DATA_S2C_LOW_ENTROPY: u8 = 11;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
}

#[derive(Debug, Clone)]
pub struct MieruNode {
    pub server: String,
    pub port: Option<u16>,
    pub port_range: Option<String>,
    pub username: String,
    pub password: String,
    pub transport: Transport,
    pub multiplexing: Option<String>,
    pub handshake_mode: Option<String>,
    pub traffic_pattern: Option<String>,
}

impl MieruNode {
    pub fn multiplex_factor(&self) -> u32 {
        match self
            .multiplexing
            .as_deref()
            .unwrap_or("MULTIPLEXING_DEFAULT")
            .trim()
            .to_ascii_uppercase()
            .as_str()
        {
            "MULTIPLEXING_OFF" | "OFF" => 0,
            "MULTIPLEXING_MIDDLE" | "MIDDLE" | "MEDIUM" | "MULTIPLEXING_MEDIUM" => 2,
            "MULTIPLEXING_HIGH" | "HIGH" => 3,
            _ => 1,
        }
    }

    pub fn no_wait(&self) -> bool {
        matches!(
            self.handshake_mode
                .as_deref()
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase()
                .as_str(),
            "HANDSHAKE_NO_WAIT" | "NO_WAIT"
        )
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.username.is_empty() || self.password.is_empty() {
            anyhow::bail!("mieru requires username and password");
        }
        match (self.port, &self.port_range) {
            (Some(_), Some(_)) => {
                anyhow::bail!("mieru port and port-range are mutually exclusive")
            }
            (None, None) => anyhow::bail!("mieru requires port or port-range"),
            (Some(0), _) => anyhow::bail!("mieru port must not be 0"),
            (None, Some(range)) => {
                parse_port_range(range)?;
            }
            _ => {}
        }
        if let Some(m) = &self.multiplexing {
            let m = m.trim().to_ascii_uppercase();
            if !matches!(
                m.as_str(),
                "MULTIPLEXING_DEFAULT"
                    | "MULTIPLEXING_OFF"
                    | "MULTIPLEXING_LOW"
                    | "MULTIPLEXING_MIDDLE"
                    | "MULTIPLEXING_MEDIUM"
                    | "MULTIPLEXING_HIGH"
                    | "DEFAULT"
                    | "OFF"
                    | "LOW"
                    | "MIDDLE"
                    | "MEDIUM"
                    | "HIGH"
            ) {
                anyhow::bail!("invalid mieru multiplexing: {m}");
            }
        }
        if let Some(h) = &self.handshake_mode {
            let h = h.trim().to_ascii_uppercase();
            if !matches!(
                h.as_str(),
                "HANDSHAKE_DEFAULT" | "HANDSHAKE_STANDARD" | "HANDSHAKE_NO_WAIT" | "DEFAULT"
                    | "STANDARD" | "NO_WAIT"
            ) {
                anyhow::bail!("invalid mieru handshake-mode: {h}");
            }
        }
        if let Some(pattern) = &self.traffic_pattern {
            if !pattern.trim().is_empty() {
                TrafficPattern::decode_base64(pattern)?;
            }
        }
        Ok(())
    }

    fn pick_port(&self) -> anyhow::Result<u16> {
        if let Some(port) = self.port {
            return Ok(port);
        }
        let (lo, hi) = parse_port_range(self.port_range.as_deref().unwrap_or(""))?;
        if lo == hi {
            Ok(lo)
        } else {
            Ok(lo + (rand::thread_rng().next_u32() % (hi - lo + 1) as u32) as u16)
        }
    }

    fn pattern(&self) -> anyhow::Result<Arc<EffectivePattern>> {
        let raw = match &self.traffic_pattern {
            Some(p) if !p.trim().is_empty() => TrafficPattern::decode_base64(p)?,
            _ => TrafficPattern::default(),
        };
        Ok(Arc::new(EffectivePattern::generate(&raw)))
    }

    fn cache_key(&self) -> String {
        let mut h = Sha256::new();
        for part in [
            self.server.as_str(),
            &format!("{:?}", self.port),
            self.port_range.as_deref().unwrap_or(""),
            &self.username,
            &self.password,
            &format!("{:?}", self.transport),
            self.multiplexing.as_deref().unwrap_or(""),
            self.handshake_mode.as_deref().unwrap_or(""),
            self.traffic_pattern.as_deref().unwrap_or(""),
        ] {
            h.update(part.as_bytes());
            h.update([0]);
        }
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
}

pub fn parse_port_range(s: &str) -> anyhow::Result<(u16, u16)> {
    let s = s.trim();
    if let Some((a, b)) = s.split_once('-') {
        let lo: u16 = a
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid mieru port-range: {s}"))?;
        let hi: u16 = b
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid mieru port-range: {s}"))?;
        if lo == 0 || hi == 0 || lo > hi {
            anyhow::bail!("invalid mieru port-range: {s}");
        }
        Ok((lo, hi))
    } else {
        let port: u16 = s
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid mieru port-range: {s}"))?;
        if port == 0 {
            anyhow::bail!("invalid mieru port-range: {s}");
        }
        Ok((port, port))
    }
}

pub fn node_from_proxy(proxy: &Proxy) -> Option<anyhow::Result<MieruNode>> {
    match proxy {
        Proxy::Mieru {
            server,
            port,
            port_range,
            username,
            password,
            transport,
            multiplexing,
            handshake_mode,
            traffic_pattern,
            ..
        } => {
            let transport = match transport
                .as_deref()
                .unwrap_or("TCP")
                .trim()
                .to_ascii_uppercase()
                .as_str()
            {
                "TCP" => Transport::Tcp,
                "UDP" => Transport::Udp,
                other => {
                    return Some(Err(anyhow::anyhow!(
                        "invalid mieru transport: {other} (supported: TCP / UDP)"
                    )))
                }
            };
            let node = MieruNode {
                server: server.clone(),
                port: *port,
                port_range: port_range.clone(),
                username: username.clone(),
                password: password.clone(),
                transport,
                multiplexing: multiplexing.clone(),
                handshake_mode: handshake_mode.clone(),
                traffic_pattern: traffic_pattern.clone(),
            };
            Some(node.validate().map(|_| node))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// traffic-pattern protobuf 与隐式生成
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
pub struct TrafficPattern {
    pub seed: Option<i32>,
    pub unlock_all: bool,
    pub tcp_fragment: TcpFragmentPattern,
    pub nonce: NoncePattern,
    pub padding: PaddingPattern,
    pub low_entropy: LowEntropyPattern,
}

#[derive(Debug, Default, Clone)]
pub struct TcpFragmentPattern {
    pub enable: Option<bool>,
    pub max_sleep_ms: Option<i32>,
    pub target: Option<i32>,
    pub min_len: Option<i32>,
    pub max_len: Option<i32>,
    pub max_fragments: Option<i32>,
}

#[derive(Debug, Default, Clone)]
pub struct NoncePattern {
    pub kind: Option<i32>,
    pub apply_to_all_udp: Option<bool>,
    pub min_len: Option<i32>,
    pub max_len: Option<i32>,
    pub custom_hex: Vec<String>,
}

#[derive(Debug, Default, Clone)]
pub struct PaddingPattern {
    pub max_middle: Option<i32>,
    pub max_end: Option<i32>,
}

#[derive(Debug, Default, Clone)]
pub struct LowEntropyPattern {
    pub mode: Option<i32>,
    pub mask_rotation: Option<i32>,
}

struct ProtoReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    fn varint(&mut self) -> anyhow::Result<u64> {
        let mut result = 0u64;
        let mut shift = 0;
        loop {
            let byte = *self
                .data
                .get(self.pos)
                .ok_or_else(|| anyhow::anyhow!("traffic-pattern protobuf truncated"))?;
            self.pos += 1;
            result |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift >= 64 {
                anyhow::bail!("traffic-pattern protobuf varint too long");
            }
        }
    }

    fn bytes(&mut self) -> anyhow::Result<&'a [u8]> {
        let len = self.varint()? as usize;
        if self.pos + len > self.data.len() {
            anyhow::bail!("traffic-pattern protobuf truncated");
        }
        let out = &self.data[self.pos..self.pos + len];
        self.pos += len;
        Ok(out)
    }

    fn skip(&mut self, wire: u64) -> anyhow::Result<()> {
        match wire {
            0 => {
                self.varint()?;
            }
            1 => {
                self.pos += 8;
            }
            2 => {
                self.bytes()?;
            }
            5 => {
                self.pos += 4;
            }
            _ => anyhow::bail!("traffic-pattern protobuf unknown wire type {wire}"),
        }
        if self.pos > self.data.len() {
            anyhow::bail!("traffic-pattern protobuf truncated");
        }
        Ok(())
    }

    fn done(&self) -> bool {
        self.pos >= self.data.len()
    }
}

impl TrafficPattern {
    pub fn decode_base64(s: &str) -> anyhow::Result<Self> {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(s.trim())
            .map_err(|e| anyhow::anyhow!("mieru traffic-pattern is not valid base64: {e}"))?;
        Self::decode(&raw)
    }

    pub fn decode(data: &[u8]) -> anyhow::Result<Self> {
        let mut pattern = TrafficPattern::default();
        let mut r = ProtoReader { data, pos: 0 };
        while !r.done() {
            let tag = r.varint()?;
            let (field, wire) = (tag >> 3, tag & 7);
            match (field, wire) {
                (1, 0) => pattern.seed = Some(r.varint()? as i32),
                (2, 0) => pattern.unlock_all = r.varint()? != 0,
                (3, 2) => pattern.tcp_fragment = TcpFragmentPattern::decode(r.bytes()?)?,
                (4, 2) => pattern.nonce = NoncePattern::decode(r.bytes()?)?,
                (5, 2) => pattern.padding = PaddingPattern::decode(r.bytes()?)?,
                (6, 2) => pattern.low_entropy = LowEntropyPattern::decode(r.bytes()?)?,
                _ => r.skip(wire)?,
            }
        }
        pattern.validate()?;
        Ok(pattern)
    }

    fn validate(&self) -> anyhow::Result<()> {
        let tf = &self.tcp_fragment;
        if let Some(v) = tf.max_sleep_ms {
            if !(0..=100).contains(&v) {
                anyhow::bail!("mieru traffic-pattern tcpFragment.maxSleepMs out of range");
            }
        }
        if let Some(v) = tf.target {
            if !(0..=1).contains(&v) {
                anyhow::bail!("mieru traffic-pattern tcpFragment.target invalid");
            }
        }
        for v in [tf.min_len, tf.max_len].into_iter().flatten() {
            if !(0..=1024).contains(&v) {
                anyhow::bail!("mieru traffic-pattern tcpFragment length out of range");
            }
        }
        if let (Some(min), Some(max)) = (tf.min_len, tf.max_len) {
            if min > 0 && max > 0 && min > max {
                anyhow::bail!("mieru traffic-pattern tcpFragment minLen > maxLen");
            }
        }
        if let Some(v) = tf.max_fragments {
            if v != 0 && !(2..=16).contains(&v) {
                anyhow::bail!("mieru traffic-pattern tcpFragment.maxFragments out of range");
            }
        }
        let n = &self.nonce;
        if let Some(v) = n.kind {
            if !(0..=3).contains(&v) {
                anyhow::bail!("mieru traffic-pattern nonce.type invalid");
            }
        }
        for v in [n.min_len, n.max_len].into_iter().flatten() {
            if !(0..=12).contains(&v) {
                anyhow::bail!("mieru traffic-pattern nonce length out of range");
            }
        }
        if let (Some(min), Some(max)) = (n.min_len, n.max_len) {
            if min > max {
                anyhow::bail!("mieru traffic-pattern nonce minLen > maxLen");
            }
        }
        for hex in &n.custom_hex {
            let decoded = hex_decode(hex)
                .ok_or_else(|| anyhow::anyhow!("mieru traffic-pattern nonce customHex invalid"))?;
            if decoded.len() > 12 {
                anyhow::bail!("mieru traffic-pattern nonce customHex too long");
            }
        }
        for v in [self.padding.max_middle, self.padding.max_end]
            .into_iter()
            .flatten()
        {
            if !(0..=255).contains(&v) {
                anyhow::bail!("mieru traffic-pattern padding length out of range");
            }
        }
        if let Some(v) = self.low_entropy.mode {
            if !(0..=4).contains(&v) {
                anyhow::bail!("mieru traffic-pattern lowEntropy.mode invalid");
            }
        }
        if let Some(v) = self.low_entropy.mask_rotation {
            let valid = (0..=15).contains(&v) || (v % 16 == 0 && (16..=240).contains(&v));
            if !valid {
                anyhow::bail!("mieru traffic-pattern lowEntropy.maskRotation invalid");
            }
        }
        Ok(())
    }
}

impl TcpFragmentPattern {
    fn decode(data: &[u8]) -> anyhow::Result<Self> {
        let mut out = Self::default();
        let mut r = ProtoReader { data, pos: 0 };
        while !r.done() {
            let tag = r.varint()?;
            match (tag >> 3, tag & 7) {
                (1, 0) => out.enable = Some(r.varint()? != 0),
                (2, 0) => out.max_sleep_ms = Some(r.varint()? as i32),
                (3, 0) => out.target = Some(r.varint()? as i32),
                (4, 0) => out.min_len = Some(r.varint()? as i32),
                (5, 0) => out.max_len = Some(r.varint()? as i32),
                (6, 0) => out.max_fragments = Some(r.varint()? as i32),
                (_, wire) => r.skip(wire)?,
            }
        }
        Ok(out)
    }
}

impl NoncePattern {
    fn decode(data: &[u8]) -> anyhow::Result<Self> {
        let mut out = Self::default();
        let mut r = ProtoReader { data, pos: 0 };
        while !r.done() {
            let tag = r.varint()?;
            match (tag >> 3, tag & 7) {
                (1, 0) => out.kind = Some(r.varint()? as i32),
                (2, 0) => out.apply_to_all_udp = Some(r.varint()? != 0),
                (3, 0) => out.min_len = Some(r.varint()? as i32),
                (4, 0) => out.max_len = Some(r.varint()? as i32),
                (5, 2) => out
                    .custom_hex
                    .push(String::from_utf8_lossy(r.bytes()?).to_string()),
                (_, wire) => r.skip(wire)?,
            }
        }
        Ok(out)
    }
}

impl PaddingPattern {
    fn decode(data: &[u8]) -> anyhow::Result<Self> {
        let mut out = Self::default();
        let mut r = ProtoReader { data, pos: 0 };
        while !r.done() {
            let tag = r.varint()?;
            match (tag >> 3, tag & 7) {
                (1, 0) => out.max_middle = Some(r.varint()? as i32),
                (2, 0) => out.max_end = Some(r.varint()? as i32),
                (_, wire) => r.skip(wire)?,
            }
        }
        Ok(out)
    }
}

impl LowEntropyPattern {
    fn decode(data: &[u8]) -> anyhow::Result<Self> {
        let mut out = Self::default();
        let mut r = ProtoReader { data, pos: 0 };
        while !r.done() {
            let tag = r.varint()?;
            match (tag >> 3, tag & 7) {
                (1, 0) => out.mode = Some(r.varint()? as i32),
                (2, 0) => out.mask_rotation = Some(r.varint()? as i32),
                (_, wire) => r.skip(wire)?,
            }
        }
        Ok(out)
    }
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks(2) {
        let hi = char::from(pair[0]).to_digit(16)?;
        let lo = char::from(pair[1]).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

/// 官方 FixedInt：SHA256(hint) 清最高位后取大端 u32 对 n 取模。
pub fn fixed_int(n: i32, hint: &str) -> i32 {
    if n <= 0 {
        return 0;
    }
    let mut hash = Sha256::digest(hint.as_bytes());
    hash[0] &= 0x7f;
    let value = u32::from_be_bytes(hash[..4].try_into().unwrap()) as i32;
    value % n
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "localhost".to_string())
}

/// 补齐隐式字段后的生效 traffic pattern。
#[derive(Debug, Clone)]
pub struct EffectivePattern {
    pub seed: i32,
    pub unlock_all: bool,
    pub tcp_fragment_enable: bool,
    pub tcp_fragment_max_sleep_ms: i32,
    pub tcp_fragment_target: i32,
    pub tcp_fragment_min_len: i32,
    pub tcp_fragment_max_len: i32,
    pub tcp_fragment_max_fragments: i32,
    pub nonce_kind: i32,
    pub nonce_apply_to_all_udp: bool,
    pub nonce_min_len: i32,
    pub nonce_max_len: i32,
    pub nonce_custom_hex: Vec<Vec<u8>>,
    pub padding_max_middle: i32,
    pub padding_max_end: i32,
    pub low_entropy_mode: i32,
    pub low_entropy_mask_rotation: i32,
}

impl EffectivePattern {
    pub fn generate(raw: &TrafficPattern) -> Self {
        let seed = raw.seed.unwrap_or_else(|| {
            fixed_int(i32::MAX, &format!("{} {}", hostname(), MIERU_VERSION))
        });
        let unlock = raw.unlock_all;
        let hint = |name: &str| format!("{seed}:{name}");

        let tf = &raw.tcp_fragment;
        let tcp_fragment_enable = tf.enable.unwrap_or_else(|| {
            unlock && fixed_int(2, &hint("tcpFragment.enable")) == 1
        });
        let tcp_fragment_max_sleep_ms = tf.max_sleep_ms.unwrap_or_else(|| {
            if unlock {
                fixed_int(100, &hint("tcpFragment.maxSleepMs")) + 1
            } else {
                0
            }
        });
        let tcp_fragment_target = tf
            .target
            .unwrap_or_else(|| fixed_int(2, &hint("tcpFragment.target")));
        let tcp_fragment_min_len = tf.min_len.unwrap_or_else(|| {
            if unlock {
                let upper = match tf.max_len {
                    Some(max) if max > 0 => max.min(64),
                    _ => 64,
                };
                fixed_int(upper + 1, &hint("tcpFragment.minLen"))
            } else {
                0
            }
        });
        let tcp_fragment_max_len = tf.max_len.unwrap_or_else(|| {
            if unlock {
                let upper = (tcp_fragment_min_len * 2).max(64).min(1024);
                tcp_fragment_min_len
                    + fixed_int(upper - tcp_fragment_min_len + 1, &hint("tcpFragment.maxLen"))
            } else {
                0
            }
        });
        let tcp_fragment_max_fragments = tf.max_fragments.unwrap_or_else(|| {
            if unlock {
                let v = fixed_int(8, &hint("tcpFragment.maxFragments"));
                if v >= 1 {
                    v + 1
                } else {
                    0
                }
            } else {
                0
            }
        });

        let n = &raw.nonce;
        let nonce_kind = n.kind.unwrap_or_else(|| {
            if unlock {
                fixed_int(3, &hint("nonce.type"))
            } else {
                fixed_int(2, &hint("nonce.type")) + 1
            }
        });
        let nonce_apply_to_all_udp = n
            .apply_to_all_udp
            .unwrap_or_else(|| fixed_int(2, &hint("nonce.applyToAllUDPPacket")) == 1);
        let nonce_min_len = n.min_len.unwrap_or_else(|| {
            if unlock {
                fixed_int(13, &hint("nonce.minLen"))
            } else {
                fixed_int(7, &hint("nonce.minLen")) + 6
            }
        });
        let nonce_max_len = n.max_len.unwrap_or_else(|| {
            nonce_min_len + fixed_int(13 - nonce_min_len, &hint("nonce.maxLen"))
        });

        let padding_max_middle = raw.padding.max_middle.unwrap_or_else(|| {
            (fixed_int(256, &hint("padding.maxMiddlePaddingLen")) - 128).max(0)
        });
        let padding_max_end = raw.padding.max_end.unwrap_or_else(|| {
            if unlock {
                fixed_int(256, &hint("padding.maxEndPaddingLen"))
            } else {
                255
            }
        });

        let low_entropy_mode = raw.low_entropy.mode.unwrap_or_else(|| {
            if unlock {
                fixed_int(5, &hint("lowEntropy.mode"))
            } else {
                0
            }
        });
        let low_entropy_mask_rotation = raw.low_entropy.mask_rotation.unwrap_or_else(|| {
            let index = fixed_int(31, &hint("lowEntropy.maskRotation"));
            if index <= 15 {
                index
            } else {
                (index - 15) * 16
            }
        });

        Self {
            seed,
            unlock_all: unlock,
            tcp_fragment_enable,
            tcp_fragment_max_sleep_ms,
            tcp_fragment_target,
            tcp_fragment_min_len,
            tcp_fragment_max_len,
            tcp_fragment_max_fragments,
            nonce_kind,
            nonce_apply_to_all_udp,
            nonce_min_len,
            nonce_max_len,
            nonce_custom_hex: n
                .custom_hex
                .iter()
                .filter_map(|h| hex_decode(h))
                .collect(),
            padding_max_middle,
            padding_max_end,
            low_entropy_mode,
            low_entropy_mask_rotation,
        }
    }
}

// ---------------------------------------------------------------------------
// padding 生成
// ---------------------------------------------------------------------------

/// 官方缩放随机：`rand(0..=n) * sqrt(u^3)`，偏向小值。
fn scaled_intn(n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    let mut rng = rand::thread_rng();
    let base = (rng.next_u32() as usize) % (n + 1);
    let u = (rng.next_u32() as f64) / (u32::MAX as f64);
    ((base as f64) * (u * u * u).sqrt()) as usize
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::thread_rng().fill_bytes(&mut buf);
    buf
}

/// ASCII 风格 padding：随机字节中嵌入一段连续可打印字符。
fn ascii_padding(max_len: usize, min_consecutive: usize) -> Vec<u8> {
    if max_len == 0 {
        return Vec::new();
    }
    let min_consecutive = min_consecutive.min(max_len);
    let len = scaled_intn(max_len - min_consecutive) + min_consecutive;
    let mut buf = random_bytes(len);
    if len > 0 && min_consecutive > 0 {
        let run = min_consecutive.min(len);
        let begin = (rand::thread_rng().next_u32() as usize) % (len - run + 1);
        for b in &mut buf[begin..begin + run] {
            *b = 0x20 + (rand::thread_rng().next_u32() % 0x5f) as u8;
        }
    }
    buf
}

/// 熵分布 padding：把整体 1 比特比例拉向 0.325。
fn entropy_padding(max_len: usize, random_data_len: usize) -> Vec<u8> {
    if max_len == 0 {
        return Vec::new();
    }
    // 估算已有随机数据的 1 比特数（近似一半）。
    let existing_bits = random_data_len * 8;
    let existing_ones = existing_bits / 2;
    let target = 0.325f64;
    // 需要补充的 0 比特数：(ones) / (bits + x) = target。
    let need_bits = if existing_ones as f64 > target * existing_bits as f64 {
        ((existing_ones as f64 / target) - existing_bits as f64).ceil() as usize
    } else {
        0
    };
    let min_len = (need_bits / 8).min(max_len);
    let len = min_len + scaled_intn(max_len - min_len);
    let mut buf = vec![0u8; len];
    // 大部分比特为 0，少量翻转避免全零特征。
    for b in buf.iter_mut() {
        let mut v = 0u8;
        for bit in 0..8 {
            if rand::thread_rng().next_u32() % 16 == 0 {
                v |= 1 << bit;
            }
        }
        *b = v;
    }
    buf
}

/// 会话段尾 padding（推荐策略：按 username 哈希选 ASCII 或熵分布）。
fn recommended_padding(max_len: usize, random_data_len: usize, username: &str) -> Vec<u8> {
    if max_len == 0 {
        return Vec::new();
    }
    let strategy = fixed_int(2, &format!("{username} {MIERU_VERSION}"));
    if strategy == 0 {
        let min_consecutive = 24 + fixed_int(17, &format!("{} {}", hostname(), MIERU_VERSION)) as usize;
        ascii_padding(max_len, min_consecutive)
    } else {
        entropy_padding(max_len, random_data_len)
    }
}

// ---------------------------------------------------------------------------
// low entropy 编解码
// ---------------------------------------------------------------------------

fn pdep(src: u64, mask: u64) -> u64 {
    let mut out = 0u64;
    let mut bit = 0;
    for i in 0..64 {
        if mask & (1u64 << i) != 0 {
            if src & (1u64 << bit) != 0 {
                out |= 1u64 << i;
            }
            bit += 1;
        }
    }
    out
}

fn pext(src: u64, mask: u64) -> u64 {
    let mut out = 0u64;
    let mut bit = 0;
    for i in 0..64 {
        if mask & (1u64 << i) != 0 {
            if src & (1u64 << i) != 0 {
                out |= 1u64 << bit;
            }
            bit += 1;
        }
    }
    out
}

/// low entropy 模式 -> (每 8 字节块源字节数, 半掩码 1 比特数)。
pub fn low_entropy_params(mode: i32) -> Option<(usize, u32)> {
    match mode {
        1 => Some((4, 16)),
        2 => Some((5, 20)),
        3 => Some((6, 24)),
        4 => Some((7, 28)),
        _ => None,
    }
}

fn rotate_mask(mask: u64, rotation: i32, chunk_index: usize) -> u64 {
    if rotation == 0 || chunk_index == 0 {
        return mask;
    }
    if rotation <= 15 {
        mask.rotate_right((rotation as u32 * chunk_index as u32) % 64)
    } else {
        mask.rotate_left(((rotation as u32) * chunk_index as u32) % 64)
    }
}

fn random_half_mask(ones: u32) -> u32 {
    let mut positions: Vec<u32> = (0..32).collect();
    // Fisher-Yates 洗牌取前 ones 个位置。
    for i in (1..positions.len()).rev() {
        let j = (rand::thread_rng().next_u32() as usize) % (i + 1);
        positions.swap(i, j);
    }
    let mut mask = 0u32;
    for pos in positions.iter().take(ones as usize) {
        mask |= 1u32 << pos;
    }
    mask
}

fn low_entropy_padding_bit() -> u64 {
    fixed_int(2, &format!("{} {}", hostname(), MIERU_VERSION)) as u64
}

/// 把密文体（不含 tag）低熵编码；返回 (编码字节, 半掩码)。
pub fn low_entropy_encode(
    body: &[u8],
    mode: i32,
    rotation: i32,
) -> Option<(Vec<u8>, u32)> {
    let (chunk_src, ones) = low_entropy_params(mode)?;
    let half_mask = random_half_mask(ones);
    let mask64 = ((half_mask as u64) << 32) | half_mask as u64;
    let padding_bit = low_entropy_padding_bit();
    let mut out = Vec::with_capacity(body.len().div_ceil(chunk_src) * 8);
    for (index, chunk) in body.chunks(chunk_src).enumerate() {
        // 源字节按大端整数放在低位（chunk.len()*8 位）。
        let mut src_value = 0u64;
        for b in chunk {
            src_value = (src_value << 8) | *b as u64;
        }
        let mask = rotate_mask(mask64, rotation, index);
        let data_mask = pdep((1u64 << (chunk.len() * 8)) - 1, mask);
        let mut encoded = pdep(src_value, mask);
        if padding_bit == 1 {
            encoded |= !data_mask;
        }
        out.extend(encoded.to_be_bytes());
    }
    Some((out, half_mask))
}

/// 低熵解码；校验掩码 popcount 与长度。
pub fn low_entropy_decode(
    encoded: &[u8],
    extracted_len: usize,
    mode: i32,
    rotation: i32,
    half_mask: u32,
) -> Option<Vec<u8>> {
    let (chunk_src, ones) = low_entropy_params(mode)?;
    if half_mask.count_ones() != ones {
        return None;
    }
    if encoded.len() != extracted_len.div_ceil(chunk_src) * 8 {
        return None;
    }
    let mask64 = ((half_mask as u64) << 32) | half_mask as u64;
    let mut out = Vec::with_capacity(extracted_len);
    for (index, chunk) in encoded.chunks(8).enumerate() {
        let value = u64::from_be_bytes(chunk.try_into().ok()?);
        let mask = rotate_mask(mask64, rotation, index);
        let extracted = pext(value, mask);
        let remaining = extracted_len - out.len();
        let take = remaining.min(chunk_src);
        let bytes = extracted.to_be_bytes();
        out.extend_from_slice(&bytes[8 - take..]);
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// 密钥与 metadata
// ---------------------------------------------------------------------------

/// PBKDF2-HMAC-SHA256（单块 32 字节输出足够）。
fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(password).expect("hmac key");
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u = mac.finalize().into_bytes();
    let mut out = u;
    for _ in 1..iterations {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(password).expect("hmac key");
        mac.update(&u);
        u = mac.finalize().into_bytes();
        for i in 0..32 {
            out[i] ^= u[i];
        }
    }
    out.into()
}

/// 当前时间按 2 分钟取整后的 Unix 秒。
fn rounded_epoch_secs() -> u64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    ((now + 60) / 120) * 120
}

pub fn derive_key(username: &str, password: &str, rounded_secs: u64) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(password.as_bytes());
    hasher.update([0]);
    hasher.update(username.as_bytes());
    let hashed_password = hasher.finalize();
    let time_salt = Sha256::digest(rounded_secs.to_be_bytes());
    pbkdf2_sha256(&hashed_password, &time_salt, 64)
}

fn now_minutes() -> u32 {
    (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        / 60) as u32
}

#[derive(Debug, Clone, Default)]
pub struct Metadata {
    pub protocol: u8,
    pub low_entropy_mode: u8,
    pub timestamp: u32,
    pub session_id: u32,
    pub seq: u32,
    pub status: u8,
    pub un_ack_seq: u32,
    pub window: u16,
    pub fragment: u8,
    pub prefix_len: u8,
    pub payload_len: u16,
    pub suffix_len: u8,
    pub half_mask: u32,
    pub extracted_len: u16,
    pub mask_rotation: u8,
}

impl Metadata {
    pub fn is_session(&self) -> bool {
        matches!(
            self.protocol,
            PROTO_OPEN_SESSION_REQUEST
                | PROTO_OPEN_SESSION_RESPONSE
                | PROTO_CLOSE_SESSION_REQUEST
                | PROTO_CLOSE_SESSION_RESPONSE
                | 0
                | 1
        )
    }

    pub fn encode(&self) -> [u8; METADATA_LEN] {
        let mut buf = [0u8; METADATA_LEN];
        buf[0] = self.protocol;
        buf[2..6].copy_from_slice(&self.timestamp.to_be_bytes());
        buf[6..10].copy_from_slice(&self.session_id.to_be_bytes());
        buf[10..14].copy_from_slice(&self.seq.to_be_bytes());
        if self.is_session() {
            buf[14] = self.status;
            buf[15..17].copy_from_slice(&self.payload_len.to_be_bytes());
            buf[17] = self.suffix_len;
        } else {
            buf[1] = self.low_entropy_mode;
            buf[14..18].copy_from_slice(&self.un_ack_seq.to_be_bytes());
            buf[18..20].copy_from_slice(&self.window.to_be_bytes());
            buf[20] = self.fragment;
            buf[21] = self.prefix_len;
            buf[22..24].copy_from_slice(&self.payload_len.to_be_bytes());
            buf[24] = self.suffix_len;
            buf[25..29].copy_from_slice(&self.half_mask.to_be_bytes());
            buf[29..31].copy_from_slice(&self.extracted_len.to_be_bytes());
            buf[31] = self.mask_rotation;
        }
        buf
    }

    pub fn decode(buf: &[u8; METADATA_LEN]) -> Self {
        let mut meta = Metadata {
            protocol: buf[0],
            timestamp: u32::from_be_bytes(buf[2..6].try_into().unwrap()),
            session_id: u32::from_be_bytes(buf[6..10].try_into().unwrap()),
            seq: u32::from_be_bytes(buf[10..14].try_into().unwrap()),
            ..Default::default()
        };
        if meta.is_session() {
            meta.status = buf[14];
            meta.payload_len = u16::from_be_bytes(buf[15..17].try_into().unwrap());
            meta.suffix_len = buf[17];
        } else {
            meta.low_entropy_mode = buf[1];
            meta.un_ack_seq = u32::from_be_bytes(buf[14..18].try_into().unwrap());
            meta.window = u16::from_be_bytes(buf[18..20].try_into().unwrap());
            meta.fragment = buf[20];
            meta.prefix_len = buf[21];
            meta.payload_len = u16::from_be_bytes(buf[22..24].try_into().unwrap());
            meta.suffix_len = buf[24];
            meta.half_mask = u32::from_be_bytes(buf[25..29].try_into().unwrap());
            meta.extracted_len = u16::from_be_bytes(buf[29..31].try_into().unwrap());
            meta.mask_rotation = buf[31];
        }
        meta
    }
}

const COMMON64: &[u8; 64] =
    b"WKYu29q87rl6ifoVgGGyiAN7JwYx8sgTSAebhHsySEeTfZKzWDOzhX6D1xneQlx0";

/// 生成带用户提示与 nonce pattern 的随机 nonce。
fn make_nonce(username: &str, pattern: &EffectivePattern, apply_pattern: bool) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce);
    if apply_pattern {
        match pattern.nonce_kind {
            1 | 2 => {
                let min_len = pattern.nonce_min_len.clamp(0, 12) as usize;
                let max_len = (pattern.nonce_max_len.clamp(0, 12) as usize).max(min_len);
                let rewrite_len = if max_len > min_len {
                    min_len + (rand::thread_rng().next_u32() as usize) % (max_len - min_len + 1)
                } else {
                    min_len
                };
                for b in nonce.iter_mut().take(rewrite_len) {
                    if pattern.nonce_kind == 1 {
                        *b = 0x20 + (*b % 0x5f);
                    } else {
                        *b = COMMON64[(*b & 0x3f) as usize];
                    }
                }
            }
            3 => {
                if !pattern.nonce_custom_hex.is_empty() {
                    let idx = (rand::thread_rng().next_u32() as usize)
                        % pattern.nonce_custom_hex.len();
                    let prefix = &pattern.nonce_custom_hex[idx];
                    let n = prefix.len().min(NONCE_LEN - 4);
                    nonce[..n].copy_from_slice(&prefix[..n]);
                }
            }
            _ => {}
        }
    }
    // 用户提示覆盖末 4 字节。
    let mut hasher = Sha256::new();
    hasher.update(username.as_bytes());
    hasher.update(&nonce[..16]);
    let hint = hasher.finalize();
    nonce[NONCE_LEN - 4..].copy_from_slice(&hint[..4]);
    nonce
}

fn increment_nonce(nonce: &mut [u8; NONCE_LEN]) {
    for i in (0..NONCE_LEN).rev() {
        nonce[i] = nonce[i].wrapping_add(1);
        if nonce[i] != 0 {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// underlay 与会话
// ---------------------------------------------------------------------------

enum UnderlayKind {
    Tcp {
        writer: tokio::sync::Mutex<Box<dyn AsyncWrite + Send + Unpin>>,
    },
    Udp {
        socket: Arc<UdpSocket>,
        server_addr: SocketAddr,
    },
}

struct SegmentJob {
    meta: Metadata,
    payload: Vec<u8>,
    done: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
    session: Option<Weak<SessionInner>>,
}

struct Underlay {
    kind: UnderlayKind,
    segment_tx: tokio::sync::mpsc::UnboundedSender<SegmentJob>,
    last_write_error: Arc<Mutex<Option<String>>>,
    transport: Transport,
    key: [u8; 32],
    username: String,
    pattern: Arc<EffectivePattern>,
    /// TCP 隐式发送 nonce（None 表示尚未发送首段）。
    send_nonce: Mutex<Option<[u8; NONCE_LEN]>>,
    nonce_pattern_applied: AtomicBool,
    first_write_done: AtomicBool,
    sessions: Mutex<HashMap<u32, Arc<SessionInner>>>,
    closed: AtomicBool,
    traffic: AtomicU64,
    last_active: Mutex<Instant>,
}

struct SentSegment {
    meta: Metadata,
    payload: Vec<u8>,
    sent_at: Instant,
    tx_count: u32,
}

struct SessionState {
    next_send_seq: u32,
    next_recv_seq: u32,
    recv_buf: HashMap<u32, Vec<u8>>,
    read_queue: VecDeque<Vec<u8>>,
    read_offset: usize,
    unacked: HashMap<u32, SentSegment>,
    remote_window: u16,
    established: bool,
    peer_closed: bool,
    local_closed: bool,
    close_request_sent: bool,
    error: Option<String>,
    last_tx: Instant,
    rto: Duration,
}

struct SessionInner {
    id: u32,
    pending_writes: std::sync::atomic::AtomicU64,
    state: Mutex<SessionState>,
    read_notify: Arc<Notify>,
    write_notify: Arc<Notify>,
    underlay: Weak<Underlay>,
}

impl SessionInner {
    fn recv_window(state: &SessionState) -> u16 {
        let used = state.recv_buf.len() + state.read_queue.len();
        4096usize.saturating_sub(used).min(4096) as u16
    }

    fn fail(&self, message: String) {
        if let Ok(mut state) = self.state.lock() {
            if state.error.is_none() {
                state.error = Some(message);
            }
            state.peer_closed = true;
        }
        self.read_notify.notify_waiters();
        self.write_notify.notify_waiters();
    }
}

impl Underlay {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Relaxed)
    }

    fn session_count(&self) -> usize {
        self.sessions.lock().map(|m| m.len()).unwrap_or(0)
    }

    fn touch(&self) {
        if let Ok(mut t) = self.last_active.lock() {
            *t = Instant::now();
        }
    }

    /// 编码一段（metadata + payload + padding），处理 nonce 规则。
    fn encode_segment(&self, meta: &Metadata, payload: &[u8]) -> Vec<u8> {
        let cipher = XChaCha20Poly1305::new((&self.key).into());
        let mut meta = meta.clone();
        meta.timestamp = now_minutes();

        // low entropy 仅用于 data 段且有 payload。
        let use_low_entropy = meta.protocol == PROTO_DATA_C2S
            && !payload.is_empty()
            && low_entropy_params(self.pattern.low_entropy_mode).is_some();

        // padding 长度（packet 传输受 MTU 约束）。
        let overhead = match self.transport {
            Transport::Tcp => STREAM_OVERHEAD,
            Transport::Udp => PACKET_OVERHEAD,
        };
        let payload_wire_len = if use_low_entropy {
            let (chunk_src, _) = low_entropy_params(self.pattern.low_entropy_mode).unwrap();
            payload.len().div_ceil(chunk_src) * 8 + TAG_LEN
        } else if payload.is_empty() {
            0
        } else {
            payload.len() + TAG_LEN
        };
        let mtu_room = |existing: usize| -> usize {
            match self.transport {
                Transport::Tcp => 255,
                Transport::Udp => UDP_MTU
                    .saturating_sub(overhead + payload_wire_len + existing)
                    .min(255),
            }
        };
        let (prefix, suffix) = if meta.is_session() {
            let max_end = (self.pattern.padding_max_end.max(0) as usize).min(mtu_room(0));
            let random_len = overhead + payload.len();
            (
                Vec::new(),
                recommended_padding(max_end, random_len, &self.username),
            )
        } else {
            let max_middle = (self.pattern.padding_max_middle.max(0) as usize).min(mtu_room(0));
            let prefix = ascii_padding(max_middle, 0);
            let max_end =
                (self.pattern.padding_max_end.max(0) as usize).min(mtu_room(prefix.len()));
            let suffix = ascii_padding(max_end, 0);
            (prefix, suffix)
        };
        meta.prefix_len = prefix.len() as u8;
        meta.suffix_len = suffix.len() as u8;

        // 先加密 payload 拿到密文（low entropy 需改 metadata）。
        // nonce 分配：TCP 首段生成并随包发送，之后递增；UDP 每包新 nonce 共用。
        let (nonce, nonce_prefix): ([u8; NONCE_LEN], Option<[u8; NONCE_LEN]>) = match self.transport
        {
            Transport::Tcp => {
                let mut guard = self.send_nonce.lock().expect("nonce mutex");
                match guard.as_mut() {
                    None => {
                        let apply = !self.nonce_pattern_applied.swap(true, Ordering::Relaxed);
                        let nonce = make_nonce(&self.username, &self.pattern, apply);
                        *guard = Some(nonce);
                        (nonce, Some(nonce))
                    }
                    Some(current) => {
                        increment_nonce(current);
                        (*current, None)
                    }
                }
            }
            Transport::Udp => {
                let apply = self.pattern.nonce_apply_to_all_udp
                    || !self.nonce_pattern_applied.swap(true, Ordering::Relaxed);
                let nonce = make_nonce(&self.username, &self.pattern, apply);
                (nonce, Some(nonce))
            }
        };

        // payload 加密 nonce：TCP 为 metadata nonce 的下一个；UDP 共用。
        let payload_nonce = match self.transport {
            Transport::Tcp => {
                let mut n = nonce;
                increment_nonce(&mut n);
                // 预留：下一次 metadata 从 payload nonce 之后开始。
                if !payload.is_empty() {
                    if let Ok(mut guard) = self.send_nonce.lock() {
                        *guard = Some(n);
                    }
                }
                n
            }
            Transport::Udp => nonce,
        };

        let payload_cipher: Vec<u8> = if payload.is_empty() {
            meta.payload_len = 0;
            Vec::new()
        } else if use_low_entropy {
            let sealed = cipher
                .encrypt(XNonce::from_slice(&payload_nonce), payload)
                .expect("xchacha encrypt");
            let (body, tag) = sealed.split_at(sealed.len() - TAG_LEN);
            let (encoded, half_mask) = low_entropy_encode(
                body,
                self.pattern.low_entropy_mode,
                self.pattern.low_entropy_mask_rotation,
            )
            .expect("low entropy encode");
            meta.protocol = PROTO_DATA_C2S_LOW_ENTROPY;
            meta.low_entropy_mode = self.pattern.low_entropy_mode as u8;
            meta.half_mask = half_mask;
            meta.extracted_len = body.len() as u16;
            meta.mask_rotation = self.pattern.low_entropy_mask_rotation as u8;
            meta.payload_len = encoded.len() as u16;
            let mut out = encoded;
            out.extend_from_slice(tag);
            out
        } else {
            meta.payload_len = payload.len() as u16;
            cipher
                .encrypt(XNonce::from_slice(&payload_nonce), payload)
                .expect("xchacha encrypt")
        };

        let meta_cipher = cipher
            .encrypt(XNonce::from_slice(&nonce), meta.encode().as_slice())
            .expect("xchacha encrypt metadata");

        let mut out = Vec::with_capacity(
            NONCE_LEN + meta_cipher.len() + prefix.len() + payload_cipher.len() + suffix.len(),
        );
        if let Some(prefix_nonce) = nonce_prefix {
            out.extend_from_slice(&prefix_nonce);
        }
        out.extend_from_slice(&meta_cipher);
        out.extend_from_slice(&prefix);
        out.extend_from_slice(&payload_cipher);
        out.extend_from_slice(&suffix);
        self.traffic.fetch_add(out.len() as u64, Ordering::Relaxed);
        out
    }

    /// 入队一段由 underlay 写任务按序编码写出（保证 TCP 隐式 nonce 顺序）。
    fn enqueue_segment(
        &self,
        meta: &Metadata,
        payload: &[u8],
        session: Option<Weak<SessionInner>>,
        done: Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
    ) -> anyhow::Result<()> {
        if self.is_closed() {
            anyhow::bail!("mieru underlay closed");
        }
        self.segment_tx
            .send(SegmentJob {
                meta: meta.clone(),
                payload: payload.to_vec(),
                done,
                session,
            })
            .map_err(|_| anyhow::anyhow!("mieru underlay writer stopped"))?;
        Ok(())
    }

    async fn write_segment(&self, meta: &Metadata, payload: &[u8]) -> anyhow::Result<()> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.enqueue_segment(meta, payload, None, Some(tx))?;
        match rx.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(anyhow::anyhow!(e)),
            Err(_) => Err(anyhow::anyhow!("mieru underlay writer stopped")),
        }
    }

    /// 写任务实际执行的编码+写出。
    async fn write_segment_direct(&self, meta: &Metadata, payload: &[u8]) -> anyhow::Result<()> {
        if self.is_closed() {
            anyhow::bail!("mieru underlay closed");
        }
        self.touch();
        match &self.kind {
            UnderlayKind::Tcp { writer } => {
                // 隐式 nonce 要求编码顺序与写出顺序一致，必须同锁。
                let mut writer = writer.lock().await;
                let bytes = self.encode_segment(meta, payload);
                let fragment = self.pattern.tcp_fragment_enable
                    && (self.pattern.tcp_fragment_target == 0
                        || !self.first_write_done.load(Ordering::Relaxed));
                self.first_write_done.store(true, Ordering::Relaxed);
                if fragment && bytes.len() > 1 {
                    self.write_fragmented(&mut *writer, &bytes).await?;
                } else {
                    writer.write_all(&bytes).await?;
                }
                writer.flush().await?;
            }
            UnderlayKind::Udp { socket, server_addr } => {
                let bytes = self.encode_segment(meta, payload);
                socket.send_to(&bytes, *server_addr).await?;
            }
        }
        Ok(())
    }

    async fn write_fragmented(
        &self,
        writer: &mut (dyn AsyncWrite + Send + Unpin),
        bytes: &[u8],
    ) -> anyhow::Result<()> {
        let total = bytes.len();
        let max_fragments = match self.pattern.tcp_fragment_max_fragments {
            v if v <= 0 || v > 16 => 16usize,
            1 => {
                writer.write_all(bytes).await?;
                return Ok(());
            }
            v => v as usize,
        };
        let auto_min = (total as f64).sqrt() as usize + 1;
        let cfg_min = self.pattern.tcp_fragment_min_len.max(0) as usize;
        let cfg_max = self.pattern.tcp_fragment_max_len.max(0) as usize;
        let (min_len, max_len) = match (cfg_min, cfg_max) {
            (0, 0) => (auto_min, (total / 2).max(auto_min)),
            (0, max) => (auto_min.min((max / 2).max(1)), max),
            (min, 0) => (min, (total / 2).max(min)),
            (min, max) => (min, max.max(min)),
        };
        let max_sleep = self.pattern.tcp_fragment_max_sleep_ms.max(0) as u64;
        let mut offset = 0usize;
        let mut fragments = 0usize;
        while offset < total {
            let remaining = total - offset;
            let take = if fragments + 1 >= max_fragments || remaining <= max_len {
                remaining
            } else {
                let span = max_len.saturating_sub(min_len);
                let mut len = min_len
                    + if span > 0 {
                        (rand::thread_rng().next_u32() as usize) % (span + 1)
                    } else {
                        0
                    };
                len = len.min(remaining.saturating_sub(1)).max(1);
                len
            };
            writer.write_all(&bytes[offset..offset + take]).await?;
            writer.flush().await?;
            offset += take;
            fragments += 1;
            if offset < total && max_sleep > 0 {
                let sleep = 1 + (rand::thread_rng().next_u32() as u64) % max_sleep;
                tokio::time::sleep(Duration::from_millis(sleep)).await;
            }
        }
        Ok(())
    }

    /// 解密一段的 payload（处理 low entropy）。
    fn decrypt_payload(
        &self,
        meta: &Metadata,
        payload_cipher: &[u8],
        payload_nonce: &[u8; NONCE_LEN],
    ) -> Option<Vec<u8>> {
        if meta.payload_len == 0 {
            return Some(Vec::new());
        }
        let cipher = XChaCha20Poly1305::new((&self.key).into());
        if meta.protocol == PROTO_DATA_S2C_LOW_ENTROPY
            || meta.protocol == PROTO_DATA_C2S_LOW_ENTROPY
        {
            if payload_cipher.len() != meta.payload_len as usize + TAG_LEN {
                return None;
            }
            let (encoded, tag) = payload_cipher.split_at(meta.payload_len as usize);
            let body = low_entropy_decode(
                encoded,
                meta.extracted_len as usize,
                meta.low_entropy_mode as i32,
                meta.mask_rotation as i32,
                meta.half_mask,
            )?;
            let mut sealed = body;
            sealed.extend_from_slice(tag);
            cipher
                .decrypt(XNonce::from_slice(payload_nonce), sealed.as_slice())
                .ok()
        } else {
            cipher
                .decrypt(XNonce::from_slice(payload_nonce), payload_cipher)
                .ok()
        }
    }

    /// 把收到的段分发到会话。
    fn dispatch(&self, meta: Metadata, payload: Vec<u8>) {
        self.touch();
        self.traffic
            .fetch_add((payload.len() + STREAM_OVERHEAD) as u64, Ordering::Relaxed);
        let session = self
            .sessions
            .lock()
            .ok()
            .and_then(|map| map.get(&meta.session_id).cloned());
        let Some(session) = session else {
            return;
        };
        match meta.protocol {
            PROTO_OPEN_SESSION_RESPONSE => {
                if meta.status != 0 {
                    session.fail(format!(
                        "mieru open session rejected (status {})",
                        meta.status
                    ));
                    return;
                }
                let mut ack_needed = false;
                if let Ok(mut state) = session.state.lock() {
                    state.established = true;
                    state.remote_window = meta.window.max(16);
                    if meta.seq == state.next_recv_seq {
                        state.next_recv_seq += 1;
                        if !payload.is_empty() {
                            state.read_queue.push_back(payload);
                        }
                        // 排空乱序缓冲中连续的段。
                        while let Some(data) = {
                            let seq = state.next_recv_seq;
                            state.recv_buf.remove(&seq)
                        } {
                            state.next_recv_seq += 1;
                            if !data.is_empty() {
                                state.read_queue.push_back(data);
                            }
                        }
                    }
                    ack_needed = self.transport == Transport::Udp;
                }
                session.read_notify.notify_waiters();
                session.write_notify.notify_waiters();
                if ack_needed {
                    self.spawn_ack(&session);
                }
            }
            PROTO_DATA_S2C | PROTO_DATA_S2C_LOW_ENTROPY => {
                let mut ack_needed = false;
                if let Ok(mut state) = session.state.lock() {
                    state.remote_window = meta.window.max(16);
                    // 累计 ACK：清掉已确认的发送段。
                    state.unacked.retain(|seq, _| *seq >= meta.un_ack_seq);
                    if meta.seq >= state.next_recv_seq {
                        if meta.seq == state.next_recv_seq {
                            state.next_recv_seq += 1;
                            if !payload.is_empty() {
                                state.read_queue.push_back(payload);
                            }
                            while let Some(data) = {
                            let seq = state.next_recv_seq;
                            state.recv_buf.remove(&seq)
                        } {
                                state.next_recv_seq += 1;
                                if !data.is_empty() {
                                    state.read_queue.push_back(data);
                                }
                            }
                        } else {
                            state.recv_buf.entry(meta.seq).or_insert(payload);
                        }
                    }
                    ack_needed = self.transport == Transport::Udp;
                }
                session.read_notify.notify_waiters();
                session.write_notify.notify_waiters();
                if ack_needed {
                    self.spawn_ack(&session);
                }
            }
            PROTO_ACK_S2C => {
                if let Ok(mut state) = session.state.lock() {
                    state.remote_window = meta.window.max(16);
                    state.unacked.retain(|seq, _| *seq >= meta.un_ack_seq);
                }
                session.write_notify.notify_waiters();
            }
            PROTO_CLOSE_SESSION_REQUEST => {
                let (seq, un_ack, window) = {
                    let mut state = match session.state.lock() {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                    state.peer_closed = true;
                    (
                        state.next_send_seq,
                        state.next_recv_seq,
                        SessionInner::recv_window(&state),
                    )
                };
                session.read_notify.notify_waiters();
                session.write_notify.notify_waiters();
                // 回 closeSessionResponse（不占序号语义上用当前发送序号）。
                if let Some(underlay) = session.underlay.upgrade() {
                    tokio::spawn(async move {
                        let meta = Metadata {
                            protocol: PROTO_CLOSE_SESSION_RESPONSE,
                            session_id: session.id,
                            seq,
                            un_ack_seq: un_ack,
                            window,
                            ..Default::default()
                        };
                        let _ = underlay.write_segment(&meta, &[]).await;
                    });
                }
            }
            PROTO_CLOSE_SESSION_RESPONSE => {
                if let Ok(mut state) = session.state.lock() {
                    state.peer_closed = true;
                }
                session.read_notify.notify_waiters();
                session.write_notify.notify_waiters();
            }
            _ => {}
        }
    }

    fn spawn_ack(&self, session: &Arc<SessionInner>) {
        let Some(underlay) = session.underlay.upgrade() else {
            return;
        };
        let session = session.clone();
        tokio::spawn(async move {
            let meta = {
                let state = match session.state.lock() {
                    Ok(s) => s,
                    Err(_) => return,
                };
                Metadata {
                    protocol: PROTO_ACK_C2S,
                    session_id: session.id,
                    seq: state.next_send_seq.saturating_sub(1),
                    un_ack_seq: state.next_recv_seq,
                    window: SessionInner::recv_window(&state),
                    ..Default::default()
                }
            };
            let _ = underlay.write_segment(&meta, &[]).await;
        });
    }

    fn fail_all_sessions(&self, message: &str) {
        self.closed.store(true, Ordering::Relaxed);
        let sessions: Vec<Arc<SessionInner>> = self
            .sessions
            .lock()
            .map(|map| map.values().cloned().collect())
            .unwrap_or_default();
        for session in sessions {
            session.fail(message.to_string());
        }
    }
}

/// underlay 写任务：按入队顺序编码写出段。
fn spawn_writer_task(
    underlay: Weak<Underlay>,
    mut rx: tokio::sync::mpsc::UnboundedReceiver<SegmentJob>,
    last_write_error: Arc<Mutex<Option<String>>>,
) {
    tokio::spawn(async move {
        while let Some(job) = rx.recv().await {
            let Some(underlay) = underlay.upgrade() else {
                break;
            };
            let result = underlay
                .write_segment_direct(&job.meta, &job.payload)
                .await
                .map_err(|e| e.to_string());
            if let Err(e) = &result {
                if let Ok(mut slot) = last_write_error.lock() {
                    *slot = Some(e.clone());
                }
            }
            if let Some(session) = job.session.as_ref().and_then(|w| w.upgrade()) {
                session
                    .pending_writes
                    .fetch_sub(1, Ordering::Relaxed);
                session.write_notify.notify_waiters();
            }
            if let Some(done) = job.done {
                let _ = done.send(result);
            }
        }
    });
}

/// TCP underlay 读循环：隐式 nonce 逐段解密分发。
async fn tcp_reader_loop(
    underlay: Arc<Underlay>,
    mut reader: Box<dyn AsyncRead + Send + Unpin>,
) {
    let cipher = XChaCha20Poly1305::new((&underlay.key).into());
    let mut recv_nonce: Option<[u8; NONCE_LEN]> = None;
    loop {
        // 首段先读 nonce。
        let nonce = match recv_nonce {
            None => {
                let mut nonce = [0u8; NONCE_LEN];
                if reader.read_exact(&mut nonce).await.is_err() {
                    break;
                }
                recv_nonce = Some(nonce);
                nonce
            }
            Some(mut current) => {
                increment_nonce(&mut current);
                recv_nonce = Some(current);
                current
            }
        };
        let mut meta_cipher = vec![0u8; METADATA_LEN + TAG_LEN];
        if reader.read_exact(&mut meta_cipher).await.is_err() {
            break;
        }
        let meta_plain = match cipher.decrypt(XNonce::from_slice(&nonce), meta_cipher.as_slice())
        {
            Ok(p) => p,
            Err(_) => {
                tracing::debug!("mieru tcp metadata decrypt failed");
                break;
            }
        };
        let mut meta_arr = [0u8; METADATA_LEN];
        meta_arr.copy_from_slice(&meta_plain[..METADATA_LEN]);
        let meta = Metadata::decode(&meta_arr);
        // prefix padding
        if meta.prefix_len > 0 {
            let mut skip = vec![0u8; meta.prefix_len as usize];
            if reader.read_exact(&mut skip).await.is_err() {
                break;
            }
        }
        let payload = if meta.payload_len > 0 {
            let mut payload_nonce = nonce;
            increment_nonce(&mut payload_nonce);
            recv_nonce = Some(payload_nonce);
            let cipher_len = meta.payload_len as usize + TAG_LEN;
            let mut payload_cipher = vec![0u8; cipher_len];
            if reader.read_exact(&mut payload_cipher).await.is_err() {
                break;
            }
            match underlay.decrypt_payload(&meta, &payload_cipher, &payload_nonce) {
                Some(p) => p,
                None => {
                    tracing::debug!("mieru tcp payload decrypt failed");
                    break;
                }
            }
        } else {
            Vec::new()
        };
        if meta.suffix_len > 0 {
            let mut skip = vec![0u8; meta.suffix_len as usize];
            if reader.read_exact(&mut skip).await.is_err() {
                break;
            }
        }
        underlay.dispatch(meta, payload);
    }
    underlay.fail_all_sessions("mieru underlay closed");
}

/// UDP underlay 读循环：每包 nonce，metadata/payload 共用。
async fn udp_reader_loop(underlay: Arc<Underlay>, socket: Arc<UdpSocket>) {
    let cipher = XChaCha20Poly1305::new((&underlay.key).into());
    let mut buf = vec![0u8; 65535];
    loop {
        let (len, _addr) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                tracing::debug!("mieru udp recv failed: {e}");
                break;
            }
        };
        let packet = &buf[..len];
        if packet.len() < NONCE_LEN + METADATA_LEN + TAG_LEN {
            continue;
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&packet[..NONCE_LEN]);
        let meta_cipher = &packet[NONCE_LEN..NONCE_LEN + METADATA_LEN + TAG_LEN];
        let meta_plain = match cipher.decrypt(XNonce::from_slice(&nonce), meta_cipher) {
            Ok(p) => p,
            Err(_) => continue,
        };
        let mut meta_arr = [0u8; METADATA_LEN];
        meta_arr.copy_from_slice(&meta_plain[..METADATA_LEN]);
        let meta = Metadata::decode(&meta_arr);
        let mut offset = NONCE_LEN + METADATA_LEN + TAG_LEN + meta.prefix_len as usize;
        let payload = if meta.payload_len > 0 {
            let cipher_len = meta.payload_len as usize + TAG_LEN;
            if offset + cipher_len > packet.len() {
                continue;
            }
            let payload_cipher = &packet[offset..offset + cipher_len];
            offset += cipher_len;
            match underlay.decrypt_payload(&meta, payload_cipher, &nonce) {
                Some(p) => p,
                None => continue,
            }
        } else {
            Vec::new()
        };
        let _ = offset;
        underlay.dispatch(meta, payload);
    }
    underlay.fail_all_sessions("mieru udp underlay closed");
}

/// UDP 会话重传/心跳任务。
fn spawn_retransmit_task(session: Arc<SessionInner>) {
    tokio::spawn(async move {
        let mut heartbeat_counter = 0u32;
        loop {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let Some(underlay) = session.underlay.upgrade() else {
                break;
            };
            if underlay.is_closed() {
                break;
            }
            let (to_resend, done, need_heartbeat) = {
                let mut state = match session.state.lock() {
                    Ok(s) => s,
                    Err(_) => break,
                };
                if state.error.is_some() {
                    (Vec::new(), true, false)
                } else {
                    let now = Instant::now();
                    let mut resend = Vec::new();
                    let mut give_up = false;
                    let rto = state.rto;
                    for (seq, sent) in state.unacked.iter_mut() {
                        if now.duration_since(sent.sent_at) >= rto {
                            if sent.tx_count >= 20 {
                                give_up = true;
                                break;
                            }
                            sent.tx_count += 1;
                            sent.sent_at = now;
                            resend.push((*seq, sent.meta.clone(), sent.payload.clone()));
                        }
                    }
                    if give_up {
                        state.error = Some("mieru udp retransmit limit exceeded".to_string());
                        state.peer_closed = true;
                        (Vec::new(), true, false)
                    } else {
                        if !resend.is_empty() {
                            state.rto = (state.rto.mul_f64(1.5)).min(Duration::from_secs(5));
                        }
                        let done = state.local_closed
                            && state.peer_closed
                            && state.unacked.is_empty();
                        heartbeat_counter += 1;
                        let need_heartbeat = heartbeat_counter >= 25
                            && now.duration_since(state.last_tx) >= Duration::from_secs(5)
                            && !state.peer_closed;
                        if need_heartbeat {
                            heartbeat_counter = 0;
                        }
                        (resend, done, need_heartbeat)
                    }
                }
            };
            session.read_notify.notify_waiters();
            session.write_notify.notify_waiters();
            for (_seq, meta, payload) in to_resend {
                let _ = underlay.write_segment(&meta, &payload).await;
                if let Ok(mut state) = session.state.lock() {
                    state.last_tx = Instant::now();
                }
            }
            if need_heartbeat {
                underlay.spawn_ack(&session);
            }
            if done {
                break;
            }
        }
    });
}

fn pool() -> &'static Mutex<HashMap<String, Vec<Arc<Underlay>>>> {
    static POOL: OnceLock<Mutex<HashMap<String, Vec<Arc<Underlay>>>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(HashMap::new()))
}

fn make_underlay(
    kind: UnderlayKind,
    transport: Transport,
    key: [u8; 32],
    username: String,
    pattern: Arc<EffectivePattern>,
) -> Arc<Underlay> {
    let (segment_tx, segment_rx) = tokio::sync::mpsc::unbounded_channel::<SegmentJob>();
    let last_write_error = Arc::new(Mutex::new(None));
    let underlay = Arc::new(Underlay {
        kind,
        segment_tx,
        last_write_error: last_write_error.clone(),
        transport,
        key,
        username,
        pattern,
        send_nonce: Mutex::new(None),
        nonce_pattern_applied: AtomicBool::new(false),
        first_write_done: AtomicBool::new(false),
        sessions: Mutex::new(HashMap::new()),
        closed: AtomicBool::new(false),
        traffic: AtomicU64::new(0),
        last_active: Mutex::new(Instant::now()),
    });
    spawn_writer_task(Arc::downgrade(&underlay), segment_rx, last_write_error);
    underlay
}

async fn create_underlay(node: &MieruNode) -> anyhow::Result<Arc<Underlay>> {
    let port = node.pick_port()?;
    let pattern = node.pattern()?;
    let key = derive_key(&node.username, &node.password, rounded_epoch_secs());
    match node.transport {
        Transport::Tcp => {
            let server_ip = crate::config::resolve_host(&node.server).await?;
            let stream = tokio::net::TcpStream::connect(SocketAddr::new(server_ip, port)).await?;
            let (reader, writer) = tokio::io::split(stream);
            let underlay = make_underlay(
                UnderlayKind::Tcp {
                    writer: tokio::sync::Mutex::new(Box::new(writer)),
                },
                Transport::Tcp,
                key,
                node.username.clone(),
                pattern,
            );
            tokio::spawn(tcp_reader_loop(underlay.clone(), Box::new(reader)));
            Ok(underlay)
        }
        Transport::Udp => {
            let server_ip = crate::config::resolve_host(&node.server).await?;
            let server_addr = SocketAddr::new(server_ip, port);
            let socket = Arc::new(crate::net::bind_udp_for(server_addr).await?);
            let underlay = make_underlay(
                UnderlayKind::Udp {
                    socket: socket.clone(),
                    server_addr,
                },
                Transport::Udp,
                key,
                node.username.clone(),
                pattern,
            );
            tokio::spawn(udp_reader_loop(underlay.clone(), socket));
            Ok(underlay)
        }
    }
}

async fn pick_underlay(node: &MieruNode) -> anyhow::Result<Arc<Underlay>> {
    let factor = node.multiplex_factor();
    let key = node.cache_key();
    if factor > 0 {
        let candidate = {
            let mut map = pool().lock().expect("mieru pool mutex");
            let list = map.entry(key.clone()).or_default();
            // 清理已关闭与闲置过久的空 underlay。
            list.retain(|u| {
                !u.is_closed()
                    && !(u.session_count() == 0
                        && u.last_active
                            .lock()
                            .map(|t| t.elapsed() > Duration::from_secs(60))
                            .unwrap_or(false))
            });
            let active: Vec<Arc<Underlay>> = list
                .iter()
                .filter(|u| {
                    let limit = 512u64 * 1024 * 1024 * (1u64 << factor.min(3));
                    u.traffic.load(Ordering::Relaxed) < limit
                })
                .cloned()
                .collect();
            if active.is_empty() {
                None
            } else {
                // 概率复用：len*factor / (len*factor + 1)。
                let weight = active.len() as u32 * factor;
                let roll = rand::thread_rng().next_u32() % (weight + 1);
                if roll < weight {
                    Some(active[(rand::thread_rng().next_u32() as usize) % active.len()].clone())
                } else {
                    None
                }
            }
        };
        if let Some(underlay) = candidate {
            return Ok(underlay);
        }
    }
    let underlay = create_underlay(node).await?;
    if factor > 0 {
        if let Ok(mut map) = pool().lock() {
            map.entry(key).or_default().push(underlay.clone());
        }
    }
    Ok(underlay)
}

/// 在 underlay 上打开会话，open payload 为首段会话流字节（可空）。
async fn open_session(
    underlay: &Arc<Underlay>,
    open_payload: &[u8],
) -> anyhow::Result<Arc<SessionInner>> {
    let session_id = loop {
        let id = rand::thread_rng().next_u32();
        let exists = underlay
            .sessions
            .lock()
            .map(|map| map.contains_key(&id))
            .unwrap_or(false);
        if !exists && id != 0 {
            break id;
        }
    };
    let session = Arc::new(SessionInner {
        id: session_id,
        pending_writes: std::sync::atomic::AtomicU64::new(0),
        state: Mutex::new(SessionState {
            next_send_seq: 1,
            next_recv_seq: 0,
            recv_buf: HashMap::new(),
            read_queue: VecDeque::new(),
            read_offset: 0,
            unacked: HashMap::new(),
            remote_window: 16,
            established: false,
            peer_closed: false,
            local_closed: false,
            close_request_sent: false,
            error: None,
            last_tx: Instant::now(),
            rto: Duration::from_millis(800),
        }),
        read_notify: Arc::new(Notify::new()),
        write_notify: Arc::new(Notify::new()),
        underlay: Arc::downgrade(underlay),
    });
    if let Ok(mut map) = underlay.sessions.lock() {
        map.insert(session_id, session.clone());
    }
    let meta = Metadata {
        protocol: PROTO_OPEN_SESSION_REQUEST,
        session_id,
        seq: 0,
        window: 4096,
        ..Default::default()
    };
    if underlay.transport == Transport::Udp {
        if let Ok(mut state) = session.state.lock() {
            state.unacked.insert(
                0,
                SentSegment {
                    meta: meta.clone(),
                    payload: open_payload.to_vec(),
                    sent_at: Instant::now(),
                    tx_count: 1,
                },
            );
        }
        spawn_retransmit_task(session.clone());
    }
    if let Err(e) = underlay.write_segment(&meta, open_payload).await {
        if let Ok(mut map) = underlay.sessions.lock() {
            map.remove(&session_id);
        }
        return Err(e);
    }
    // 等待 openSessionResponse。
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    loop {
        {
            let state = session.state.lock().expect("session mutex");
            if state.established {
                break;
            }
            if let Some(err) = &state.error {
                let err = err.clone();
                drop(state);
                if let Ok(mut map) = underlay.sessions.lock() {
                    map.remove(&session_id);
                }
                anyhow::bail!("{err}");
            }
        }
        if Instant::now() > deadline {
            if let Ok(mut map) = underlay.sessions.lock() {
                map.remove(&session_id);
            }
            anyhow::bail!("mieru open session timed out");
        }
        let notified = session.read_notify.clone().notified_owned();
        tokio::pin!(notified);
        let _ = tokio::time::timeout(Duration::from_millis(500), &mut notified).await;
    }
    Ok(session)
}

// ---------------------------------------------------------------------------
// 会话流
// ---------------------------------------------------------------------------

pub struct MieruStream {
    session: Arc<SessionInner>,
    underlay: Arc<Underlay>,
    read_wait: Option<Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
    write_wait: Option<Pin<Box<dyn std::future::Future<Output = ()> + Send>>>,
    /// 待发送数据（poll_write 缓冲，poll_flush 实际写段）。
    write_buf: VecDeque<u8>,
    write_error: Option<String>,
}

impl MieruStream {
    fn new(session: Arc<SessionInner>, underlay: Arc<Underlay>) -> Self {
        Self {
            session,
            underlay,
            read_wait: None,
            write_wait: None,
            write_buf: VecDeque::new(),
            write_error: None,
        }
    }

    fn max_fragment(&self) -> usize {
        match self.underlay.transport {
            Transport::Tcp => MAX_PDU_STREAM,
            Transport::Udp => {
                let overhead = PACKET_OVERHEAD
                    + self.underlay.pattern.padding_max_middle.max(0) as usize
                    + self.underlay.pattern.padding_max_end.max(0) as usize;
                let mut max = UDP_MTU.saturating_sub(overhead).max(256);
                if let Some((chunk_src, _)) =
                    low_entropy_params(self.underlay.pattern.low_entropy_mode)
                {
                    // low entropy 编码膨胀：源 chunk_src -> 8 字节。
                    max = max * chunk_src / 8;
                }
                max
            }
        }
    }

    /// 尝试把 write_buf 切段入队发出；flush 语义等本会话段全部写出。
    fn try_flush_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(err) = &self.write_error {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err.clone())));
        }
        while !self.write_buf.is_empty() {
            // UDP 传输受远端窗口限制。
            if self.underlay.transport == Transport::Udp {
                let (unacked, window, error) = {
                    let state = self.session.state.lock().expect("session mutex");
                    (
                        state.unacked.len(),
                        state.remote_window.max(16) as usize,
                        state.error.clone(),
                    )
                };
                if let Some(err) = error {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err)));
                }
                if unacked >= window {
                    let wait = self.write_wait.get_or_insert_with(|| {
                        Box::pin(self.session.write_notify.clone().notified_owned())
                    });
                    match wait.as_mut().poll(cx) {
                        Poll::Ready(()) => {
                            self.write_wait = None;
                            continue;
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }
            let take = self.write_buf.len().min(self.max_fragment());
            let payload: Vec<u8> = self.write_buf.drain(..take).collect();
            let (seq, un_ack, window) = {
                let mut state = self.session.state.lock().expect("session mutex");
                if state.local_closed {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "mieru session closed for writing",
                    )));
                }
                if let Some(err) = &state.error {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        err.clone(),
                    )));
                }
                let seq = state.next_send_seq;
                state.next_send_seq += 1;
                state.last_tx = Instant::now();
                (seq, state.next_recv_seq, SessionInner::recv_window(&state))
            };
            let meta = Metadata {
                protocol: PROTO_DATA_C2S,
                session_id: self.session.id,
                seq,
                un_ack_seq: un_ack,
                window,
                ..Default::default()
            };
            if self.underlay.transport == Transport::Udp {
                if let Ok(mut state) = self.session.state.lock() {
                    state.unacked.insert(
                        seq,
                        SentSegment {
                            meta: meta.clone(),
                            payload: payload.clone(),
                            sent_at: Instant::now(),
                            tx_count: 1,
                        },
                    );
                }
            }
            self.session.pending_writes.fetch_add(1, Ordering::Relaxed);
            if let Err(e) = self.underlay.enqueue_segment(
                &meta,
                &payload,
                Some(Arc::downgrade(&self.session)),
                None,
            ) {
                self.session.pending_writes.fetch_sub(1, Ordering::Relaxed);
                self.write_error = Some(e.to_string());
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, e)));
            }
        }
        // 等本会话已入队段全部写出。
        if self.session.pending_writes.load(Ordering::Relaxed) > 0 {
            let wait = self
                .write_wait
                .get_or_insert_with(|| Box::pin(self.session.write_notify.clone().notified_owned()));
            match wait.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    self.write_wait = None;
                    if self.session.pending_writes.load(Ordering::Relaxed) > 0 {
                        // 仍有未写完的段，重新注册等待。
                        return self.try_flush_write_buf(cx);
                    }
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        if let Ok(slot) = self.underlay.last_write_error.lock() {
            if let Some(err) = &*slot {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    err.clone(),
                )));
            }
        }
        Poll::Ready(Ok(()))
    }

}

async fn close_session_inner(session: &Arc<SessionInner>, underlay: &Arc<Underlay>) {
        let (seq, un_ack, window) = {
            let mut state = match session.state.lock() {
                Ok(s) => s,
                Err(_) => return,
            };
            if state.close_request_sent {
                return;
            }
            state.close_request_sent = true;
            state.local_closed = true;
            let seq = state.next_send_seq;
            state.next_send_seq += 1;
            (seq, state.next_recv_seq, SessionInner::recv_window(&state))
        };
        let meta = Metadata {
            protocol: PROTO_CLOSE_SESSION_REQUEST,
            session_id: session.id,
            seq,
            un_ack_seq: un_ack,
            window,
            ..Default::default()
        };
        if underlay.transport == Transport::Udp {
            if let Ok(mut state) = session.state.lock() {
                state.unacked.insert(
                    seq,
                    SentSegment {
                        meta: meta.clone(),
                        payload: Vec::new(),
                        sent_at: Instant::now(),
                        tx_count: 1,
                    },
                );
            }
        }
        let _ = underlay.write_segment(&meta, &[]).await;
}

impl AsyncRead for MieruStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            {
                let mut state = self.session.state.lock().expect("session mutex");
                if let Some(front_len) = state.read_queue.front().map(|f| f.len()) {
                    let available = front_len - state.read_offset;
                    let take = available.min(buf.remaining());
                    let start = state.read_offset;
                    let chunk: Vec<u8> = state.read_queue.front().unwrap()[start..start + take]
                        .to_vec();
                    buf.put_slice(&chunk);
                    state.read_offset += take;
                    if state.read_offset >= front_len {
                        state.read_queue.pop_front();
                        state.read_offset = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                if let Some(err) = &state.error {
                    let err = err.clone();
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err)));
                }
                if state.peer_closed {
                    return Poll::Ready(Ok(()));
                }
            }
            let notify = self.session.read_notify.clone();
            let wait = self
                .read_wait
                .get_or_insert_with(|| Box::pin(notify.notified_owned()));
            match wait.as_mut().poll(cx) {
                Poll::Ready(()) => {
                    self.read_wait = None;
                    continue;
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for MieruStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // 背压：缓冲超过 1MiB 时先尝试刷出。
        if self.write_buf.len() > 1024 * 1024 {
            match self.try_flush_write_buf(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.write_buf.extend(buf.iter().copied());
        // 入队发出；窗口满时数据留在 write_buf，flush/后续 write 再推进。
        match self.try_flush_write_buf(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Ready(Ok(buf.len())),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.try_flush_write_buf(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.try_flush_write_buf(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        let stream = &*self;
        let session = stream.session.clone();
        let underlay = stream.underlay.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                close_session_inner(&session, &underlay).await;
            });
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for MieruStream {
    fn drop(&mut self) {
        let session = self.session.clone();
        let underlay = self.underlay.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                close_session_inner(&session, &underlay).await;
                if let Ok(mut map) = underlay.sessions.lock() {
                    map.remove(&session.id);
                }
            });
        } else if let Ok(mut map) = underlay.sessions.lock() {
            map.remove(&session.id);
        }
    }
}

/// SOCKS5 请求（无 greeting）：[05][cmd][00][addr]。
fn socks_request(command: u8, target: &Target) -> Vec<u8> {
    let mut buf = vec![0x05, command, 0x00];
    buf.extend(encode_target_addr(target));
    buf
}

/// 从会话流读 SOCKS5 回复，返回剩余已读字节（应回填读队列）。
async fn read_socks_response(stream: &mut MieruStream) -> anyhow::Result<()> {
    let mut head = [0u8; 4];
    tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut head))
        .await
        .map_err(|_| anyhow::anyhow!("mieru socks response timed out"))??;
    if head[0] != 0x05 {
        anyhow::bail!("mieru socks response invalid version {}", head[0]);
    }
    let addr_len = match head[3] {
        0x01 => 4,
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            len[0] as usize
        }
        0x04 => 16,
        other => anyhow::bail!("mieru socks response invalid address type {other}"),
    };
    let mut rest = vec![0u8; addr_len + 2];
    stream.read_exact(&mut rest).await?;
    if head[1] != 0 {
        anyhow::bail!("mieru socks request rejected (reply {})", head[1]);
    }
    Ok(())
}

/// NO_WAIT 包装：SOCKS 请求延迟到首写并与应用数据合并，回复首读消费。
pub struct NoWaitStream {
    inner: MieruStream,
    request: Option<Vec<u8>>,
    response_state: u8, // 0 未读头，1 已读头待读地址，2 完成
    response_buf: Vec<u8>,
    response_need: usize,
}

impl AsyncRead for NoWaitStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.response_state < 2 {
            while self.response_buf.len() < self.response_need {
                let mut tmp = [0u8; 512];
                let want = (self.response_need - self.response_buf.len()).min(tmp.len());
                let mut rb = ReadBuf::new(&mut tmp[..want]);
                match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        if rb.filled().is_empty() {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "mieru stream closed before socks response",
                            )));
                        }
                        self.response_buf.extend_from_slice(rb.filled());
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
                if self.response_state == 0 && self.response_buf.len() >= 4 {
                    if self.response_buf[0] != 0x05 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "mieru socks response invalid version",
                        )));
                    }
                    let addr_len = match self.response_buf[3] {
                        0x01 => 4,
                        0x03 => {
                            // 域名长度字节在第 5 字节，可能尚未到达。
                            if self.response_buf.len() < 5 {
                                self.response_need = 5;
                                continue;
                            }
                            1 + self.response_buf[4] as usize
                        }
                        0x04 => 16,
                        _ => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "mieru socks response invalid address type",
                            )))
                        }
                    };
                    self.response_need = 4 + addr_len + 2;
                    self.response_state = 1;
                }
            }
            let reply = self.response_buf[1];
            self.response_state = 2;
            self.response_buf.clear();
            if reply != 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    format!("mieru socks request rejected (reply {reply})"),
                )));
            }
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for NoWaitStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Some(request) = self.request.take() {
            let mut combined = request;
            combined.extend_from_slice(buf);
            // 整包交给内层缓冲（内层 poll_write 接受全部字节）。
            match Pin::new(&mut self.inner).poll_write(cx, &combined) {
                Poll::Ready(Ok(_)) => return Poll::Ready(Ok(buf.len())),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    // 内层未接受时恢复请求，等待下次。
                    self.request = Some(combined[..combined.len() - buf.len()].to_vec());
                    return Poll::Pending;
                }
            }
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(request) = self.request.take() {
            match Pin::new(&mut self.inner).poll_write(cx, &request) {
                Poll::Ready(Ok(_)) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    self.request = Some(request);
                    return Poll::Pending;
                }
            }
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut *self).poll_flush(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

async fn connect_on_underlay(
    node: &MieruNode,
    underlay: Arc<Underlay>,
    target: &Target,
) -> anyhow::Result<meta_protocol::BoxStream> {
    let request = socks_request(0x01, target);
    let low_entropy = low_entropy_params(node.pattern()?.low_entropy_mode).is_some();
    if node.no_wait() {
        // open 段不带 payload，SOCKS 请求随首写发出。
        let session = open_session(&underlay, &[]).await?;
        let inner = MieruStream::new(session, underlay);
        return Ok(Box::new(NoWaitStream {
            inner,
            request: Some(request),
            response_state: 0,
            response_buf: Vec::new(),
            response_need: 4,
        }));
    }
    let open_payload: &[u8] = if low_entropy || request.len() > MAX_OPEN_PAYLOAD {
        &[]
    } else {
        &request
    };
    let session = open_session(&underlay, open_payload).await?;
    let mut stream = MieruStream::new(session, underlay);
    if open_payload.is_empty() {
        stream.write_all(&request).await?;
        stream.flush().await?;
    }
    read_socks_response(&mut stream).await?;
    Ok(Box::new(stream))
}

/// 建立 mieru TCP 连接到 target。
pub async fn connect(
    node: &MieruNode,
    target: &Target,
) -> anyhow::Result<meta_protocol::BoxStream> {
    node.validate()?;
    let underlay = pick_underlay(node).await?;
    connect_on_underlay(node, underlay, target).await
}

/// 在已有 TCP 流（relay 前一跳）上建立 mieru 会话（仅 TCP 传输）。
pub async fn connect_over(
    via: meta_protocol::BoxStream,
    node: &MieruNode,
    target: &Target,
) -> anyhow::Result<meta_protocol::BoxStream> {
    node.validate()?;
    if node.transport == Transport::Udp {
        anyhow::bail!("mieru UDP transport cannot be chained over a TCP relay hop");
    }
    let (reader, writer) = tokio::io::split(via);
    let underlay = make_underlay(
        UnderlayKind::Tcp {
            writer: tokio::sync::Mutex::new(Box::new(writer)),
        },
        Transport::Tcp,
        derive_key(&node.username, &node.password, rounded_epoch_secs()),
        node.username.clone(),
        node.pattern()?,
    );
    tokio::spawn(tcp_reader_loop(underlay.clone(), Box::new(reader)));
    connect_on_underlay(node, underlay, target).await
}

// ---------------------------------------------------------------------------
// UDP associate（packet-over-stream）
// ---------------------------------------------------------------------------

pub struct MieruUdp {
    stream: MieruStream,
    read_buf: Vec<u8>,
}

impl MieruUdp {
    pub async fn send_packet(&mut self, target: &Target, payload: &[u8]) -> anyhow::Result<()> {
        // SOCKS5 UDP 头 + payload，再 packet-over-stream 帧。
        let mut packet = vec![0x00, 0x00, 0x00];
        packet.extend(encode_target_addr(target));
        packet.extend_from_slice(payload);
        if packet.len() > u16::MAX as usize {
            anyhow::bail!("mieru udp packet too large");
        }
        let mut frame = Vec::with_capacity(packet.len() + 4);
        frame.push(0x00);
        frame.extend((packet.len() as u16).to_be_bytes());
        frame.extend_from_slice(&packet);
        frame.push(0xff);
        self.stream.write_all(&frame).await?;
        self.stream.flush().await?;
        Ok(())
    }

    pub async fn recv_packet(&mut self) -> anyhow::Result<(Target, Vec<u8>)> {
        std::future::poll_fn(|cx| self.poll_recv_packet(cx)).await
    }

    pub fn poll_recv_packet(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<anyhow::Result<(Target, Vec<u8>)>> {
        loop {
            match parse_udp_frame(&self.read_buf) {
                Ok(Some((target, payload, consumed))) => {
                    self.read_buf.drain(..consumed);
                    return Poll::Ready(Ok((target, payload)));
                }
                Ok(None) => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut self.stream).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        return Poll::Ready(Err(anyhow::anyhow!("mieru udp session closed")));
                    }
                    self.read_buf.extend_from_slice(rb.filled());
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

/// 解析一帧 packet-over-stream；数据不足返回 None。
pub fn parse_udp_frame(buf: &[u8]) -> anyhow::Result<Option<(Target, Vec<u8>, usize)>> {
    if buf.len() < 4 {
        return Ok(None);
    }
    if buf[0] != 0x00 {
        anyhow::bail!("mieru udp frame invalid start byte");
    }
    let len = u16::from_be_bytes([buf[1], buf[2]]) as usize;
    if buf.len() < 3 + len + 1 {
        return Ok(None);
    }
    if buf[3 + len] != 0xff {
        anyhow::bail!("mieru udp frame invalid end byte");
    }
    let packet = &buf[3..3 + len];
    if packet.len() < 4 {
        anyhow::bail!("mieru udp packet too short");
    }
    // SOCKS5 UDP 头：[00 00][frag][atyp][addr][port]
    let mut offset = 3;
    let host = match packet[offset] {
        0x01 => {
            offset += 1;
            if packet.len() < offset + 4 + 2 {
                anyhow::bail!("mieru udp packet truncated");
            }
            let ip = std::net::Ipv4Addr::new(
                packet[offset],
                packet[offset + 1],
                packet[offset + 2],
                packet[offset + 3],
            );
            offset += 4;
            ip.to_string()
        }
        0x03 => {
            offset += 1;
            if packet.len() < offset + 1 {
                anyhow::bail!("mieru udp packet truncated");
            }
            let len = packet[offset] as usize;
            offset += 1;
            if packet.len() < offset + len + 2 {
                anyhow::bail!("mieru udp packet truncated");
            }
            let host = String::from_utf8_lossy(&packet[offset..offset + len]).to_string();
            offset += len;
            host
        }
        0x04 => {
            offset += 1;
            if packet.len() < offset + 16 + 2 {
                anyhow::bail!("mieru udp packet truncated");
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[offset..offset + 16]);
            offset += 16;
            std::net::Ipv6Addr::from(octets).to_string()
        }
        other => anyhow::bail!("mieru udp packet invalid address type {other}"),
    };
    let port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    offset += 2;
    Ok(Some((
        Target { host, port },
        packet[offset..].to_vec(),
        3 + len + 1,
    )))
}

/// 建立 mieru UDP associate 会话（目标在每包头部携带）。
pub async fn connect_udp(node: &MieruNode, target: &Target) -> anyhow::Result<MieruUdp> {
    node.validate()?;
    let underlay = pick_underlay(node).await?;
    let request = socks_request(0x03, target);
    let low_entropy = low_entropy_params(node.pattern()?.low_entropy_mode).is_some();
    let open_payload: &[u8] = if low_entropy || request.len() > MAX_OPEN_PAYLOAD {
        &[]
    } else {
        &request
    };
    let session = open_session(&underlay, open_payload).await?;
    let mut stream = MieruStream::new(session, underlay);
    if open_payload.is_empty() {
        stream.write_all(&request).await?;
        stream.flush().await?;
    }
    read_socks_response(&mut stream).await?;
    Ok(MieruUdp {
        stream,
        read_buf: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_derivation_deterministic() {
        let a = derive_key("user", "pass", 1_700_000_040);
        let b = derive_key("user", "pass", 1_700_000_040);
        assert_eq!(a, b);
        let c = derive_key("user", "pass2", 1_700_000_040);
        assert_ne!(a, c);
        let d = derive_key("user", "pass", 1_700_000_160);
        assert_ne!(a, d);
    }

    #[test]
    fn metadata_layout() {
        let meta = Metadata {
            protocol: PROTO_DATA_C2S,
            timestamp: 0x01020304,
            session_id: 0x11223344,
            seq: 5,
            un_ack_seq: 3,
            window: 4096,
            fragment: 0,
            prefix_len: 7,
            payload_len: 100,
            suffix_len: 9,
            ..Default::default()
        };
        let encoded = meta.encode();
        assert_eq!(encoded[0], PROTO_DATA_C2S);
        assert_eq!(&encoded[2..6], &[1, 2, 3, 4]);
        assert_eq!(&encoded[6..10], &[0x11, 0x22, 0x33, 0x44]);
        assert_eq!(u32::from_be_bytes(encoded[10..14].try_into().unwrap()), 5);
        assert_eq!(u32::from_be_bytes(encoded[14..18].try_into().unwrap()), 3);
        assert_eq!(u16::from_be_bytes(encoded[18..20].try_into().unwrap()), 4096);
        assert_eq!(encoded[21], 7);
        assert_eq!(u16::from_be_bytes(encoded[22..24].try_into().unwrap()), 100);
        assert_eq!(encoded[24], 9);
        let decoded = Metadata::decode(&encoded);
        assert_eq!(decoded.session_id, 0x11223344);
        assert_eq!(decoded.payload_len, 100);

        let session_meta = Metadata {
            protocol: PROTO_OPEN_SESSION_REQUEST,
            session_id: 9,
            seq: 0,
            status: 0,
            payload_len: 20,
            suffix_len: 3,
            ..Default::default()
        };
        let encoded = session_meta.encode();
        assert_eq!(u16::from_be_bytes(encoded[15..17].try_into().unwrap()), 20);
        assert_eq!(encoded[17], 3);
    }

    #[test]
    fn low_entropy_spec_example() {
        // 官方示例：mode1、半掩码 0x0f0f0f0f、源 12 34 56 78。
        let mask64 = 0x0f0f0f0f0f0f0f0fu64;
        let encoded = pdep(0x12345678, mask64);
        assert_eq!(encoded.to_be_bytes(), [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(pext(encoded, mask64), 0x12345678);
        for mode in 1..=4 {
            for rotation in [0, 1, 7, 15, 16, 64, 240] {
                let body: Vec<u8> = (0..100u8).collect();
                let (encoded, half_mask) = low_entropy_encode(&body, mode, rotation).unwrap();
                let decoded =
                    low_entropy_decode(&encoded, body.len(), mode, rotation, half_mask).unwrap();
                assert_eq!(decoded, body, "mode {mode} rotation {rotation}");
            }
        }
    }

    #[test]
    fn traffic_pattern_decode_and_implicit() {
        // 手工构造 protobuf：seed=42, unlockAll=true,
        // padding{maxMiddle=10}, lowEntropy{mode=2, maskRotation=3}
        let mut data = vec![0x08, 42, 0x10, 0x01];
        data.extend([0x2a, 0x02, 0x08, 10]); // field5 padding
        data.extend([0x32, 0x04, 0x08, 2, 0x10, 3]); // field6 lowEntropy
        let pattern = TrafficPattern::decode(&data).unwrap();
        assert_eq!(pattern.seed, Some(42));
        assert!(pattern.unlock_all);
        assert_eq!(pattern.padding.max_middle, Some(10));
        assert_eq!(pattern.low_entropy.mode, Some(2));
        let effective = EffectivePattern::generate(&pattern);
        assert_eq!(effective.seed, 42);
        assert_eq!(effective.padding_max_middle, 10);
        assert_eq!(effective.low_entropy_mode, 2);
        assert_eq!(effective.low_entropy_mask_rotation, 3);
        // 隐式生成确定性。
        let again = EffectivePattern::generate(&pattern);
        assert_eq!(effective.nonce_kind, again.nonce_kind);
        assert_eq!(effective.padding_max_end, again.padding_max_end);
        // base64 入口。
        let b64 = base64::engine::general_purpose::STANDARD.encode(&data);
        assert!(TrafficPattern::decode_base64(&b64).is_ok());
        assert!(TrafficPattern::decode_base64("!!!").is_err());
    }

    #[test]
    fn udp_frame_codec() {
        let target = Target {
            host: "8.8.8.8".into(),
            port: 53,
        };
        let mut packet = vec![0x00, 0x00, 0x00];
        packet.extend(encode_target_addr(&target));
        packet.extend(b"dns-query");
        let mut frame = vec![0x00];
        frame.extend((packet.len() as u16).to_be_bytes());
        frame.extend_from_slice(&packet);
        frame.push(0xff);
        let (parsed_target, payload, consumed) = parse_udp_frame(&frame).unwrap().unwrap();
        assert_eq!(parsed_target.host, "8.8.8.8");
        assert_eq!(parsed_target.port, 53);
        assert_eq!(payload, b"dns-query");
        assert_eq!(consumed, frame.len());
        assert!(parse_udp_frame(&frame[..5]).unwrap().is_none());
    }

    #[test]
    fn port_range_parsing() {
        assert_eq!(parse_port_range("8000-9000").unwrap(), (8000, 9000));
        assert_eq!(parse_port_range("443").unwrap(), (443, 443));
        assert!(parse_port_range("9000-8000").is_err());
        assert!(parse_port_range("0-10").is_err());
    }
}
