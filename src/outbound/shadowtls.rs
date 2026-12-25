//! ShadowTLS v1/v2/v3 客户端（ihciah/shadow-tls 协议，mihomo/sing-box 兼容）。
//!
//! ShadowTLS 是伪装包装层：客户端先与服务端做一次真实 TLS 握手（服务端把
//! 握手转发给配置的握手站点，证书为该站点真证书），握手后同一 TCP 流切换
//! 为内层协议（通常 Shadowsocks）数据。
//!
//! - v1：仅 TLS 1.2、无密码；握手后内层数据原样裸传（无记录封装）。
//! - v2：握手后数据封装进 TLS ApplicationData 记录；首个上行记录 payload
//!   前置 8 字节 HMAC-SHA1(password, 服务端握手期间发送的全部字节)[:8]
//!   作为挑战应答，服务端据此切换后端。
//! - v3：ClientHello SessionID 前 28 字节随机、后 4 字节为
//!   HMAC-SHA1(password, ClientHello)[:4]（计算时后 4 字节清零，经
//!   vendor BoringSSL client_hello_cb 在 transcript 计算前注入）。
//!   服务端把握手站点的 ApplicationData（握手残留）改写为
//!   `[4B HMAC][XOR(原 payload, SHA256(password+ServerRandom))]`，
//!   客户端验证 HMAC 链（种子 ServerRandom）后还原喂给 TLS 栈，
//!   以此确认服务端持有密码（防劫持）。数据阶段每帧
//!   `[记录头][4B HMAC][数据]`（数据不 XOR），HMAC 为方向链：
//!   上行种子 ServerRandom+"C"、下行种子 ServerRandom+"S"，
//!   数据链每帧 tag 回填进链状态，残留链只累积 body。
//!   strict-mode 下握手残留/数据帧
//!   HMAC 验证失败即断开；非 strict（lossy）则放行未改写帧。

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::config::ShadowTlsOpts;

type HmacSha1 = Hmac<Sha1>;

fn hmac_sha1(key: &[u8]) -> HmacSha1 {
    <HmacSha1 as Mac>::new_from_slice(key).expect("hmac key any length")
}

/// 解析后的 ShadowTLS 参数（plugin / shadow-tls-opts / 独立节点统一形态）。
#[derive(Clone, Debug)]
pub struct ShadowTlsParams {
    pub version: u8,
    pub password: String,
    pub host: String,
    pub alpn: Option<Vec<String>>,
    pub skip_cert_verify: bool,
    pub strict_mode: bool,
    pub client_fingerprint: Option<String>,
}

impl ShadowTlsParams {
    pub fn validate(&self) -> anyhow::Result<()> {
        match self.version {
            1 => Ok(()),
            2 | 3 => {
                if self.password.is_empty() {
                    anyhow::bail!("shadowtls v{} requires password", self.version);
                }
                Ok(())
            }
            v => anyhow::bail!("unsupported shadowtls version: {v} (only 1/2/3)"),
        }
    }
}

/// 从 shadow-tls-opts 构造参数；default_host 为节点 sni/servername/server。
pub fn params_from_opts(
    opts: &ShadowTlsOpts,
    default_host: &str,
    node_fingerprint: Option<&str>,
    node_skip_cert_verify: bool,
) -> ShadowTlsParams {
    ShadowTlsParams {
        version: opts.version.unwrap_or(3),
        password: opts.password.clone().unwrap_or_default(),
        host: opts
            .host
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .or_else(|| opts.sni.as_deref().map(str::trim).filter(|v| !v.is_empty()))
            .unwrap_or(default_host)
            .to_string(),
        alpn: opts.alpn.clone(),
        skip_cert_verify: opts.skip_cert_verify.unwrap_or(node_skip_cert_verify),
        strict_mode: opts.strict_mode,
        client_fingerprint: opts
            .client_fingerprint
            .clone()
            .or_else(|| node_fingerprint.map(str::to_string)),
    }
}

/// 在已有流上做 ShadowTLS 握手并返回数据阶段流。
pub async fn wrap_params(
    base: meta_protocol::BoxStream,
    params: &ShadowTlsParams,
) -> anyhow::Result<meta_protocol::BoxStream> {
    params.validate()?;
    let wrapper = RecordWrapper::new(base, params);
    let fingerprint = if params.version == 1 {
        // mihomo v1 忽略 client-fingerprint，始终普通 TLS 1.2 握手。
        meta_protocol::tls::TlsFingerprint::Native
    } else {
        match params
            .client_fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            Some(fp) => meta_protocol::tls::TlsFingerprint::parse(fp)?,
            None => meta_protocol::tls::TlsFingerprint::Chrome,
        }
    };
    let alpn_default = vec!["h2".to_string(), "http/1.1".to_string()];
    let alpn_override: &[String] = match &params.alpn {
        Some(list) => list,
        None => &alpn_default,
    };
    let config = meta_protocol::tls::TlsConnectConfig {
        server_name: params.host.clone(),
        alpn: alpn_override.to_vec(),
        verify_cert: !params.skip_cert_verify,
        fingerprint,
        reality: None,
    };
    let clock = Arc::new(meta_protocol::tls::Clock::default());
    let info = meta_protocol::tls::connect_handshake(
        wrapper.clone(),
        &config,
        &clock,
        params.version == 1,
        if params.version == 3 {
            Some(params.password.as_bytes())
        } else {
            None
        },
        Some(alpn_override),
    )
    .await?;
    if params.version == 3 && params.strict_mode && !info.tls13 {
        anyhow::bail!("shadowtls v3 strict-mode requires TLS 1.3 handshake server");
    }
    if params.version == 2 {
        // v2 数据帧无标记，握手站点的 session ticket 等残留记录若迟到
        // 会污染内层流；首写前排空已到达的残留（此时对端不可能发数据）。
        use tokio::io::AsyncReadExt as _;
        let mut drain = wrapper.clone();
        let mut buf = [0u8; 16 * 1024];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let timeout = std::time::Duration::from_millis(300);
            if tokio::time::Instant::now() + timeout > deadline {
                break;
            }
            match tokio::time::timeout(timeout, drain.read(&mut buf)).await {
                Ok(Ok(0)) | Err(_) => break,
                Ok(Ok(_)) => continue,
                Ok(Err(_)) => break,
            }
        }
    }
    wrapper.enter_data_phase();
    Ok(Box::new(wrapper))
}

/// shadow-tls-opts 形态的包装入口。
pub async fn wrap(
    base: meta_protocol::BoxStream,
    opts: &ShadowTlsOpts,
    default_host: &str,
    node_fingerprint: Option<&str>,
) -> anyhow::Result<meta_protocol::BoxStream> {
    let params = params_from_opts(opts, default_host, node_fingerprint, false);
    wrap_params(base, &params).await
}

#[derive(PartialEq, Clone, Copy)]
enum Phase {
    Handshake,
    Data,
}

struct State {
    version: u8,
    password: Vec<u8>,
    strict: bool,
    phase: Phase,
    /// 待交给上层（握手期为 TLS 栈，数据期为用户）的已处理字节。
    read_out: VecDeque<u8>,
    /// 未凑齐一条记录的原始字节。
    raw_in: Vec<u8>,
    write_out: VecDeque<u8>,
    read_eof: bool,
    /// v2：服务端握手期间发送的全部原始字节的 HMAC 状态。
    handshake_hmac: HmacSha1,
    first_write_done: bool,
    /// v3：ServerRandom 与三条 HMAC 链（残留/上行/下行）。
    server_random: Option<[u8; 32]>,
    hmac_sr: Option<HmacSha1>,
    hmac_c: Option<HmacSha1>,
    hmac_s: Option<HmacSha1>,
    xor_key: Option<[u8; 32]>,
}

impl State {
    fn init_v3_chains(&mut self, server_random: [u8; 32]) {
        if self.server_random.is_some() {
            return;
        }
        self.server_random = Some(server_random);
        let mut sr = hmac_sha1(&self.password);
        sr.update(&server_random);
        self.hmac_sr = Some(sr);
        let mut c = hmac_sha1(&self.password);
        c.update(&server_random);
        c.update(b"C");
        self.hmac_c = Some(c);
        let mut s = hmac_sha1(&self.password);
        s.update(&server_random);
        s.update(b"S");
        self.hmac_s = Some(s);
        let mut h = Sha256::new();
        h.update(&self.password);
        h.update(server_random);
        self.xor_key = Some(h.finalize().into());
    }

    /// 握手残留 XOR（每条记录从密钥头开始）。
    fn xor(&self, data: &mut [u8]) {
        if let Some(key) = &self.xor_key {
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= key[i % 32];
            }
        }
    }
}

/// 验证并推进一条 HMAC 链：tag 为链状态 update(body) 后的前 4 字节。
/// 握手残留链只累积 body；数据链还要把 tag 回填进链
/// （sing-box 服务端/客户端抓包实测）。失败不改变链状态。
fn verify_chain(chain: &mut HmacSha1, tag: &[u8], body: &[u8], feedback: bool) -> bool {
    if tag.len() != 4 {
        return false;
    }
    let mut trial = chain.clone();
    trial.update(body);
    let expect = trial.finalize().into_bytes();
    if expect[..4] != tag[..] {
        return false;
    }
    chain.update(body);
    if feedback {
        chain.update(tag);
    }
    true
}

/// 计算并推进一条 HMAC 链的 tag。
fn sign_chain(chain: &mut HmacSha1, body: &[u8]) -> [u8; 4] {
    chain.update(body);
    let tag = chain.clone().finalize().into_bytes();
    let mut out = [0u8; 4];
    out.copy_from_slice(&tag[..4]);
    chain.update(&out);
    out
}

struct Shared {
    inner: Mutex<meta_protocol::BoxStream>,
    state: Mutex<State>,
}

/// 记录层包装流：握手期供 BoringSSL 读写（v3 还原握手残留），
/// 数据期对上层呈现内层协议字节流。可克隆（共享同一底层流）。
#[derive(Clone)]
pub struct RecordWrapper {
    shared: Arc<Shared>,
}

impl RecordWrapper {
    fn new(base: meta_protocol::BoxStream, params: &ShadowTlsParams) -> Self {
        Self {
            shared: Arc::new(Shared {
                inner: Mutex::new(base),
                state: Mutex::new(State {
                    version: params.version,
                    password: params.password.as_bytes().to_vec(),
                    strict: params.strict_mode,
                    phase: Phase::Handshake,
                    read_out: VecDeque::new(),
                    raw_in: Vec::new(),
                    write_out: VecDeque::new(),
                    read_eof: false,
                    handshake_hmac: hmac_sha1(params.password.as_bytes()),
                    first_write_done: false,
                    server_random: None,
                    hmac_sr: None,
                    hmac_c: None,
                    hmac_s: None,
                    xor_key: None,
                }),
            }),
        }
    }

    fn enter_data_phase(&self) {
        let mut st = self.shared.state.lock().unwrap();
        st.phase = Phase::Data;
        // 握手期残留（session ticket 等）不属于用户数据，丢弃。
        // 数据帧只会在我们首写之后到达，此时尚未首写，故安全。
        st.read_out.clear();
        st.raw_in.clear();
        st.read_eof = false;
    }

    /// 处理 raw_in 中凑齐的记录，产出到 read_out。返回错误表示应断开。
    fn process_records(st: &mut State) -> io::Result<()> {
        loop {
            if st.phase == Phase::Data && st.version == 1 {
                // v1 数据期裸传。
                let raw = std::mem::take(&mut st.raw_in);
                st.read_out.extend(raw);
                return Ok(());
            }
            if st.raw_in.len() < 5 {
                return Ok(());
            }
            let rec_type = st.raw_in[0];
            let len = u16::from_be_bytes([st.raw_in[3], st.raw_in[4]]) as usize;
            if st.raw_in.len() < 5 + len {
                return Ok(());
            }
            let record: Vec<u8> = st.raw_in.drain(..5 + len).collect();
            let payload = &record[5..];

            // 提取 ServerRandom（ServerHello：握手头 4B + version 2B + random 32B）。
            if st.version == 3 && rec_type == 22 && payload.len() >= 4 + 2 + 32 && payload[0] == 2 {
                let mut sr = [0u8; 32];
                sr.copy_from_slice(&payload[6..38]);
                st.init_v3_chains(sr);
            }

            match (st.phase, st.version) {
                (Phase::Handshake, 3) if rec_type == 23 => {
                    // 握手残留：[4B HMAC][XOR(原 payload)]。
                    let verified = if payload.len() >= 4 {
                        match st.hmac_sr.as_mut() {
                            Some(chain) => verify_chain(chain, &payload[..4], &payload[4..], false),
                            None => false,
                        }
                    } else {
                        false
                    };
                    if verified {
                        let mut body = payload[4..].to_vec();
                        st.xor(&mut body);
                        st.read_out.extend([23u8, 3, 3]);
                        st.read_out.extend((body.len() as u16).to_be_bytes());
                        st.read_out.extend(body);
                    } else if st.strict {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "shadowtls v3 handshake residue HMAC verification failed (possible hijack or wrong password)",
                        ));
                    } else {
                        st.read_out.extend(record.iter());
                    }
                }
                (Phase::Handshake, _) => {
                    st.read_out.extend(record.iter());
                }
                (Phase::Data, 2) => {
                    if rec_type == 23 {
                        st.read_out.extend(payload.iter());
                    } else if rec_type == 21 {
                        st.read_eof = true;
                    }
                    // CCS 等其他记录忽略。
                }
                (Phase::Data, 3) => {
                    if rec_type == 21 {
                        st.read_eof = true;
                        continue;
                    }
                    if rec_type != 23 || payload.len() < 4 {
                        if st.strict {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "shadowtls v3 unexpected record in data phase",
                            ));
                        }
                        continue;
                    }
                    let (tag, body) = payload.split_at(4);
                    let is_data = match st.hmac_s.as_mut() {
                        Some(chain) => verify_chain(chain, tag, body, true),
                        None => false,
                    };
                    if is_data {
                        // 数据帧 body 为内层明文字节（不 XOR；只有握手
                        // 残留 XOR，sing-box 抓包实测）。
                        st.read_out.extend(body.iter());
                        continue;
                    }
                    // 可能是迟到的握手残留（session ticket）：验证后丢弃。
                    let is_residue = match st.hmac_sr.as_mut() {
                        Some(chain) => verify_chain(chain, tag, body, false),
                        None => false,
                    };
                    if is_residue {
                        continue;
                    }
                    if st.strict {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "shadowtls v3 data frame HMAC verification failed",
                        ));
                    }
                    // lossy：按明文 payload 放行。
                    st.read_out.extend(body.iter());
                }
                (Phase::Data, _) => {
                    st.read_out.extend(payload.iter());
                }
            }
        }
    }

    fn flush_write_out(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            let chunk: Vec<u8> = {
                let st = self.shared.state.lock().unwrap();
                if st.write_out.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                st.write_out.iter().take(64 * 1024).copied().collect()
            };
            let mut inner = self.shared.inner.lock().unwrap();
            match Pin::new(&mut *inner).poll_write(cx, &chunk) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "shadowtls write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    drop(inner);
                    let mut st = self.shared.state.lock().unwrap();
                    st.write_out.drain(..n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncRead for RecordWrapper {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            {
                let mut st = self.shared.state.lock().unwrap();
                if !st.read_out.is_empty() {
                    let n = st.read_out.len().min(buf.remaining());
                    let chunk: Vec<u8> = st.read_out.drain(..n).collect();
                    buf.put_slice(&chunk);
                    return Poll::Ready(Ok(()));
                }
                if st.read_eof {
                    return Poll::Ready(Ok(()));
                }
            }
            let mut tmp = [0u8; 16 * 1024];
            let mut read_buf = ReadBuf::new(&mut tmp);
            let result = {
                let mut inner = self.shared.inner.lock().unwrap();
                Pin::new(&mut *inner).poll_read(cx, &mut read_buf)
            };
            match result {
                Poll::Ready(Ok(())) => {
                    let n = read_buf.filled().len();
                    if n == 0 {
                        let mut st = self.shared.state.lock().unwrap();
                        st.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    let bytes = read_buf.filled().to_vec();
                    let mut st = self.shared.state.lock().unwrap();
                    if st.phase == Phase::Handshake {
                        // v2 挑战应答覆盖服务端握手期间发送的全部原始字节。
                        st.handshake_hmac.update(&bytes);
                    }
                    st.raw_in.extend_from_slice(&bytes);
                    Self::process_records(&mut st)?;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for RecordWrapper {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // 背压：待写缓冲过大时先冲刷。
        {
            let st = self.shared.state.lock().unwrap();
            if st.write_out.len() > 256 * 1024 {
                drop(st);
                match self.flush_write_out(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        {
            let mut st = self.shared.state.lock().unwrap();
            match (st.phase, st.version) {
                (Phase::Handshake, _) | (Phase::Data, 1) => {
                    st.write_out.extend(buf.iter());
                }
                (Phase::Data, 2) => {
                    let mut first = !st.first_write_done;
                    for chunk in buf.chunks(16 * 1024 - 8) {
                        let mut payload = Vec::with_capacity(chunk.len() + 8);
                        if first {
                            let tag = st.handshake_hmac.clone().finalize().into_bytes();
                            payload.extend_from_slice(&tag[..8]);
                            first = false;
                        }
                        payload.extend_from_slice(chunk);
                        st.write_out.extend([23u8, 3, 3]);
                        st.write_out.extend((payload.len() as u16).to_be_bytes());
                        st.write_out.extend(payload);
                    }
                    st.first_write_done = true;
                }
                (Phase::Data, 3) => {
                    for chunk in buf.chunks(16 * 1024 - 4) {
                        let body = chunk.to_vec();
                        let tag = match st.hmac_c.as_mut() {
                            Some(chain) => sign_chain(chain, &body),
                            None => {
                                return Poll::Ready(Err(io::Error::other(
                                    "shadowtls v3 ServerRandom not captured",
                                )));
                            }
                        };
                        st.write_out.extend([23u8, 3, 3]);
                        st.write_out.extend(((body.len() + 4) as u16).to_be_bytes());
                        st.write_out.extend(tag);
                        st.write_out.extend(body);
                    }
                }
                (Phase::Data, _) => {
                    st.write_out.extend(buf.iter());
                }
            }
        }
        match self.flush_write_out(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_write_out(cx) {
            Poll::Ready(Ok(())) => {
                let mut inner = self.shared.inner.lock().unwrap();
                Pin::new(&mut *inner).poll_flush(cx)
            }
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.flush_write_out(cx) {
            Poll::Ready(Ok(())) => {
                let mut inner = self.shared.inner.lock().unwrap();
                Pin::new(&mut *inner).poll_shutdown(cx)
            }
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_chain_sign_verify_and_tamper() {
        let mut signer = hmac_sha1(b"pw");
        signer.update(b"server-random");
        signer.update(b"C");
        let mut verifier = signer.clone();
        for msg in [&b"hello"[..], b"world", b""] {
            let tag = sign_chain(&mut signer, msg);
            assert!(verify_chain(&mut verifier, &tag, msg, true));
        }
        // 篡改后验证失败且链状态不变，后续正确帧仍可验证。
        let tag = sign_chain(&mut signer, b"next");
        assert!(!verify_chain(&mut verifier, &tag, b"tampered", true));
        assert!(verify_chain(&mut verifier, &tag, b"next", true));
        // 重放旧帧失败。
        assert!(!verify_chain(&mut verifier, &tag, b"next", true));
    }

    #[test]
    fn v3_xor_roundtrip() {
        let params = ShadowTlsParams {
            version: 3,
            password: "pw".into(),
            host: "example.com".into(),
            alpn: None,
            skip_cert_verify: false,
            strict_mode: true,
            client_fingerprint: None,
        };
        let (a, _b) = tokio::io::duplex(1024);
        let wrapper = RecordWrapper::new(Box::new(a), &params);
        let mut st = wrapper.shared.state.lock().unwrap();
        st.init_v3_chains([7u8; 32]);
        let mut data = b"secret-data".to_vec();
        let orig = data.clone();
        st.xor(&mut data);
        assert_ne!(data, orig);
        st.xor(&mut data);
        assert_eq!(data, orig);
    }

    #[test]
    fn params_validate() {
        let mut p = ShadowTlsParams {
            version: 3,
            password: String::new(),
            host: "h".into(),
            alpn: None,
            skip_cert_verify: false,
            strict_mode: false,
            client_fingerprint: None,
        };
        assert!(p.validate().is_err());
        p.version = 1;
        assert!(p.validate().is_ok());
        p.version = 4;
        assert!(p.validate().is_err());
    }
}
