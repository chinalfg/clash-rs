//! Shadowsocks 2022 (AEAD-2022) 出站协议。
//!
//! 与 mihomo / sing-shadowsocks 的 shadowaead_2022 实现线格式一致：
//! 客户端先发 `[salt]`，随后为加密 chunk 流：
//!   chunk = AEAD([2B length BE] + 16B tag) + AEAD([payload] + 16B tag)
//! nonce 从 0 起小端递增，每个 chunk 用两次；fixed header 为
//! `[0x00][timestamp 8B BE][variable_len 2B BE]`，
//! variable header 为 `[target addr][padding_len 2B][padding]`。

use std::time::{SystemTime, UNIX_EPOCH};

use aes::{Aes128, Aes256};
use base64::Engine;
use cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use rand::RngCore;
use sha2::{Digest, Sha256};
use shadowsocks_crypto::kind::CipherKind;
use shadowsocks_crypto::v2::tcp::TcpCipher;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use super::{encode_target_addr, Target};

const TAG_LEN: usize = 16;
const MAX_CHUNK: usize = 0x3FFF;

#[derive(Debug, Clone, Copy)]
pub struct Ss2022Method {
    pub kind: CipherKind,
    pub salt_len: usize,
}

impl Ss2022Method {
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "2022-blake3-aes-128-gcm" => Some(Self {
                kind: CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
                salt_len: 16,
            }),
            "2022-blake3-aes-256-gcm" => Some(Self {
                kind: CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
                salt_len: 32,
            }),
            "2022-blake3-chacha20-poly1305" => Some(Self {
                kind: CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
                salt_len: 32,
            }),
            _ => None,
        }
    }
}

/// 解码 SS2022 密码（兼容标准 / URL-safe / 无 padding，以及 `serverKey:clientKey` 多用户格式）。
/// 返回全部 PSK；最后一个为客户端加密与解密响应使用的密钥。
pub fn decode_master_keys(password: &str, salt_len: usize) -> anyhow::Result<Vec<Vec<u8>>> {
    let mut keys = Vec::new();
    for part in password.trim().split(':') {
        let s = part.trim();
        let mut key = base64::engine::general_purpose::STANDARD
            .decode(s)
            .or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(s))
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(s))
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s))
            .map_err(|e| anyhow::anyhow!("invalid ss2022 base64 master key: {e}"))?;
        if key.len() < salt_len {
            anyhow::bail!(
                "ss2022 master key length {} < expected {salt_len}",
                key.len()
            );
        }
        if key.len() > salt_len {
            key = Sha256::digest(&key)[..salt_len].to_vec();
        }
        keys.push(key);
    }
    if keys.is_empty() {
        anyhow::bail!("empty ss2022 password");
    }
    Ok(keys)
}

/// 兼容单密钥调用：返回客户端密钥（多用户密码的最后一个）。
pub fn decode_master_key(password: &str, salt_len: usize) -> anyhow::Result<Vec<u8>> {
    decode_master_keys(password, salt_len)?
        .pop()
        .ok_or_else(|| anyhow::anyhow!("empty ss2022 password"))
}

/// 多用户 SS2022 扩展身份头：与 sing-shadowsocks `writeExtendedIdentityHeaders` 一致，
/// 紧跟 salt 以明文发送，供服务端识别客户端 PSK。
fn write_extended_identity_headers(
    psk_list: &[Vec<u8>],
    salt: &[u8],
    salt_len: usize,
) -> anyhow::Result<Vec<u8>> {
    if psk_list.len() < 2 {
        return Ok(Vec::new());
    }
    let mut psk_hash = Vec::with_capacity((psk_list.len() - 1) * 16);
    for psk in &psk_list[1..] {
        psk_hash.extend_from_slice(&blake3::hash(psk).as_bytes()[..16]);
    }
    let mut out = Vec::with_capacity(psk_hash.len());
    for (i, psk) in psk_list.iter().take(psk_list.len() - 1).enumerate() {
        let mut key_material = Vec::with_capacity(salt_len * 2);
        key_material.extend_from_slice(psk);
        key_material.extend_from_slice(salt);
        let mut hasher = blake3::Hasher::new_derive_key("shadowsocks 2022 identity subkey");
        hasher.update(&key_material);
        let subkey = hasher.finalize();
        let mut block = GenericArray::clone_from_slice(&psk_hash[i * 16..(i + 1) * 16]);
        match salt_len {
            16 => {
                let cipher = Aes128::new_from_slice(&subkey.as_bytes()[..16])
                    .map_err(|_| anyhow::anyhow!("ss2022 identity cipher"))?;
                cipher.encrypt_block(&mut block);
            }
            32 => {
                let cipher = Aes256::new_from_slice(subkey.as_bytes())
                    .map_err(|_| anyhow::anyhow!("ss2022 identity cipher"))?;
                cipher.encrypt_block(&mut block);
            }
            _ => anyhow::bail!("unsupported ss2022 salt length: {salt_len}"),
        }
        out.extend_from_slice(&block);
    }
    Ok(out)
}

pub struct Ss2022Node {
    pub server: String,
    pub port: u16,
    pub method: Ss2022Method,
    /// 客户端 PSK（多用户密码的最后一段）。
    pub master_key: Vec<u8>,
    /// 完整 PSK 列表，用于生成扩展身份头。
    pub psk_list: Vec<Vec<u8>>,
}

pub struct Ss2022Conn {
    stream: meta_protocol::BoxStream,
    write_cipher: TcpCipher,
    read_cipher: TcpCipher,
}

impl Ss2022Conn {
    async fn write_chunk_with(
        stream: &mut meta_protocol::BoxStream,
        cipher: &mut TcpCipher,
        plain: &[u8],
    ) -> anyhow::Result<()> {
        let mut len_buf = vec![0u8; 2 + TAG_LEN];
        len_buf[..2].copy_from_slice(&(plain.len() as u16).to_be_bytes());
        cipher.encrypt_packet(&mut len_buf);
        stream.write_all(&len_buf).await?;

        let mut data_buf = vec![0u8; plain.len() + TAG_LEN];
        data_buf[..plain.len()].copy_from_slice(plain);
        cipher.encrypt_packet(&mut data_buf);
        stream.write_all(&data_buf).await?;
        Ok(())
    }

    async fn read_chunk(&mut self) -> anyhow::Result<Vec<u8>> {
        let mut len_buf = vec![0u8; 2 + TAG_LEN];
        self.stream.read_exact(&mut len_buf).await?;
        if !self.read_cipher.decrypt_packet(&mut len_buf) {
            anyhow::bail!("ss2022 bad length tag");
        }
        let len = u16::from_be_bytes([len_buf[0], len_buf[1]]) as usize;
        if len > MAX_CHUNK {
            anyhow::bail!("ss2022 chunk too large: {len}");
        }
        let mut data_buf = vec![0u8; len + TAG_LEN];
        self.stream.read_exact(&mut data_buf).await?;
        if !self.read_cipher.decrypt_packet(&mut data_buf) {
            anyhow::bail!("ss2022 bad data tag");
        }
        data_buf.truncate(len);
        Ok(data_buf)
    }

    pub async fn connect(node: &Ss2022Node, target: &Target) -> anyhow::Result<Self> {
        let stream = crate::net::tcp_connect((node.server.as_str(), node.port)).await?;
        Self::connect_over(Box::new(stream), node, target).await
    }

    /// 在已有流上建 SS2022 隧道（relay 链式转发用）。
    pub async fn connect_over(
        mut stream: meta_protocol::BoxStream,
        node: &Ss2022Node,
        target: &Target,
    ) -> anyhow::Result<Self> {
        let mut salt = vec![0u8; node.method.salt_len];
        rand::thread_rng().fill_bytes(&mut salt);
        let request_salt = salt.clone();
        stream.write_all(&salt).await?;
        let identity =
            write_extended_identity_headers(&node.psk_list, &salt, node.method.salt_len)?;
        if !identity.is_empty() {
            stream.write_all(&identity).await?;
        }

        let mut write_cipher = TcpCipher::new(node.method.kind, &node.master_key, &salt);

        let addr = encode_target_addr(target);
        let padding_len = (rand::thread_rng().next_u32() % 64) as usize;
        let variable_len = addr.len() + 2 + padding_len;
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut fixed = Vec::with_capacity(11);
        fixed.push(0x00); // HeaderTypeClient
        fixed.extend_from_slice(&ts.to_be_bytes());
        fixed.extend_from_slice(&(variable_len as u16).to_be_bytes());

        let mut variable = Vec::with_capacity(variable_len);
        variable.extend_from_slice(&addr);
        variable.extend_from_slice(&(padding_len as u16).to_be_bytes());
        variable.resize(variable.len() + padding_len, 0);

        Self::write_chunk_with(&mut stream, &mut write_cipher, &fixed).await?;
        Self::write_chunk_with(&mut stream, &mut write_cipher, &variable).await?;

        let mut resp_salt = vec![0u8; node.method.salt_len];
        stream.read_exact(&mut resp_salt).await?;
        let read_cipher = TcpCipher::new(node.method.kind, &node.master_key, &resp_salt);

        let mut conn = Self {
            stream,
            write_cipher,
            read_cipher,
        };
        let resp_fixed = conn.read_chunk().await?;
        if resp_fixed.len() != 1 + 8 + node.method.salt_len + 2 || resp_fixed[0] != 0x01 {
            anyhow::bail!("ss2022 bad response header");
        }
        // SIP022：响应 fixed header = [type 1][timestamp 8B][request salt][variable len 2B]
        let resp_ts = u64::from_be_bytes(resp_fixed[1..9].try_into().unwrap());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now.abs_diff(resp_ts) > 30 {
            anyhow::bail!("ss2022 response timestamp out of range (diff {}s)", now.abs_diff(resp_ts));
        }
        if resp_fixed[9..9 + node.method.salt_len] != request_salt[..] {
            anyhow::bail!("ss2022 response request-salt mismatch");
        }
        let variable_len = u16::from_be_bytes(
            resp_fixed[9 + node.method.salt_len..11 + node.method.salt_len]
                .try_into()
                .unwrap(),
        ) as usize;
        let variable = conn.read_chunk().await?;
        if variable.len() != variable_len {
            anyhow::bail!("ss2022 response variable header length mismatch");
        }
        Ok(conn)
    }

    /// 在客户端与 SS2022 加密隧道之间双向转发。
    pub async fn relay<C>(self, client: C) -> anyhow::Result<()>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut cr, mut cw) = tokio::io::split(client);
        let (mut sr, mut sw) = tokio::io::split(self.stream);
        let mut write_cipher = self.write_cipher;
        let mut read_cipher = self.read_cipher;

        let up = async {
            let mut buf = [0u8; 8192];
            loop {
                let n = match cr.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                for part in buf[..n].chunks(MAX_CHUNK) {
                    let mut len_buf = vec![0u8; 2 + TAG_LEN];
                    len_buf[..2].copy_from_slice(&(part.len() as u16).to_be_bytes());
                    write_cipher.encrypt_packet(&mut len_buf);
                    sw.write_all(&len_buf).await?;
                    let mut data_buf = vec![0u8; part.len() + TAG_LEN];
                    data_buf[..part.len()].copy_from_slice(part);
                    write_cipher.encrypt_packet(&mut data_buf);
                    sw.write_all(&data_buf).await?;
                }
                crate::core::TRAFFIC.add_up(n as u64);
            }
            sw.shutdown().await.ok();
            Ok::<(), anyhow::Error>(())
        };

        let down = async {
            let mut len_buf = vec![0u8; 2 + TAG_LEN];
            loop {
                if sr.read_exact(&mut len_buf).await.is_err() {
                    break;
                }
                if !read_cipher.decrypt_packet(&mut len_buf) {
                    anyhow::bail!("ss2022 bad length tag");
                }
                let len = u16::from_be_bytes([len_buf[0], len_buf[1]]) as usize;
                if len > MAX_CHUNK {
                    anyhow::bail!("ss2022 chunk too large");
                }
                let mut data_buf = vec![0u8; len + TAG_LEN];
                sr.read_exact(&mut data_buf).await?;
                if !read_cipher.decrypt_packet(&mut data_buf) {
                    anyhow::bail!("ss2022 bad data tag");
                }
                data_buf.truncate(len);
                cw.write_all(&data_buf).await?;
                crate::core::TRAFFIC.add_down(len as u64);
            }
            cw.shutdown().await.ok();
            Ok::<(), anyhow::Error>(())
        };

        let _ = tokio::join!(up, down);
        Ok(())
    }
}


// ---------------- UDP (SIP022) ----------------

/// SS2022 UDP 会话（与 sing-shadowsocks shadowaead_2022 线格式一致）：
///
/// AES-GCM：`[separate header 16B][identity headers?][AEAD(body)+tag]`
/// separate header 明文 `[sessionID 8B BE][packetID 8B BE]`，用首个 PSK
/// 做 AES 块加密；body AEAD 密钥 = SessionKey(末个 PSK, sessionID BE)，
/// nonce = separate header 明文的 [4..16]。body 明文为
/// `[type 0][timestamp 8B][paddingLen 2B][padding][addr][payload]`，
/// 多用户时 separate header 后跟 (n-1) 个 identity header
/// （`AES(psk_i, pskHash_i XOR separateHeaderPlain)`）。
///
/// ChaCha20-Poly1305（仅单 PSK）：`[nonce 24B][XChaCha20-Poly1305(body)]`，
/// body 明文为 `[sessionID][packetID][type][timestamp][paddingLen]
/// [padding][addr][payload]`。
///
/// 服务端响应 body 为 `[type 1][timestamp][clientSessionID][paddingLen]
/// [padding][addr][payload]`。
pub struct Ss2022UdpSession {
    method: Ss2022Method,
    psk_list: Vec<Vec<u8>>,
    session_id: u64,
    packet_id: std::sync::atomic::AtomicU64,
    seen: std::sync::Mutex<std::collections::HashSet<(u64, u64)>>,
}

fn session_key(psk: &[u8], salt: &[u8], len: usize) -> Vec<u8> {
    let mut material = Vec::with_capacity(psk.len() + salt.len());
    material.extend_from_slice(psk);
    material.extend_from_slice(salt);
    let mut hasher = blake3::Hasher::new_derive_key("shadowsocks 2022 session subkey");
    hasher.update(&material);
    let mut out = vec![0u8; len];
    hasher.finalize_xof().fill(&mut out);
    out
}

fn aes_block(key: &[u8], block: &mut [u8; 16], encrypt: bool) -> anyhow::Result<()> {
    use cipher::BlockDecrypt;
    let mut b = GenericArray::clone_from_slice(block);
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key).map_err(|_| anyhow::anyhow!("ss2022 aes key"))?;
            if encrypt {
                c.encrypt_block(&mut b);
            } else {
                c.decrypt_block(&mut b);
            }
        }
        32 => {
            let c = Aes256::new_from_slice(key).map_err(|_| anyhow::anyhow!("ss2022 aes key"))?;
            if encrypt {
                c.encrypt_block(&mut b);
            } else {
                c.decrypt_block(&mut b);
            }
        }
        _ => anyhow::bail!("ss2022 bad psk length {}", key.len()),
    }
    block.copy_from_slice(&b);
    Ok(())
}

fn aead_seal_packet(
    method: Ss2022Method,
    key: &[u8],
    nonce: &[u8],
    plain: &[u8],
) -> anyhow::Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit};
    match method.kind {
        CipherKind::AEAD2022_BLAKE3_AES_128_GCM => {
            let c = aes_gcm::Aes128Gcm::new_from_slice(key)
                .map_err(|_| anyhow::anyhow!("ss2022 aead key"))?;
            c.encrypt(nonce.into(), plain)
                .map_err(|_| anyhow::anyhow!("ss2022 aead seal"))
        }
        CipherKind::AEAD2022_BLAKE3_AES_256_GCM => {
            let c = aes_gcm::Aes256Gcm::new_from_slice(key)
                .map_err(|_| anyhow::anyhow!("ss2022 aead key"))?;
            c.encrypt(nonce.into(), plain)
                .map_err(|_| anyhow::anyhow!("ss2022 aead seal"))
        }
        CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 => {
            let c = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| anyhow::anyhow!("ss2022 aead key"))?;
            c.encrypt(nonce.into(), plain)
                .map_err(|_| anyhow::anyhow!("ss2022 aead seal"))
        }
        _ => anyhow::bail!("not an ss2022 method"),
    }
}

fn aead_open_packet(
    method: Ss2022Method,
    key: &[u8],
    nonce: &[u8],
    cipher: &[u8],
) -> anyhow::Result<Vec<u8>> {
    use aes_gcm::aead::{Aead, KeyInit};
    match method.kind {
        CipherKind::AEAD2022_BLAKE3_AES_128_GCM => {
            let c = aes_gcm::Aes128Gcm::new_from_slice(key)
                .map_err(|_| anyhow::anyhow!("ss2022 aead key"))?;
            c.decrypt(nonce.into(), cipher)
                .map_err(|_| anyhow::anyhow!("ss2022 aead open"))
        }
        CipherKind::AEAD2022_BLAKE3_AES_256_GCM => {
            let c = aes_gcm::Aes256Gcm::new_from_slice(key)
                .map_err(|_| anyhow::anyhow!("ss2022 aead key"))?;
            c.decrypt(nonce.into(), cipher)
                .map_err(|_| anyhow::anyhow!("ss2022 aead open"))
        }
        CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 => {
            let c = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| anyhow::anyhow!("ss2022 aead key"))?;
            c.decrypt(nonce.into(), cipher)
                .map_err(|_| anyhow::anyhow!("ss2022 aead open"))
        }
        _ => anyhow::bail!("not an ss2022 method"),
    }
}

fn parse_socks_addr(buf: &[u8]) -> Option<(Target, usize)> {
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
    if off + 2 > buf.len() {
        return None;
    }
    let port = u16::from_be_bytes([buf[off], buf[off + 1]]);
    Some((Target { host, port }, off + 2))
}

impl Ss2022UdpSession {
    pub fn new(method: Ss2022Method, psk_list: Vec<Vec<u8>>) -> anyhow::Result<Self> {
        if psk_list.is_empty() {
            anyhow::bail!("ss2022 empty psk list");
        }
        if method.kind == CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 && psk_list.len() > 1 {
            anyhow::bail!("ss2022 chacha20-poly1305 does not support multi-user psk");
        }
        Ok(Self {
            method,
            psk_list,
            session_id: rand::thread_rng().next_u64(),
            packet_id: std::sync::atomic::AtomicU64::new(0),
            seen: std::sync::Mutex::new(std::collections::HashSet::new()),
        })
    }

    fn client_psk(&self) -> &[u8] {
        self.psk_list.last().unwrap()
    }

    /// 编码一个客户端 UDP 数据报。
    pub fn encode(&self, target: &Target, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
        let packet_id = self
            .packet_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        // DNS 查询加随机 padding（与参考实现一致，防长度特征）。
        let padding_len = if target.port == 53 && payload.len() < 900 {
            (rand::thread_rng().next_u32() % (900 - payload.len()) as u32) as usize + 1
        } else {
            0
        };
        let addr = encode_target_addr(target);
        let mut body = Vec::with_capacity(1 + 8 + 2 + padding_len + addr.len() + payload.len());
        body.push(0x00); // HeaderTypeClient
        body.extend_from_slice(&ts.to_be_bytes());
        body.extend_from_slice(&(padding_len as u16).to_be_bytes());
        body.resize(body.len() + padding_len, 0);
        body.extend_from_slice(&addr);
        body.extend_from_slice(payload);

        if self.method.kind == CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 {
            let mut nonce = [0u8; 24];
            rand::thread_rng().fill_bytes(&mut nonce);
            let mut plain = Vec::with_capacity(16 + body.len());
            plain.extend_from_slice(&self.session_id.to_be_bytes());
            plain.extend_from_slice(&packet_id.to_be_bytes());
            plain.extend_from_slice(&body);
            let sealed = aead_seal_packet(self.method, self.client_psk(), &nonce, &plain)?;
            let mut out = Vec::with_capacity(24 + sealed.len());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&sealed);
            return Ok(out);
        }

        // AES-GCM separate header
        let mut header_plain = [0u8; 16];
        header_plain[..8].copy_from_slice(&self.session_id.to_be_bytes());
        header_plain[8..].copy_from_slice(&packet_id.to_be_bytes());
        let key = session_key(
            self.client_psk(),
            &self.session_id.to_be_bytes(),
            self.method.salt_len,
        );
        let sealed = aead_seal_packet(self.method, &key, &header_plain[4..16], &body)?;
        let mut out = Vec::with_capacity(16 + sealed.len() + 16 * self.psk_list.len());
        let mut header_enc = header_plain;
        aes_block(&self.psk_list[0], &mut header_enc, true)?;
        out.extend_from_slice(&header_enc);
        // 多用户 identity headers
        for i in 0..self.psk_list.len().saturating_sub(1) {
            let psk_hash = blake3::hash(&self.psk_list[i + 1]);
            let mut block = [0u8; 16];
            for j in 0..16 {
                block[j] = psk_hash.as_bytes()[j] ^ header_plain[j];
            }
            aes_block(&self.psk_list[i], &mut block, true)?;
            out.extend_from_slice(&block);
        }
        out.extend_from_slice(&sealed);
        Ok(out)
    }

    /// 解码服务端 UDP 响应，返回 (来源地址, 载荷)。
    pub fn decode(&self, packet: &[u8]) -> anyhow::Result<(Target, Vec<u8>)> {
        let (session_id, packet_id, body) =
            if self.method.kind == CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305 {
                if packet.len() < 24 + 16 + 16 {
                    anyhow::bail!("ss2022 udp packet too short");
                }
                let plain = aead_open_packet(
                    self.method,
                    self.client_psk(),
                    &packet[..24],
                    &packet[24..],
                )?;
                if plain.len() < 16 {
                    anyhow::bail!("ss2022 udp packet too short");
                }
                let sid = u64::from_be_bytes(plain[..8].try_into().unwrap());
                let pid = u64::from_be_bytes(plain[8..16].try_into().unwrap());
                (sid, pid, plain[16..].to_vec())
            } else {
                if packet.len() < 16 + 16 {
                    anyhow::bail!("ss2022 udp packet too short");
                }
                let mut header_plain = [0u8; 16];
                header_plain.copy_from_slice(&packet[..16]);
                aes_block(self.client_psk(), &mut header_plain, false)?;
                let sid = u64::from_be_bytes(header_plain[..8].try_into().unwrap());
                let pid = u64::from_be_bytes(header_plain[8..].try_into().unwrap());
                let key = session_key(self.client_psk(), &sid.to_be_bytes(), self.method.salt_len);
                let body = aead_open_packet(self.method, &key, &header_plain[4..16], &packet[16..])?;
                (sid, pid, body)
            };
        // 重放保护：同一 (session, packet) 只接受一次（有界集合）。
        {
            let mut seen = self.seen.lock().unwrap();
            if seen.len() > 8192 {
                seen.clear();
            }
            if !seen.insert((session_id, packet_id)) {
                anyhow::bail!("ss2022 udp packet id replay");
            }
        }
        // body: [type 1][timestamp 8][clientSessionID 8][paddingLen 2][padding][addr][payload]
        if body.len() < 1 + 8 + 8 + 2 || body[0] != 0x01 {
            anyhow::bail!("ss2022 udp bad response header");
        }
        let ts = u64::from_be_bytes(body[1..9].try_into().unwrap());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        if now.abs_diff(ts) > 30 {
            anyhow::bail!("ss2022 udp response timestamp out of range");
        }
        let client_sid = u64::from_be_bytes(body[9..17].try_into().unwrap());
        if client_sid != self.session_id {
            anyhow::bail!("ss2022 udp bad client session id");
        }
        let padding_len = u16::from_be_bytes(body[17..19].try_into().unwrap()) as usize;
        let rest = body
            .get(19 + padding_len..)
            .ok_or_else(|| anyhow::anyhow!("ss2022 udp padding overflow"))?;
        let (target, off) =
            parse_socks_addr(rest).ok_or_else(|| anyhow::anyhow!("ss2022 udp bad address"))?;
        Ok((target, rest[off..].to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ss2022_method_and_key() {
        let m = Ss2022Method::from_name("2022-blake3-aes-128-gcm").unwrap();
        assert_eq!(m.salt_len, 16);
        let key16 = base64::engine::general_purpose::STANDARD.encode([7u8; 16]);
        assert_eq!(decode_master_key(&key16, 16).unwrap(), vec![7u8; 16]);
        assert!(decode_master_key(&key16, 32).is_err());

        let m32 = Ss2022Method::from_name("2022-blake3-chacha20-poly1305").unwrap();
        assert_eq!(m32.salt_len, 32);

        // 订阅常见 `serverKey:clientKey` 多用户格式。
        let srv = base64::engine::general_purpose::STANDARD.encode(b"61f8b470290e4a9b8");
        let cli = base64::engine::general_purpose::STANDARD.encode(b"2d30816d-c036-47");
        let keys = decode_master_keys(&format!("{srv}:{cli}"), 16).unwrap();
        assert_eq!(keys.len(), 2);
        // 与 sing-shadowsocks 一致：超过 salt_len 的 PSK 用 SHA-256 截断。
        assert_eq!(keys[0], &Sha256::digest(b"61f8b470290e4a9b8")[..16]);
        assert_eq!(keys[1], b"2d30816d-c036-47");
        assert_eq!(decode_master_key(&format!("{srv}:{cli}"), 16).unwrap(), keys[1]);

        let salt = vec![0x11u8; 16];
        let id = write_extended_identity_headers(&keys, &salt, 16).unwrap();
        assert_eq!(id.len(), 16);
        assert_ne!(id, vec![0u8; 16]);
        assert!(write_extended_identity_headers(&keys[..1], &salt, 16)
            .unwrap()
            .is_empty());
    }

    #[tokio::test]
    async fn ss2022_chunk_roundtrip() {
        let key = vec![0x42u8; 32];
        let salt = vec![0x99u8; 32];
        let mut enc = TcpCipher::new(
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            &key,
            &salt,
        );
        let mut dec = TcpCipher::new(
            CipherKind::AEAD2022_BLAKE3_AES_256_GCM,
            &key,
            &salt,
        );
        for plain in [b"hello".as_slice(), b"", &[0xAA; 1000]] {
            let mut len_buf = vec![0u8; 2 + TAG_LEN];
            len_buf[..2].copy_from_slice(&(plain.len() as u16).to_be_bytes());
            enc.encrypt_packet(&mut len_buf);
            let mut data_buf = vec![0u8; plain.len() + TAG_LEN];
            data_buf[..plain.len()].copy_from_slice(plain);
            enc.encrypt_packet(&mut data_buf);

            assert!(dec.decrypt_packet(&mut len_buf));
            assert_eq!(u16::from_be_bytes([len_buf[0], len_buf[1]]) as usize, plain.len());
            assert!(dec.decrypt_packet(&mut data_buf));
            assert_eq!(&data_buf[..plain.len()], plain);
        }
    }
    /// 模拟服务端：解客户端包、构造响应包，验证三种方法的 UDP 线格式往返。
    #[test]
    fn ss2022_udp_roundtrip_all_methods() {
        for (name, psks) in [
            ("2022-blake3-aes-128-gcm", vec![vec![7u8; 16]]),
            ("2022-blake3-aes-256-gcm", vec![vec![8u8; 32], vec![9u8; 32]]),
            ("2022-blake3-chacha20-poly1305", vec![vec![10u8; 32]]),
        ] {
            let method = Ss2022Method::from_name(name).unwrap();
            let session = Ss2022UdpSession::new(method, psks.clone()).unwrap();
            let target = Target {
                host: "8.8.8.8".into(),
                port: 5353,
            };
            let packet = session.encode(&target, b"dns-query").unwrap();

            // --- 服务端解码 ---
            let client_psk = psks.last().unwrap();
            let (client_sid, body) = if name.contains("chacha") {
                let plain =
                    aead_open_packet(method, client_psk, &packet[..24], &packet[24..]).unwrap();
                (
                    u64::from_be_bytes(plain[..8].try_into().unwrap()),
                    plain[16..].to_vec(),
                )
            } else {
                let mut header = [0u8; 16];
                header.copy_from_slice(&packet[..16]);
                // 服务端用首个 PSK 解 separate header
                aes_block(&psks[0], &mut header, false).unwrap();
                let sid = u64::from_be_bytes(header[..8].try_into().unwrap());
                // identity headers 校验（多用户）
                let mut off = 16;
                for i in 0..psks.len() - 1 {
                    let mut block = [0u8; 16];
                    block.copy_from_slice(&packet[off..off + 16]);
                    aes_block(&psks[i], &mut block, false).unwrap();
                    let hash = blake3::hash(&psks[i + 1]);
                    for j in 0..16 {
                        assert_eq!(block[j] ^ header[j], hash.as_bytes()[j], "{name} identity");
                    }
                    off += 16;
                }
                let key = session_key(client_psk, &sid.to_be_bytes(), method.salt_len);
                let body = aead_open_packet(method, &key, &header[4..16], &packet[off..]).unwrap();
                (sid, body)
            };
            assert_eq!(body[0], 0x00, "{name} header type");
            let padding_len = u16::from_be_bytes(body[9..11].try_into().unwrap()) as usize;
            let (t, off) = parse_socks_addr(&body[11 + padding_len..]).unwrap();
            assert_eq!(t.host, "8.8.8.8");
            assert_eq!(t.port, 5353);
            assert_eq!(&body[11 + padding_len + off..], b"dns-query");

            // --- 服务端构造响应 ---
            let server_sid = 0x1122_3344_5566_7788u64;
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let mut resp_body = vec![0x01u8];
            resp_body.extend_from_slice(&ts.to_be_bytes());
            resp_body.extend_from_slice(&client_sid.to_be_bytes());
            resp_body.extend_from_slice(&0u16.to_be_bytes());
            resp_body.extend_from_slice(&encode_target_addr(&target));
            resp_body.extend_from_slice(b"dns-answer");
            let resp_packet = if name.contains("chacha") {
                let nonce = [3u8; 24];
                let mut plain = Vec::new();
                plain.extend_from_slice(&server_sid.to_be_bytes());
                plain.extend_from_slice(&0u64.to_be_bytes());
                plain.extend_from_slice(&resp_body);
                let sealed = aead_seal_packet(method, client_psk, &nonce, &plain).unwrap();
                let mut out = nonce.to_vec();
                out.extend_from_slice(&sealed);
                out
            } else {
                let mut header = [0u8; 16];
                header[..8].copy_from_slice(&server_sid.to_be_bytes());
                let key = session_key(client_psk, &server_sid.to_be_bytes(), method.salt_len);
                let sealed =
                    aead_seal_packet(method, &key, &header[4..16], &resp_body).unwrap();
                // 服务端用末个（客户端）PSK 加密 separate header
                aes_block(client_psk, &mut header, true).unwrap();
                let mut out = header.to_vec();
                out.extend_from_slice(&sealed);
                out
            };
            let (src, payload) = session.decode(&resp_packet).unwrap();
            assert_eq!(src.host, "8.8.8.8");
            assert_eq!(payload, b"dns-answer");
            // 重放同一响应应被拒绝
            assert!(session.decode(&resp_packet).is_err(), "{name} replay");
        }
    }

}
