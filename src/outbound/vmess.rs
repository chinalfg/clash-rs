//! VMess AEAD 出站协议（Xray/v2fly 兼容）。
//!
//! 参考 Xray-core `proxy/vmess/aead` 与 v2fly 协议文档。

use aes::Aes128;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::Aes128Gcm;
use chacha20poly1305::ChaCha20Poly1305;
use cipher::{BlockEncrypt, generic_array::GenericArray};
use hmac::{Hmac, Mac};
use md5::Md5;
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::crypto::nonce_increment;
use super::{connect_server, Target};

type HmacSha256 = Hmac<Sha256>;

/// KDF 域分隔常量。
const KDF_SALT_PREFIX: &[u8] = b"VMess AEAD KDF";
const AUTH_ID_ENCRYPTION_KEY: &[u8] = b"AES Auth ID Encryption";
const HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const HEADER_LEN_NONCE: &[u8] = b"VMess Header AEAD Nonce_Length";
const HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
const HEADER_NONCE: &[u8] = b"VMess Header AEAD Nonce";
const CMD_KEY_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

const MAX_CHUNK: usize = 0x3FFF;

/// VMess 数据体加密方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmessSecurity {
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
}

impl VmessSecurity {
    pub fn from_name(name: &str) -> Self {
        match name {
            "aes-128-gcm" => Self::Aes128Gcm,
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => Self::ChaCha20Poly1305,
            "none" => Self::None,
            _ => Self::Aes128Gcm, // "auto" 默认 AES-128-GCM
        }
    }
}

/// VMess 节点连接参数。
pub struct VmessNode {
    pub server: String,
    pub port: u16,
    pub uuid: String,
    pub security: VmessSecurity,
    pub tls: bool,
    pub skip_cert_verify: bool,
    pub network: String,
    pub ws_opts: meta_config::WsOptions,
}

/// 已建立、完成 VMess 握手的连接。
pub struct VmessConn {
    stream: meta_protocol::BoxStream,
    // 请求方向（客户端 -> 服务器）
    req_key: [u8; 16],
    req_nonce: [u8; 12],
    // 响应方向（服务器 -> 客户端）
    resp_key: [u8; 16],
    resp_nonce: [u8; 12],
    security: VmessSecurity,
}

impl VmessConn {
    pub async fn connect(node: &VmessNode, target: &Target) -> anyhow::Result<Self> {
        let base = connect_server(&node.server, node.port, node.tls, node.skip_cert_verify).await?;
        let mut stream: meta_protocol::BoxStream = if node.network.eq_ignore_ascii_case("ws") {
            let authority = format!("{}:{}", node.server, node.port);
            let (ws, _) = meta_protocol::websocket::connect(
                Box::new(base) as meta_protocol::BoxStream,
                &authority,
                &node.ws_opts,
                &[],
            )
            .await?;
            ws
        } else {
            Box::new(base)
        };
        let uuid = super::parse_uuid(&node.uuid)?;
        let cmd_key = cmd_key(&uuid);

        // 1. 生成 AuthID。
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs() as i64;
        let auth_id = create_auth_id(&cmd_key, now);

        // 2. 连接 nonce（8 字节随机）。
        let mut conn_nonce = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut conn_nonce);

        // 3. 构造明文请求头。
        let mut req_iv = [0u8; 16];
        let mut req_key = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut req_iv);
        rand::thread_rng().fill_bytes(&mut req_key);
        let resp_header: u8 = rand::random();

        let mut header = Vec::with_capacity(64);
        header.push(0x01); // Version
        header.extend_from_slice(&req_iv); // Body IV
        header.extend_from_slice(&req_key); // Body Key
        header.push(resp_header); // Response Header
        header.push(0x00); // Option
        let sec_byte = match node.security {
            VmessSecurity::Aes128Gcm => 0x03,
            VmessSecurity::ChaCha20Poly1305 => 0x04,
            VmessSecurity::None => 0x05,
        };
        header.push(sec_byte); // P(高4位=0) | Security(低4位)
        header.push(0x00); // Reserved
        header.push(0x01); // Command = TCP
        super::write_socks_addr(&mut header, target); // AddrType + Address + Port
        let fnv = fnv1a(&header);
        header.extend_from_slice(&fnv.to_be_bytes()); // FNV-1a 校验

        // 4. AEAD 加密头部。
        let auth_id_bytes = auth_id.to_vec();
        let len_plain = (header.len() as u16).to_be_bytes();
        let len_enc = aead_seal(
            &kdf16(&cmd_key, &[HEADER_LEN_KEY, &auth_id_bytes, &conn_nonce]),
            &kdf(&cmd_key, &[HEADER_LEN_NONCE, &auth_id_bytes, &conn_nonce])[..12],
            &len_plain,
            &auth_id_bytes,
        )?;
        let header_enc = aead_seal(
            &kdf16(&cmd_key, &[HEADER_KEY, &auth_id_bytes, &conn_nonce]),
            &kdf(&cmd_key, &[HEADER_NONCE, &auth_id_bytes, &conn_nonce])[..12],
            &header,
            &auth_id_bytes,
        )?;

        // 5. 发送：[AuthID 16B][EncLen 2+16B][ConnNonce 8B][EncHeader len+16B]
        let mut out = Vec::with_capacity(16 + 18 + 8 + header_enc.len());
        out.extend_from_slice(&auth_id);
        out.extend_from_slice(&len_enc);
        out.extend_from_slice(&conn_nonce);
        out.extend_from_slice(&header_enc);
        stream.write_all(&out).await?;

        // 6. 响应方向密钥。
        let resp_key = sha256_trunc(&req_key);
        let resp_iv = sha256_trunc(&req_iv);
        let mut resp_nonce = [0u8; 12];
        resp_nonce.copy_from_slice(&resp_iv[..12]);

        let mut req_nonce = [0u8; 12];
        req_nonce.copy_from_slice(&req_iv[..12]);

        // 7. 读取响应头（1 字节 responseHeader 回显）。
        let mut resp_header_buf = [0u8; 1];
        stream.read_exact(&mut resp_header_buf).await?;
        if resp_header_buf[0] != resp_header {
            anyhow::bail!("vmess response header mismatch");
        }

        Ok(Self {
            stream,
            req_key,
            req_nonce,
            resp_key,
            resp_nonce,
            security: node.security,
        })
    }

    /// 加密双向转发。
    pub async fn relay<C>(self, client: C) -> anyhow::Result<()>
    where
        C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let Self {
            stream,
            req_key,
            mut req_nonce,
            resp_key,
            mut resp_nonce,
            security,
        } = self;
        let (mut client_r, mut client_w) = tokio::io::split(client);
        let (mut ss_r, mut ss_w) = tokio::io::split(stream);

        let up = async move {
            let mut buf = vec![0u8; MAX_CHUNK];
            loop {
                let n = client_r.read(&mut buf).await?;
                if n == 0 {
                    // 终止信号：空 chunk
                    write_chunk(security, &req_key, &mut req_nonce, &mut ss_w, &[]).await?;
                    break;
                }
                write_chunk(security, &req_key, &mut req_nonce, &mut ss_w, &buf[..n]).await?;
                crate::core::TRAFFIC.add_up(n as u64);
            }
            ss_w.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };

        let down = async move {
            let mut buf = vec![0u8; MAX_CHUNK];
            loop {
                let n = read_chunk(security, &resp_key, &mut resp_nonce, &mut ss_r, &mut buf).await?;
                if n == 0 {
                    break;
                }
                client_w.write_all(&buf[..n]).await?;
                crate::core::TRAFFIC.add_down(n as u64);
            }
            client_w.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };

        let (a, b) = tokio::join!(up, down);
        a?;
        b?;
        Ok(())
    }
}

/// 写一个加密 chunk：`[enc_len(2+tag)][enc_payload(len+tag)]`。
async fn write_chunk(
    sec: VmessSecurity,
    key: &[u8; 16],
    nonce: &mut [u8; 12],
    writer: &mut (impl AsyncWriteExt + Unpin),
    plaintext: &[u8],
) -> anyhow::Result<()> {
    let len = (plaintext.len() as u16).to_be_bytes();
    let enc_len = body_seal(sec, key, nonce, &len)?;
    let enc_payload = body_seal(sec, key, nonce, plaintext)?;
    writer.write_all(&enc_len).await?;
    writer.write_all(&enc_payload).await?;
    Ok(())
}

/// 读一个加密 chunk，返回明文长度（0 表示对端关闭/终止信号）。
async fn read_chunk(
    sec: VmessSecurity,
    key: &[u8; 16],
    nonce: &mut [u8; 12],
    reader: &mut (impl AsyncReadExt + Unpin),
    out: &mut [u8],
) -> anyhow::Result<usize> {
    let tag = if sec == VmessSecurity::None { 0 } else { 16 };
    let mut len_cipher = vec![0u8; 2 + tag];
    reader.read_exact(&mut len_cipher).await?;
    let len_plain = if sec == VmessSecurity::None {
        len_cipher
    } else {
        body_open(sec, key, nonce, &len_cipher)?
    };
    let payload_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    if payload_len == 0 {
        return Ok(0);
    }
    let mut payload_cipher = vec![0u8; payload_len + tag];
    reader.read_exact(&mut payload_cipher).await?;
    let payload_plain = if sec == VmessSecurity::None {
        payload_cipher
    } else {
        body_open(sec, key, nonce, &payload_cipher)?
    };
    out[..payload_len].copy_from_slice(&payload_plain);
    Ok(payload_len)
}

fn body_seal(sec: VmessSecurity, key: &[u8; 16], nonce: &mut [u8; 12], plaintext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let result = match sec {
        VmessSecurity::Aes128Gcm => seal::<Aes128Gcm>(key, nonce, plaintext),
        VmessSecurity::ChaCha20Poly1305 => seal::<ChaCha20Poly1305>(key, nonce, plaintext),
        VmessSecurity::None => plaintext.to_vec(),
    };
    if sec != VmessSecurity::None {
        nonce_increment(nonce);
    }
    Ok(result)
}

fn body_open(sec: VmessSecurity, key: &[u8; 16], nonce: &mut [u8; 12], ciphertext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let result = match sec {
        VmessSecurity::Aes128Gcm => open::<Aes128Gcm>(key, nonce, ciphertext)?,
        VmessSecurity::ChaCha20Poly1305 => open::<ChaCha20Poly1305>(key, nonce, ciphertext)?,
        VmessSecurity::None => ciphertext.to_vec(),
    };
    if sec != VmessSecurity::None {
        nonce_increment(nonce);
    }
    Ok(result)
}

// ---------- 底层原语 ----------

/// `CmdKey = MD5(UUID || "c48619fe-...")`。
fn cmd_key(uuid: &[u8; 16]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update(uuid);
    h.update(CMD_KEY_SALT);
    h.finalize().into()
}

/// 嵌套 HMAC-SHA256 KDF（与 Xray 的 `aead.KDF` 语义一致）。
fn kdf(key: &[u8], path: &[&[u8]]) -> Vec<u8> {
    kdf_chain(key, path, path.len())
}

fn kdf16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let r = kdf(key, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&r[..16]);
    out
}

/// 递归构造嵌套 HMAC：第 0 层是 `HMAC-SHA256("VMess AEAD KDF", m)`，
/// 第 i 层用 path[i-1] 作为 HMAC key、上一层 HMAC 作为 inner hash。
fn kdf_chain(msg: &[u8], path: &[&[u8]], depth: usize) -> Vec<u8> {
    if depth == 0 {
        return hmac_sha256(KDF_SALT_PREFIX, msg);
    }
    let p = path[depth - 1];
    let ipad = hmac_pad(p, 0x36);
    let opad = hmac_pad(p, 0x5c);
    let mut inner = ipad;
    inner.extend_from_slice(msg);
    let inner = kdf_chain(&inner, path, depth - 1);
    let mut outer = opad;
    outer.extend_from_slice(&inner);
    kdf_chain(&outer, path, depth - 1)
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn hmac_pad(key: &[u8], pad_byte: u8) -> Vec<u8> {
    let mut k = if key.len() > 64 {
        let mut h = Sha256::new();
        h.update(key);
        h.finalize().to_vec()
    } else {
        key.to_vec()
    };
    k.resize(64, 0);
    for b in &mut k {
        *b ^= pad_byte;
    }
    k
}

fn sha256_trunc(input: &[u8; 16]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(input);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// 生成 16 字节 AuthID：`AES-128-ECB(KDF16(cmdKey, "AES Auth ID Encryption"), [ts 8B][rand 4B][crc32 4B])`。
fn create_auth_id(cmd_key: &[u8; 16], time: i64) -> [u8; 16] {
    let mut buf = [0u8; 16];
    buf[..8].copy_from_slice(&time.to_be_bytes());
    rand::thread_rng().fill_bytes(&mut buf[8..12]);
    let crc = crc32_ieee(&buf[..12]);
    buf[12..16].copy_from_slice(&crc.to_be_bytes());

    let key = kdf16(cmd_key, &[AUTH_ID_ENCRYPTION_KEY]);
    aes_ecb_encrypt(&key, &buf)
}

fn aes_ecb_encrypt(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new_from_slice(key).expect("aes key");
    let mut b = GenericArray::clone_from_slice(block);
    cipher.encrypt_block(&mut b);
    b.into()
}

fn aead_seal(key: &[u8; 16], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> anyhow::Result<Vec<u8>> {
    let cipher = Aes128Gcm::new_from_slice(key).expect("aes key");
    cipher
        .encrypt(nonce.into(), Payload { msg: plaintext, aad })
        .map_err(|_| anyhow::anyhow!("aead seal"))
}

// AAD 场景只用于头部，用 aes-gcm 的 Payload 接口；body 场景 AAD 为空，走 seal/open。
fn seal<C: Aead + KeyInit>(key: &[u8], nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = C::new_from_slice(key).expect("aead key");
    cipher.encrypt(nonce.into(), plaintext).expect("aead encrypt")
}

fn open<C: Aead + KeyInit>(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let cipher = C::new_from_slice(key).expect("aead key");
    cipher
        .decrypt(nonce.into(), ciphertext)
        .map_err(|_| anyhow::anyhow!("aead decrypt"))
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn fnv1a(data: &[u8]) -> u32 {
    let mut hash: u32 = 0x811C_9DC5;
    for &b in data {
        hash ^= b as u32;
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// 与 Xray-core `proxy/vmess/aead/kdf.go` 官方实现生成的向量比对。
    #[test]
    fn kdf_matches_xray() {
        let key = b"0123456789abcdef";
        assert_eq!(
            hex(&kdf(key, &[AUTH_ID_ENCRYPTION_KEY])),
            "ebde3a0b17bf94c86fa140917ec6a0c9773a777693a18a40bb09b38fb9b0b816"
        );
        assert_eq!(
            hex(&kdf(key, &[HEADER_LEN_KEY, b"authiddata", b"nonce123"])),
            "0c6a02c506e057467ecb438a273a1326eb2143b1bd6b54e74d979a6d91739428"
        );
        assert_eq!(
            hex(&kdf(key, &[HEADER_NONCE, b"authiddata", b"nonce123"])),
            "d67b83746bc29ef006274488da5f0b4fbd0fa36c036493f17a39865d255c725a"
        );
    }
}
