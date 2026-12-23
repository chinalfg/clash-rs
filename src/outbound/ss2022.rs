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
        let stream = TcpStream::connect((node.server.as_str(), node.port)).await?;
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
        let _ = conn.read_chunk().await?; // variable response header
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
}
