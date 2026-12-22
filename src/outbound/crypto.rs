//! Shadowsocks AEAD 所需的加密原语：密钥派生与 nonce 递增。

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use md5::{Digest, Md5};
use sha1::Sha1;

/// 支持的 AEAD 加密套件。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherKind {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl CipherKind {
    /// 从 Clash 配置里的 `cipher` 字段解析。
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "aes-128-gcm" => Some(Self::Aes128Gcm),
            "aes-256-gcm" => Some(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    /// 主密钥与盐的长度。
    pub fn key_len(&self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm => 32,
            Self::ChaCha20Poly1305 => 32,
        }
    }

    pub fn tag_len(&self) -> usize {
        16
    }

    pub fn encrypt(&self, key: &[u8], nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
        match self {
            Self::Aes128Gcm => seal::<Aes128Gcm>(key, nonce, plaintext),
            Self::Aes256Gcm => seal::<Aes256Gcm>(key, nonce, plaintext),
            Self::ChaCha20Poly1305 => seal::<ChaCha20Poly1305>(key, nonce, plaintext),
        }
    }

    pub fn decrypt(&self, key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> anyhow::Result<Vec<u8>> {
        match self {
            Self::Aes128Gcm => open::<Aes128Gcm>(key, nonce, ciphertext),
            Self::Aes256Gcm => open::<Aes256Gcm>(key, nonce, ciphertext),
            Self::ChaCha20Poly1305 => open::<ChaCha20Poly1305>(key, nonce, ciphertext),
        }
    }
}

fn seal<C: Aead + KeyInit>(key: &[u8], nonce: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = C::new_from_slice(key).expect("valid key length");
    cipher
        .encrypt(nonce.into(), plaintext)
        .expect("aead encrypt")
}

fn open<C: Aead + KeyInit>(key: &[u8], nonce: &[u8], ciphertext: &[u8]) -> anyhow::Result<Vec<u8>> {
    let cipher = C::new_from_slice(key).expect("valid key length");
    cipher
        .decrypt(nonce.into(), ciphertext)
        .map_err(|_| anyhow::anyhow!("aead decrypt failed"))
}

/// OpenSSL 风格的 EVP_BytesToKey（SS 使用无盐版本，MD5 迭代）。
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len);
    let mut prev: Vec<u8> = Vec::new();
    while key.len() < key_len {
        let mut hasher = Md5::new();
        hasher.update(&prev);
        hasher.update(password);
        let digest = hasher.finalize();
        prev = digest.to_vec();
        key.extend_from_slice(&prev);
    }
    key.truncate(key_len);
    key
}

/// Shadowsocks AEAD 使用的 HKDF-SHA1 子密钥派生（RFC 5869）。
///
/// 参数：`ikm` 为主密钥（EVP_BytesToKey 派生），`salt` 为随机盐，
/// `info` 固定为 "ss-subkey"。
pub fn hkdf_sha1(ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Vec<u8> {
    type HmacSha1 = Hmac<Sha1>;

    // Extract：prk = HMAC-SHA1(salt, ikm)。
    let prk = if salt.is_empty() {
        let mut mac = <HmacSha1 as Mac>::new_from_slice(&[0u8; 20]).expect("hmac key");
        mac.update(ikm);
        mac.finalize().into_bytes().to_vec()
    } else {
        let mut mac = <HmacSha1 as Mac>::new_from_slice(salt).expect("hmac key");
        mac.update(ikm);
        mac.finalize().into_bytes().to_vec()
    };

    // Expand：T(1) || T(2) || ...，T(i) = HMAC-SHA1(prk, T(i-1) || info || i)。
    let mut okm = Vec::with_capacity(out_len);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < out_len {
        let mut mac = <HmacSha1 as Mac>::new_from_slice(&prk).expect("hmac key");
        mac.update(&t);
        mac.update(info);
        mac.update(&[counter]);
        t = mac.finalize().into_bytes().to_vec();
        okm.extend_from_slice(&t);
        counter = counter.wrapping_add(1);
    }
    okm.truncate(out_len);
    okm
}

/// 对 12 字节 nonce 做小端加一（SS AEAD 每个 chunk 递增一次）。
pub fn nonce_increment(nonce: &mut [u8]) {
    for b in nonce.iter_mut() {
        *b = b.wrapping_add(1);
        if *b != 0 {
            break;
        }
    }
}
