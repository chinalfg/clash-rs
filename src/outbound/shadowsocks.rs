//! Shadowsocks AEAD 出站（SIP004）。

use std::net::IpAddr;

use bytes::{BufMut, BytesMut};
use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::crypto::{evp_bytes_to_key, hkdf_sha1, nonce_increment, CipherKind};
use super::Target;

/// SS AEAD 单个 chunk 的最大明文长度（长度字段为 2 字节，最高两位有约定语义）。
const MAX_CHUNK: usize = 0x3FFF;

/// SS 插件传输参数。
#[derive(Debug, Clone)]
pub enum SsPlugin {
    /// v2ray-plugin websocket（mux:true 走 mux.cool 多路）。
    V2ray {
        host: String,
        path: String,
        tls: bool,
        skip_cert_verify: bool,
        mux: bool,
        headers: std::collections::HashMap<String, String>,
        http_upgrade: bool,
        http_upgrade_fast_open: bool,
    },
    /// shadow-tls v1/v2/v3 伪装包装。
    ShadowTls(super::shadowtls::ShadowTlsParams),
}

/// Shadowsocks 节点连接参数。
pub struct SsNode {
    pub server: String,
    pub port: u16,
    pub cipher: CipherKind,
    pub password: String,
    pub plugin: Option<SsPlugin>,
}

/// 一个方向（加密或解密）的 AEAD 状态。
struct Direction {
    key: Vec<u8>,
    nonce: [u8; 12],
}

/// 已建立、完成 SS 握手的加密隧道。
pub struct SsConn {
    stream: meta_protocol::BoxStream,
    cipher: CipherKind,
    enc: Direction,
    /// 解密方向状态；首读时先读服务端 salt 派生子密钥后初始化。
    dec: Option<Direction>,
    master_key: Vec<u8>,
}

/// 在 base 流上叠加 SS 插件传输（v2ray-plugin WS/mux.cool 或 shadow-tls），
/// SS AEAD 与 SS2022 共用。
pub async fn apply_plugin(
    stream: meta_protocol::BoxStream,
    plugin: &Option<SsPlugin>,
    port: u16,
) -> anyhow::Result<meta_protocol::BoxStream> {
    match plugin {
        Some(SsPlugin::V2ray {
            host,
            path,
            tls,
            skip_cert_verify,
            mux,
            headers,
            http_upgrade,
            http_upgrade_fast_open,
        }) => {
            let base: meta_protocol::BoxStream = if *tls {
                let alpn = vec!["http/1.1".to_string()];
                Box::new(
                    super::tls::connect_any_alpn(stream, host, *skip_cert_verify, &alpn, false)
                        .await?
                        .0,
                )
            } else {
                stream
            };
            let mut ws_opts = meta_config::WsOptions {
                path: path.clone(),
                v2ray_http_upgrade: *http_upgrade,
                v2ray_http_upgrade_fast_open: *http_upgrade_fast_open,
                ..Default::default()
            };
            ws_opts.headers.insert("Host".to_string(), host.clone());
            for (k, v) in headers {
                if !k.eq_ignore_ascii_case("host") {
                    ws_opts.headers.insert(k.clone(), v.clone());
                }
            }
            let authority = format!("{}:{}", host, port);
            let (ws, _) =
                meta_protocol::websocket::connect(base, &authority, &ws_opts, &[]).await?;
            if *mux {
                Ok(super::transport::mux_cool(ws))
            } else {
                Ok(ws)
            }
        }
        Some(SsPlugin::ShadowTls(params)) => {
            super::shadowtls::wrap_params(stream, params).await
        }
        None => Ok(stream),
    }
}

impl SsConn {
    /// 连接 SS 服务器，完成握手，并请求连接 `target`。
    pub async fn connect(node: &SsNode, target: &Target) -> anyhow::Result<Self> {
        let stream = crate::net::tcp_connect((node.server.as_str(), node.port)).await?;
        Self::connect_over(Box::new(stream), node, target).await
    }

    /// 在已有流上建 SS 隧道（relay 链式转发用）。
    pub async fn connect_over(
        stream: meta_protocol::BoxStream,
        node: &SsNode,
        target: &Target,
    ) -> anyhow::Result<Self> {
        let mut stream = apply_plugin(stream, &node.plugin, node.port).await?;

        let key_len = node.cipher.key_len();
        let master_key = evp_bytes_to_key(node.password.as_bytes(), key_len);

        // 随机 salt，派生 per-connection 子密钥。
        let mut salt = vec![0u8; key_len];
        rand::thread_rng().fill_bytes(&mut salt);
        let subkey = hkdf_sha1(&master_key, &salt, b"ss-subkey", key_len);

        // 发送 salt。
        stream.write_all(&salt).await?;

        // 首个 chunk：目标地址（明文），用加密方向 nonce=0 起加密。
        let addr = encode_addr(target);
        let mut enc = Direction {
            key: subkey.clone(),
            nonce: [0u8; 12],
        };
        let first_chunk = encrypt_chunk(node.cipher, &mut enc, &addr);
        stream.write_all(&first_chunk).await?;
        // WebSocket 流的写入会先暂存成帧，必须 flush 才会真正发出。
        stream.flush().await?;

        Ok(Self {
            stream,
            cipher: node.cipher,
            enc,
            dec: None,
            master_key,
        })
    }

    /// 在客户端与 SS 隧道之间做加密双向转发。
    pub async fn relay<C>(self, client: C) -> anyhow::Result<()>
    where
        C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let SsConn {
            stream,
            cipher,
            mut enc,
            mut dec,
            master_key,
        } = self;
        let (mut client_r, mut client_w) = tokio::io::split(client);
        let (mut ss_r, mut ss_w) = tokio::io::split(stream);

        // 客户端 -> SS：读明文，加密，写入。
        let up = async move {
            let mut buf = vec![0u8; MAX_CHUNK];
            loop {
                let n = client_r.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let chunk = encrypt_chunk(cipher, &mut enc, &buf[..n]);
                ss_w.write_all(&chunk).await?;
                ss_w.flush().await?;
                crate::core::TRAFFIC.add_up(n as u64);
            }
            ss_w.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };

        // SS -> 客户端：读密文，解密，写入。
        let down = async move {
            let mut buf = vec![0u8; MAX_CHUNK];
            loop {
                if dec.is_none() {
                    // 服务端 salt：派生解密方向子密钥（与上行 salt 独立）。
                    let mut salt = vec![0u8; cipher.key_len()];
                    ss_r.read_exact(&mut salt).await?;
                    dec = Some(Direction {
                        key: hkdf_sha1(&master_key, &salt, b"ss-subkey", cipher.key_len()),
                        nonce: [0u8; 12],
                    });
                }
                let n = read_decrypted(cipher, dec.as_mut().unwrap(), &mut ss_r, &mut buf).await?;
                if n == 0 {
                    break;
                }
                client_w.write_all(&buf[..n]).await?;
                crate::core::TRAFFIC.add_down(n as u64);
            }
            client_w.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };

        let up = tokio::spawn(up);
        let down = tokio::spawn(down);

        // 任一方向结束（EOF 或错误）即结束整个转发。
        let (a, b) = tokio::join!(up, down);
        a??;
        b??;
        Ok(())
    }
}

/// 加密一个 chunk：返回 `[enc_len(2+tag)][enc_payload(len+tag)]`。
fn encrypt_chunk(cipher: CipherKind, dir: &mut Direction, plaintext: &[u8]) -> Vec<u8> {
    let len = (plaintext.len() as u16).to_be_bytes();

    let enc_len = cipher.encrypt(&dir.key, &dir.nonce, &len);
    nonce_increment(&mut dir.nonce);

    let enc_payload = cipher.encrypt(&dir.key, &dir.nonce, plaintext);
    nonce_increment(&mut dir.nonce);

    let mut out = BytesMut::with_capacity(enc_len.len() + enc_payload.len());
    out.put_slice(&enc_len);
    out.put_slice(&enc_payload);
    out.to_vec()
}

/// 从 SS 流解密出一个 chunk 的明文，返回明文字节数（0 表示对端关闭）。
async fn read_decrypted(
    cipher: CipherKind,
    dir: &mut Direction,
    reader: &mut (impl AsyncReadExt + Unpin),
    out: &mut [u8],
) -> anyhow::Result<usize> {
    let tag_len = cipher.tag_len();

    // 读长度密文（2 + tag）。
    let mut len_cipher = vec![0u8; 2 + tag_len];
    reader.read_exact(&mut len_cipher).await?;
    let len_plain = cipher.decrypt(&dir.key, &dir.nonce, &len_cipher)?;
    nonce_increment(&mut dir.nonce);
    let payload_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;

    if payload_len == 0 {
        return Ok(0);
    }

    // 读 payload 密文（payload_len + tag）。
    let mut payload_cipher = vec![0u8; payload_len + tag_len];
    reader.read_exact(&mut payload_cipher).await?;
    let payload_plain = cipher.decrypt(&dir.key, &dir.nonce, &payload_cipher)?;
    nonce_increment(&mut dir.nonce);

    out[..payload_len].copy_from_slice(&payload_plain);
    Ok(payload_len)
}

/// 编码 SS 目标地址：`[ATYP][ADDR][PORT]`。
fn encode_addr(target: &Target) -> Vec<u8> {
    let mut buf = Vec::with_capacity(1 + 256 + 2);
    match target.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            buf.push(0x01);
            buf.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            buf.push(0x04);
            buf.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            buf.push(0x03);
            let b = target.host.as_bytes();
            buf.push(b.len() as u8);
            buf.extend_from_slice(b);
        }
    }
    buf.extend_from_slice(&target.port.to_be_bytes());
    buf
}
