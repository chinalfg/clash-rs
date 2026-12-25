//! VMess AEAD 出站协议（Xray/v2fly 兼容）。
//!
//! 参考 Xray-core `proxy/vmess/encoding`、`proxy/vmess/aead` 与 v2fly 协议文档。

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

use super::Target;

type HmacSha256 = Hmac<Sha256>;

/// KDF 域分隔常量。
const KDF_SALT_PREFIX: &[u8] = b"VMess AEAD KDF";
const AUTH_ID_ENCRYPTION_KEY: &[u8] = b"AES Auth ID Encryption";
const HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const HEADER_LEN_NONCE: &[u8] = b"VMess Header AEAD Nonce_Length";
const HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
const HEADER_NONCE: &[u8] = b"VMess Header AEAD Nonce";
const RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const RESP_PAYLOAD_KEY: &[u8] = b"AEAD Resp Header Key";
const RESP_PAYLOAD_IV: &[u8] = b"AEAD Resp Header IV";
const CMD_KEY_SALT: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";

const MAX_CHUNK: usize = 0x3FFF;
/// RequestOptionChunkStream。
const OPTION_CHUNK_STREAM: u8 = 0x01;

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

/// VMess TLS SNI：优先使用显式配置的 sni / servername 覆盖，否则回退服务器地址。
pub(crate) fn effective_sni<'a>(node: &'a VmessNode) -> &'a str {
    node.sni
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(node.server.as_str())
}

/// 构造 TCP HTTP 伪装请求头；对大小写不敏感的同名头去重（精确 `Host` 优先），避免重复 Host 导致服务端拒绝。
pub(crate) fn build_http_masquerade_request(
    http: &crate::config::HttpOpts,
    fallback_host: &str,
) -> String {
    let method = http
        .method
        .as_deref()
        .filter(|m| !m.is_empty() && !m.contains(['\r', '\n', ' ']))
        .unwrap_or("GET");
    let path = http
        .path
        .first()
        .map(String::as_str)
        .filter(|p| !p.is_empty() && !p.contains(['\r', '\n']))
        .unwrap_or("/");
    let mut entries: Vec<(&String, &Vec<String>)> = http.headers.iter().collect();
    entries.sort_by(|a, b| {
        let al = a.0.to_ascii_lowercase();
        let bl = b.0.to_ascii_lowercase();
        al.cmp(&bl).then_with(|| {
            let ae = a.0 == "Host";
            let be = b.0 == "Host";
            be.cmp(&ae).then_with(|| a.0.cmp(b.0))
        })
    });
    let mut seen = std::collections::HashSet::new();
    let mut lines = String::new();
    let mut has_host = false;
    for (k, vs) in entries {
        let kl = k.to_ascii_lowercase();
        if kl.is_empty()
            || k.contains(['\r', '\n', ':'])
            || !seen.insert(kl.clone())
        {
            continue;
        }
        if kl == "host" {
            has_host = true;
        }
        for v in vs {
            if !v.contains(['\r', '\n']) {
                lines.push_str(&format!("{k}: {v}\r\n"));
            }
        }
    }
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    if has_host {
        req.push_str(&lines);
        if !seen.contains("connection") {
            req.push_str("Connection: keep-alive\r\n");
        }
    } else {
        req.push_str(&format!("Host: {fallback_host}\r\n"));
        req.push_str(&lines);
        if !seen.contains("connection") {
            req.push_str("Connection: keep-alive\r\n");
        }
    }
    req.push_str("\r\n");
    req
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
    pub sni: Option<String>,
    pub ws_opts: meta_config::WsOptions,
    pub http_opts: Option<crate::config::HttpOpts>,
    pub xhttp_opts: Option<crate::config::XhttpOpts>,
    pub h2_opts: Option<crate::config::H2Opts>,
    pub grpc_opts: Option<crate::config::GrpcOpts>,
    pub http_upgrade_opts: Option<crate::config::HttpUpgradeOpts>,
    pub alpn: Vec<String>,
    pub client_fingerprint: Option<String>,
    pub shadow_tls_opts: Option<crate::config::ShadowTlsOpts>,
}

/// 已建立、完成 VMess 握手的连接。
pub struct VmessConn {
    stream: meta_protocol::BoxStream,
    // 请求方向（客户端 -> 服务器）
    req_key: [u8; 16],
    req_iv: [u8; 16],
    req_count: u16,
    // 响应方向（服务器 -> 客户端）
    resp_header: u8,
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    resp_count: u16,
    security: VmessSecurity,
}

impl VmessConn {
    pub async fn connect(node: &VmessNode, target: &Target) -> anyhow::Result<Self> {
        Self::connect_cmd(node, target, 0x01).await
    }

    /// 直连建 VMess 隧道，command: 0x01=TCP，0x02=UDP。
    pub async fn connect_cmd(
        node: &VmessNode,
        target: &Target,
        command: u8,
    ) -> anyhow::Result<Self> {
        if node.network.eq_ignore_ascii_case("xhttp") {
            let security = super::Security {
                tls: node.tls,
                skip_cert_verify: node.skip_cert_verify,
                sni: effective_sni(node).to_string(),
                alpn: node.alpn.clone(),
                client_fingerprint: node.client_fingerprint.clone(),
                reality_opts: None,
                shadow_tls_opts: node.shadow_tls_opts.clone(),
            };
            let opts = node.xhttp_opts.clone().unwrap_or_default();
            let (up, download, hint) =
                super::xhttp_legs(&node.server, node.port, &opts, &security);
            let stream = super::xhttp::connect(up, download, hint).await?;
            return Self::connect_over_transport_cmd(stream, node, target, command).await;
        }
        let base = tokio::net::TcpStream::connect((node.server.as_str(), node.port)).await?;
        Self::connect_over_cmd(Box::new(base), node, target, command).await
    }

    /// 在已有流上建 VMess 隧道（relay 链式转发用；TLS 已由 connect() 叠加，
    /// 经前一跳时若 node.tls 则在此叠加）。
    pub async fn connect_over(
        base: meta_protocol::BoxStream,
        node: &VmessNode,
        target: &Target,
    ) -> anyhow::Result<Self> {
        Self::connect_over_cmd(base, node, target, 0x01).await
    }

    pub async fn connect_over_cmd(
        base: meta_protocol::BoxStream,
        node: &VmessNode,
        target: &Target,
        command: u8,
    ) -> anyhow::Result<Self> {
        let tls_name = effective_sni(node);
        // ShadowTLS 包装替代 TLS 层（与 mihomo 一致）；无 shadow 时按 tls 开关。
        let shadow_enabled = node
            .shadow_tls_opts
            .as_ref()
            .map(|o| o.enabled())
            .unwrap_or(false);
        let base: meta_protocol::BoxStream = if shadow_enabled {
            super::shadowtls::wrap(
                base,
                node.shadow_tls_opts.as_ref().unwrap(),
                tls_name,
                node.client_fingerprint.as_deref(),
            )
            .await?
        } else if node.tls && !node.network.eq_ignore_ascii_case("xhttp") {
            let kind = super::transport::TransportKind::parse(Some(&node.network))?;
            let alpn: Vec<String> = match kind.alpn() {
                Some(a) => a,
                None => node.alpn.clone(),
            };
            let (stream, negotiated) = super::tls::connect_any_alpn(
                base,
                tls_name,
                node.skip_cert_verify,
                &alpn,
                false,
            )
            .await?;
            if matches!(
                kind,
                super::transport::TransportKind::H2 | super::transport::TransportKind::Grpc
            ) {
                if let Some(n) = negotiated.as_deref() {
                    if n != "h2" {
                        anyhow::bail!("vmess {} transport requires ALPN h2, server negotiated {n}", node.network);
                    }
                }
            }
            Box::new(stream)
        } else {
            base
        };
        if node.network.eq_ignore_ascii_case("xhttp") {
            // relay 单流只能 stream-one；TLS 在此叠加（shadow 已替代时不再叠）。
            let (base, ver) = if shadow_enabled {
                (base, super::xhttp::HttpVer::Http1)
            } else if node.tls {
                let alpn: Vec<String> = if node.alpn.is_empty() {
                    vec!["h2".to_string(), "http/1.1".to_string()]
                } else {
                    node.alpn.clone()
                };
                if alpn.iter().any(|a| a == "h3") && !alpn.iter().any(|a| a == "h2" || a == "http/1.1") {
                    anyhow::bail!("xhttp over HTTP/3 (alpn h3) is not supported");
                }
                let (stream, negotiated) = super::tls::connect_any_alpn(
                    base,
                    tls_name,
                    node.skip_cert_verify,
                    &alpn,
                    false,
                )
                .await?;
                let ver = if negotiated.as_deref() == Some("h2") {
                    super::xhttp::HttpVer::Http2
                } else {
                    super::xhttp::HttpVer::Http1
                };
                (Box::new(stream) as meta_protocol::BoxStream, ver)
            } else {
                (base, super::xhttp::HttpVer::Http1)
            };
            let opts = node.xhttp_opts.clone().unwrap_or_default();
            let leg = super::xhttp::Leg {
                dial: super::xhttp::unused_dial(),
                host: opts
                    .host
                    .clone()
                    .filter(|v| !v.trim().is_empty())
                    .unwrap_or_else(|| tls_name.to_string()),
                scheme: if node.tls { "https".to_string() } else { "http".to_string() },
                opts,
                pool_key: None,
            };
            let hint = if node.tls {
                super::xhttp::AutoHint::Tls
            } else {
                super::xhttp::AutoHint::Plain
            };
            let stream = super::xhttp::connect_over_single(base, ver, &leg, hint).await?;
            return Self::connect_over_transport_cmd(stream, node, target, command).await;
        }
        let mut base = base;
        if node.http_opts.is_some() || node.network.eq_ignore_ascii_case("http") {
            // TCP HTTP 伪装：发 HTTP 请求后立刻继续 VMess 握手，
            // 服务端响应头在后台桥接任务里读掉（等它会死锁）。
            let default_opts = crate::config::HttpOpts::default();
            let http = node.http_opts.as_ref().unwrap_or(&default_opts);
            let req = build_http_masquerade_request(http, tls_name);
            base.write_all(req.as_bytes()).await?;
            base.flush().await?;
            let (mut rd, mut wr) = tokio::io::split(base);
            let (client, server) = tokio::io::duplex(64 * 1024);
            let (mut server_rd, mut server_wr) = tokio::io::split(server);
            // 上行立刻转发（VMess 头不能等响应头，否则死锁）。
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut server_rd, &mut wr).await;
                let _ = wr.shutdown().await;
            });
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(1024);
                let mut chunk = [0u8; 1024];
                loop {
                    match rd.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                let extra = buf.split_off(pos + 4);
                                if !extra.is_empty() && server_wr.write_all(&extra).await.is_err() { return; }
                                break;
                            }
                            if buf.len() > 32 * 1024 { return; }
                        }
                    }
                }
                let _ = tokio::io::copy(&mut rd, &mut server_wr).await;
                let _ = server_wr.shutdown().await;
            });
            base = Box::new(client);
        }
        let kind = super::transport::TransportKind::parse(Some(&node.network))?;
        let stream: meta_protocol::BoxStream = match kind {
            super::transport::TransportKind::Tcp
            | super::transport::TransportKind::HttpMasquerade => Box::new(base),
            super::transport::TransportKind::Ws => {
                let authority = format!("{}:{}", tls_name, node.port);
                let (ws, _) = meta_protocol::websocket::connect(
                    Box::new(base) as meta_protocol::BoxStream,
                    &authority,
                    &node.ws_opts,
                    &[],
                )
                .await?;
                ws
            }
            super::transport::TransportKind::H2
            | super::transport::TransportKind::Grpc
            | super::transport::TransportKind::HttpUpgrade => {
                let opts = super::transport::TransportOpts {
                    kind: Some(kind),
                    ws_opts: None,
                    h2_opts: node.h2_opts.clone(),
                    grpc_opts: node.grpc_opts.clone(),
                    http_upgrade_opts: node.http_upgrade_opts.clone(),
                };
                let authority = match kind {
                    super::transport::TransportKind::HttpUpgrade => {
                        format!("{}:{}", tls_name, node.port)
                    }
                    _ => tls_name.to_string(),
                };
                let scheme = if node.tls || shadow_enabled { "https" } else { "http" };
                // 直连拨号的 grpc 池复用在 dial_transport 路径处理；此处
                // base 已是既有流（relay/直连 TCP），不跨流复用。
                super::transport::apply(Box::new(base), &opts, &authority, scheme, None).await?
            }
            super::transport::TransportKind::Xhttp => unreachable!("xhttp handled above"),
        };
        Self::connect_over_transport_cmd(stream, node, target, command).await
    }

    /// 在已建立的传输流上做 VMess TCP 握手。
    pub async fn connect_over_transport(
        stream: meta_protocol::BoxStream,
        node: &VmessNode,
        target: &Target,
    ) -> anyhow::Result<Self> {
        Self::connect_over_transport_cmd(stream, node, target, 0x01).await
    }

    /// VMess 握手，command: 0x01=TCP，0x02=UDP（每 chunk 一个数据报）。
    pub async fn connect_over_transport_cmd(
        mut stream: meta_protocol::BoxStream,
        node: &VmessNode,
        target: &Target,
        command: u8,
    ) -> anyhow::Result<Self> {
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
        header.push(OPTION_CHUNK_STREAM); // Option: 分块流
        let sec_byte = match node.security {
            VmessSecurity::Aes128Gcm => 0x03,
            VmessSecurity::ChaCha20Poly1305 => 0x04,
            VmessSecurity::None => 0x05,
        };
        header.push(sec_byte); // P(高4位=0) | Security(低4位)
        header.push(0x00); // Reserved
        header.push(command); // Command: 1=TCP 2=UDP
        // VMess 地址格式为 [PORT 2B][ATYP][ADDR]：ATYP 1=IPv4、2=域名、3=IPv6。
        header.extend_from_slice(&target.port.to_be_bytes());
        match target.host.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(v4)) => {
                header.push(0x01);
                header.extend_from_slice(&v4.octets());
            }
            Ok(std::net::IpAddr::V6(v6)) => {
                header.push(0x03);
                header.extend_from_slice(&v6.octets());
            }
            Err(_) => {
                let host = target.host.as_bytes();
                let len = host.len().min(255);
                header.push(0x02);
                header.push(len as u8);
                header.extend_from_slice(&host[..len]);
            }
        }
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
        // WebSocket 流的写入会先暂存成帧，必须 flush 才会真正发出。
        stream.flush().await?;

        // 6. 响应方向密钥：Key = SHA256(key)[:16]，IV = SHA256(iv)[:16]。
        let resp_key = sha256_trunc(&req_key);
        let resp_iv = sha256_trunc(&req_iv);

        Ok(Self {
            stream,
            req_key,
            req_iv,
            req_count: 0,
            resp_header,
            resp_key,
            resp_iv,
            resp_count: 0,
            security: node.security,
        })
    }

    /// UDP 数据报会话：拆成读写两半（command=2 握手后使用）。
    pub fn into_udp(self) -> (VmessUdpWriter, VmessUdpReader) {
        let (reader, writer) = tokio::io::split(self.stream);
        (
            VmessUdpWriter {
                writer,
                security: self.security,
                req_key: self.req_key,
                req_iv: self.req_iv,
                req_count: self.req_count,
            },
            VmessUdpReader {
                reader,
                security: self.security,
                resp_header: self.resp_header,
                resp_key: self.resp_key,
                resp_iv: self.resp_iv,
                resp_count: self.resp_count,
                header_read: false,
            },
        )
    }

    /// 加密双向转发。
    pub async fn relay<C>(self, client: C) -> anyhow::Result<()>
    where
        C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let Self {
            stream,
            req_key,
            req_iv,
            mut req_count,
            resp_header,
            resp_key,
            resp_iv,
            mut resp_count,
            security,
        } = self;
        let (mut client_r, mut client_w) = tokio::io::split(client);
        let (mut ss_r, mut ss_w) = tokio::io::split(stream);

        let up = async move {
            let mut buf = vec![0u8; MAX_CHUNK];
            loop {
                let n = client_r.read(&mut buf).await?;
                if n == 0 {
                    // 终止信号：空 chunk（仅 16 字节 tag）。
                    write_chunk(security, &req_key, &req_iv, &mut req_count, &mut ss_w, &[])
                        .await?;
                    break;
                }
                write_chunk(
                    security,
                    &req_key,
                    &req_iv,
                    &mut req_count,
                    &mut ss_w,
                    &buf[..n],
                )
                .await?;
                crate::core::TRAFFIC.add_up(n as u64);
            }
            ss_w.shutdown().await?;
            Ok::<_, anyhow::Error>(())
        };

        let down = async move {
            // 响应头按需读取：服务端可能在收到首个请求数据后才回写响应头。
            read_response_header(&mut ss_r, &resp_key, &resp_iv, resp_header).await?;
            loop {
                let chunk =
                    read_chunk(security, &resp_key, &resp_iv, &mut resp_count, &mut ss_r).await?;
                if chunk.is_empty() {
                    break;
                }
                client_w.write_all(&chunk).await?;
                crate::core::TRAFFIC.add_down(chunk.len() as u64);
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

/// VMess UDP 写半：每个数据报写成一个 chunk。
pub struct VmessUdpWriter {
    writer: tokio::io::WriteHalf<meta_protocol::BoxStream>,
    security: VmessSecurity,
    req_key: [u8; 16],
    req_iv: [u8; 16],
    req_count: u16,
}

impl VmessUdpWriter {
    pub async fn write_packet(&mut self, payload: &[u8]) -> anyhow::Result<()> {
        if payload.len() > MAX_CHUNK {
            anyhow::bail!("vmess udp packet too large: {}", payload.len());
        }
        write_chunk(
            self.security,
            &self.req_key,
            &self.req_iv,
            &mut self.req_count,
            &mut self.writer,
            payload,
        )
        .await
    }
}

/// VMess UDP 读半：每个 chunk 是一个数据报；响应头惰性读取。
pub struct VmessUdpReader {
    reader: tokio::io::ReadHalf<meta_protocol::BoxStream>,
    security: VmessSecurity,
    resp_header: u8,
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    resp_count: u16,
    header_read: bool,
}

impl VmessUdpReader {
    pub async fn read_packet(&mut self) -> anyhow::Result<Vec<u8>> {
        if !self.header_read {
            read_response_header(
                &mut self.reader,
                &self.resp_key,
                &self.resp_iv,
                self.resp_header,
            )
            .await?;
            self.header_read = true;
        }
        loop {
            let chunk = read_chunk(
                self.security,
                &self.resp_key,
                &self.resp_iv,
                &mut self.resp_count,
                &mut self.reader,
            )
            .await?;
            if chunk.is_empty() {
                anyhow::bail!("vmess udp session closed by server");
            }
            return Ok(chunk);
        }
    }
}

/// 读取并校验 AEAD 响应头（加密长度 + 加密负载）。
async fn read_response_header(
    stream: &mut (impl AsyncReadExt + Unpin),
    resp_key: &[u8; 16],
    resp_iv: &[u8; 16],
    expect_header: u8,
) -> anyhow::Result<()> {
    let mut len_enc = [0u8; 18];
    stream.read_exact(&mut len_enc).await?;
    let len_plain = open::<Aes128Gcm>(
        &kdf16(resp_key, &[RESP_LEN_KEY]),
        &kdf(resp_iv, &[RESP_LEN_IV])[..12],
        &len_enc,
    )
    .map_err(|_| anyhow::anyhow!("vmess response header length decrypt failed"))?;
    if len_plain.len() < 2 {
        anyhow::bail!("vmess response header length invalid");
    }
    let header_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;
    if !(4..=4096).contains(&header_len) {
        anyhow::bail!("vmess response header length out of range: {header_len}");
    }
    let mut header_enc = vec![0u8; header_len + 16];
    stream.read_exact(&mut header_enc).await?;
    let header_plain = open::<Aes128Gcm>(
        &kdf16(resp_key, &[RESP_PAYLOAD_KEY]),
        &kdf(resp_iv, &[RESP_PAYLOAD_IV])[..12],
        &header_enc,
    )
    .map_err(|_| anyhow::anyhow!("vmess response header decrypt failed"))?;
    if header_plain.len() < 4 || header_plain[0] != expect_header {
        anyhow::bail!("vmess response header mismatch");
    }
    Ok(())
}

/// 写一个加密 chunk：`[总长度 2B 明文 BE][密文 + tag]`。
async fn write_chunk(
    sec: VmessSecurity,
    key: &[u8; 16],
    iv: &[u8; 16],
    count: &mut u16,
    writer: &mut (impl AsyncWriteExt + Unpin),
    plaintext: &[u8],
) -> anyhow::Result<()> {
    let tag = if sec == VmessSecurity::None { 0 } else { 16 };
    let sealed = body_seal(sec, key, iv, count, plaintext)?;
    let total = plaintext.len() + tag;
    let mut frame = Vec::with_capacity(2 + sealed.len());
    frame.extend_from_slice(&(total as u16).to_be_bytes());
    frame.extend_from_slice(&sealed);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// 读一个加密 chunk；返回空 Vec 表示终止块。
async fn read_chunk(
    sec: VmessSecurity,
    key: &[u8; 16],
    iv: &[u8; 16],
    count: &mut u16,
    reader: &mut (impl AsyncReadExt + Unpin),
) -> anyhow::Result<Vec<u8>> {
    let tag = if sec == VmessSecurity::None { 0 } else { 16 };
    let mut len_buf = [0u8; 2];
    reader.read_exact(&mut len_buf).await?;
    let payload_len = u16::from_be_bytes(len_buf) as usize;
    if payload_len == tag {
        return Ok(Vec::new());
    }
    if payload_len < tag {
        anyhow::bail!("invalid vmess chunk length: {payload_len}");
    }
    let mut cipher = vec![0u8; payload_len];
    reader.read_exact(&mut cipher).await?;
    if sec == VmessSecurity::None {
        return Ok(cipher);
    }
    let nonce = chunk_nonce(iv, *count);
    *count = count.wrapping_add(1);
    match sec {
        VmessSecurity::Aes128Gcm => open::<Aes128Gcm>(key, &nonce, &cipher),
        VmessSecurity::ChaCha20Poly1305 => {
            let k = chacha_key(key);
            open::<ChaCha20Poly1305>(&k, &nonce, &cipher)
        }
        VmessSecurity::None => unreachable!(),
    }
}

/// 与 Xray `GenerateChunkNonce` 一致：前 2 字节写入大端计数器，其余取 IV[2..12]。
fn chunk_nonce(iv: &[u8; 16], count: u16) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[0..2].copy_from_slice(&count.to_be_bytes());
    nonce[2..12].copy_from_slice(&iv[2..12]);
    nonce
}

/// ChaCha20-Poly1305 的 32 字节密钥：MD5(key) || MD5(MD5(key))。
fn chacha_key(key: &[u8; 16]) -> [u8; 32] {
    let first = Md5::digest(key);
    let second = Md5::digest(first);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

fn body_seal(
    sec: VmessSecurity,
    key: &[u8; 16],
    iv: &[u8; 16],
    count: &mut u16,
    plaintext: &[u8],
) -> anyhow::Result<Vec<u8>> {
    if sec == VmessSecurity::None {
        return Ok(plaintext.to_vec());
    }
    let nonce = chunk_nonce(iv, *count);
    *count = count.wrapping_add(1);
    let result = match sec {
        VmessSecurity::Aes128Gcm => seal::<Aes128Gcm>(key, &nonce, plaintext),
        VmessSecurity::ChaCha20Poly1305 => {
            let k = chacha_key(key);
            seal::<ChaCha20Poly1305>(&k, &nonce, plaintext)
        }
        VmessSecurity::None => unreachable!(),
    };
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

    #[test]
    fn chunk_nonce_matches_xray() {
        let iv = [0x11u8; 16];
        let n0 = chunk_nonce(&iv, 0);
        assert_eq!(&n0[..2], &[0, 0]);
        assert_eq!(&n0[2..], &iv[2..12]);
        let n258 = chunk_nonce(&iv, 258);
        assert_eq!(&n258[..2], &[1, 2]);
        assert_eq!(&n258[2..], &iv[2..12]);
    }

    #[test]
    fn chacha_key_matches_xray() {
        let key = *b"0123456789abcdef";
        let k = chacha_key(&key);
        let first = Md5::digest(key);
        let second = Md5::digest(first);
        assert_eq!(&k[..16], first.as_slice());
        assert_eq!(&k[16..], second.as_slice());
    }
}


#[cfg(test)]
mod masquerade_tests {
    use super::*;

    #[test]
    fn http_request_dedups_host_case_insensitively() {
        let mut headers = std::collections::HashMap::new();
        headers.insert("host".to_string(), vec!["old.example.com".to_string()]);
        headers.insert("Host".to_string(), vec!["front.example.com".to_string()]);
        let opts = crate::config::HttpOpts {
            method: Some("GET".into()),
            path: vec!["/m".into()],
            headers,
        };
        let req = build_http_masquerade_request(&opts, "fallback.example.com");
        assert_eq!(req.matches("Host:").count() + req.matches("host:").count(), 1, "{req}");
        assert!(req.contains("Host: front.example.com\r\n"), "{req}");
        assert!(!req.contains("old.example.com"), "{req}");
        assert_eq!(req.matches("Connection:").count(), 1);
    }

    #[test]
    fn http_request_fallback_host_and_empty_opts() {
        let opts = crate::config::HttpOpts::default();
        let req = build_http_masquerade_request(&opts, "front.example.com");
        assert!(req.starts_with("GET / HTTP/1.1\r\n"), "{req}");
        assert!(req.contains("Host: front.example.com\r\n"), "{req}");
    }
}
