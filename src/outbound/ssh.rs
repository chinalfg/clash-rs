//! SSH 出站协议（russh 客户端，direct-tcpip 通道转发）。
//!
//! 字段语义与 mihomo 一致：
//! - `private-key` 含 `PRIVATE KEY` 时按内联密钥文本解析，否则按文件路径
//!   读取（支持 `~` 前缀）；`private-key-passphrase` 解密私钥。
//! - 认证顺序：公钥优先，其次密码（密码失败再试 keyboard-interactive）。
//! - `host-key` 为空不校验主机密钥；非空时逐条比对（authorized_keys 行、
//!   base64 公钥 blob 或 `SHA256:` 指纹均可），不匹配拒绝连接。
//! - `host-key-algorithms` 非空时作为主机密钥算法偏好列表。
//! - 同一节点共享一条 SSH 连接多路复用 channel，断线后自动重连一次。
//! - UDP 不支持（SSH 无 UDP 转发），由 udp 层明确报错。

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use rand::RngCore;
use russh::client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::{
    decode_secret_key, load_secret_key, parse_public_key_base64, Algorithm, HashAlg, PrivateKey,
    PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate,
};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;

use super::Target;
use crate::config::Proxy;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub struct SshNode {
    pub server: String,
    pub port: u16,
    pub username: String,
    pub password: Option<String>,
    pub private_key: Option<String>,
    pub private_key_passphrase: Option<String>,
    pub host_key: Vec<String>,
    pub host_key_algorithms: Vec<String>,
}

impl SshNode {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.username.trim().is_empty() {
            anyhow::bail!("ssh node requires username");
        }
        if self.password.as_deref().is_none_or(|p| p.is_empty())
            && self.private_key.as_deref().is_none_or(|k| k.trim().is_empty())
        {
            anyhow::bail!("ssh node requires password or private-key");
        }
        // 提前校验 host-key / 算法名，配置错误在拨号前明确报错。
        for entry in &self.host_key {
            parse_host_key(entry)?;
        }
        for alg in &self.host_key_algorithms {
            Algorithm::new(alg.trim())
                .map_err(|_| anyhow::anyhow!("invalid ssh host-key-algorithm: {alg}"))?;
        }
        Ok(())
    }

    fn cache_key(&self) -> String {
        let mut h = Sha256::new();
        for part in [
            self.server.as_str(),
            &self.port.to_string(),
            self.username.as_str(),
            self.password.as_deref().unwrap_or_default(),
            self.private_key.as_deref().unwrap_or_default(),
            self.private_key_passphrase.as_deref().unwrap_or_default(),
            &self.host_key.join("\n"),
            &self.host_key_algorithms.join(","),
        ] {
            h.update(part.as_bytes());
            h.update([0]);
        }
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
}

pub fn node_from_proxy(proxy: &Proxy) -> Option<anyhow::Result<SshNode>> {
    match proxy {
        Proxy::Ssh {
            server,
            port,
            username,
            password,
            private_key,
            private_key_passphrase,
            host_key,
            host_key_algorithms,
            ..
        } => {
            let node = SshNode {
                server: server.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
                private_key: private_key.clone(),
                private_key_passphrase: private_key_passphrase.clone(),
                host_key: host_key.clone(),
                host_key_algorithms: host_key_algorithms.clone(),
            };
            Some(node.validate().map(|_| node))
        }
        _ => None,
    }
}

/// 解析一条 host-key 配置：指纹 / authorized_keys 行 / base64 blob。
enum HostKeyPin {
    Fingerprint(String),
    Key(PublicKey),
}

fn parse_host_key(entry: &str) -> anyhow::Result<HostKeyPin> {
    let entry = entry.trim();
    if entry.is_empty() {
        anyhow::bail!("ssh host-key entry is empty");
    }
    if let Some(fp) = entry.strip_prefix("SHA256:") {
        return Ok(HostKeyPin::Fingerprint(format!(
            "SHA256:{}",
            fp.trim_end_matches('=')
        )));
    }
    // authorized_keys 行：<算法> <base64> [注释]
    let mut parts = entry.split_whitespace();
    if let (Some(alg), Some(_)) = (parts.next(), parts.next()) {
        if alg.starts_with("ssh-") || alg.starts_with("ecdsa-") || alg.starts_with("sk-") {
            let key = PublicKey::from_openssh(entry)
                .map_err(|e| anyhow::anyhow!("invalid ssh host-key: {e}"))?;
            return Ok(HostKeyPin::Key(key));
        }
    }
    let key = parse_public_key_base64(entry)
        .map_err(|e| anyhow::anyhow!("invalid ssh host-key: {e}"))?;
    Ok(HostKeyPin::Key(key))
}

struct ClientHandler {
    pins: Vec<HostKeyPin>,
}

impl client::Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        if self.pins.is_empty() {
            return Ok(true);
        }
        let presented = server_public_key.public_key();
        let fingerprint = presented.fingerprint(HashAlg::Sha256).to_string();
        let fingerprint = fingerprint.trim_end_matches('=');
        for pin in &self.pins {
            match pin {
                HostKeyPin::Fingerprint(fp) => {
                    if fp == fingerprint {
                        return Ok(true);
                    }
                }
                HostKeyPin::Key(key) => {
                    if key.key_data() == presented.key_data() {
                        return Ok(true);
                    }
                }
            }
        }
        tracing::warn!(
            "ssh host key mismatch: server presented {} {}",
            presented.algorithm(),
            fingerprint
        );
        Ok(false)
    }
}

fn load_private_key(node: &SshNode) -> anyhow::Result<Option<PrivateKey>> {
    let Some(raw) = node.private_key.as_deref().filter(|k| !k.trim().is_empty()) else {
        return Ok(None);
    };
    let passphrase = node.private_key_passphrase.as_deref();
    let key = if raw.contains("PRIVATE KEY") {
        decode_secret_key(raw, passphrase)
            .map_err(|e| anyhow::anyhow!("ssh private-key parse failed: {e}"))?
    } else {
        let path = expand_home(raw.trim());
        load_secret_key(&path, passphrase)
            .map_err(|e| anyhow::anyhow!("ssh private-key load {path} failed: {e}"))?
    };
    Ok(Some(key))
}

fn expand_home(path: &str) -> String {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Ok(home) = std::env::var("HOME") {
            return format!("{home}/{rest}");
        }
    }
    path.to_string()
}

fn client_config(node: &SshNode) -> anyhow::Result<Arc<client::Config>> {
    let mut config = client::Config::default();
    config.inactivity_timeout = None;
    config.keepalive_interval = Some(Duration::from_secs(30));
    config.keepalive_max = 3;
    config.nodelay = true;
    // 与 mihomo 一致：随机 OpenSSH 7.x / 8.x 客户端标识。
    let mut rng = rand::thread_rng();
    config.client_id = russh::SshId::Standard(Cow::Owned(format!(
        "SSH-2.0-OpenSSH_{}.{}",
        7 + rng.next_u32() % 2,
        rng.next_u32() % 10
    )));
    if !node.host_key_algorithms.is_empty() {
        let mut algs = Vec::new();
        for name in &node.host_key_algorithms {
            algs.push(
                Algorithm::new(name.trim())
                    .map_err(|_| anyhow::anyhow!("invalid ssh host-key-algorithm: {name}"))?,
            );
        }
        config.preferred.key = Cow::Owned(algs);
    }
    Ok(Arc::new(config))
}

async fn authenticate(handle: &mut Handle<ClientHandler>, node: &SshNode) -> anyhow::Result<()> {
    let mut errors: Vec<String> = Vec::new();
    if let Some(key) = load_private_key(node)? {
        let hash_alg = if key.algorithm().is_rsa() {
            match handle.best_supported_rsa_hash().await {
                Ok(Some(hash)) => hash,
                _ => Some(HashAlg::Sha256),
            }
        } else {
            None
        };
        let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
        match handle.authenticate_publickey(&node.username, key).await {
            Ok(AuthResult::Success) => return Ok(()),
            Ok(AuthResult::Failure { .. }) => errors.push("publickey rejected".into()),
            Err(e) => errors.push(format!("publickey auth error: {e}")),
        }
    }
    if let Some(password) = node.password.as_deref().filter(|p| !p.is_empty()) {
        match handle
            .authenticate_password(&node.username, password)
            .await
        {
            Ok(AuthResult::Success) => return Ok(()),
            Ok(AuthResult::Failure { .. }) => errors.push("password rejected".into()),
            Err(e) => errors.push(format!("password auth error: {e}")),
        }
        // 部分服务端只开 keyboard-interactive，用密码回答全部提示。
        match authenticate_keyboard_interactive(handle, node, password).await {
            Ok(true) => return Ok(()),
            Ok(false) => errors.push("keyboard-interactive rejected".into()),
            Err(e) => errors.push(format!("keyboard-interactive error: {e}")),
        }
    }
    anyhow::bail!("ssh authentication failed: {}", errors.join("; "))
}

async fn authenticate_keyboard_interactive(
    handle: &mut Handle<ClientHandler>,
    node: &SshNode,
    password: &str,
) -> anyhow::Result<bool> {
    let mut response = handle
        .authenticate_keyboard_interactive_start(&node.username, None::<String>)
        .await?;
    for _ in 0..8 {
        match response {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let answers = prompts.iter().map(|_| password.to_string()).collect();
                response = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await?;
            }
        }
    }
    Ok(false)
}

async fn connect_handle(
    node: &SshNode,
    via: Option<meta_protocol::BoxStream>,
) -> anyhow::Result<Handle<ClientHandler>> {
    node.validate()?;
    let pins = node
        .host_key
        .iter()
        .map(|e| parse_host_key(e))
        .collect::<anyhow::Result<Vec<_>>>()?;
    let handler = ClientHandler { pins };
    let config = client_config(node)?;
    let mut handle = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
        match via {
            Some(stream) => client::connect_stream(config, stream, handler).await,
            None => {
                let tcp = crate::net::tcp_connect((node.server.as_str(), node.port))
                    .await
                    .map_err(russh::Error::IO)?;
                let _ = tcp.set_nodelay(true);
                client::connect_stream(config, tcp, handler).await
            }
        }
    })
    .await
    .map_err(|_| anyhow::anyhow!("ssh handshake timed out"))?
    .map_err(|e| anyhow::anyhow!("ssh connect failed: {e}"))?;
    tokio::time::timeout(HANDSHAKE_TIMEOUT, authenticate(&mut handle, node))
        .await
        .map_err(|_| anyhow::anyhow!("ssh authentication timed out"))??;
    Ok(handle)
}

fn cache() -> &'static Mutex<HashMap<String, Arc<Handle<ClientHandler>>>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Arc<Handle<ClientHandler>>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

async fn open_channel(
    handle: &Handle<ClientHandler>,
    target: &Target,
) -> anyhow::Result<meta_protocol::BoxStream> {
    let channel = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        handle.channel_open_direct_tcpip(target.host.clone(), target.port as u32, "127.0.0.1", 0),
    )
    .await
    .map_err(|_| anyhow::anyhow!("ssh direct-tcpip open timed out"))?
    .map_err(|e| anyhow::anyhow!("ssh direct-tcpip open failed: {e}"))?;
    Ok(Box::new(channel.into_stream()))
}

/// 建立 SSH direct-tcpip 通道到 target（共享连接，断线自动重连一次）。
pub async fn connect(node: &SshNode, target: &Target) -> anyhow::Result<meta_protocol::BoxStream> {
    node.validate()?;
    let key = node.cache_key();
    let cached = cache().lock().ok().and_then(|map| map.get(&key).cloned());
    if let Some(handle) = cached {
        if !handle.is_closed() {
            match open_channel(&handle, target).await {
                Ok(stream) => return Ok(stream),
                Err(e) => {
                    tracing::debug!("ssh cached connection failed, reconnecting: {e:#}");
                }
            }
        }
        if let Ok(mut map) = cache().lock() {
            map.remove(&key);
        }
    }
    let handle = Arc::new(connect_handle(node, None).await?);
    let stream = open_channel(&handle, target).await?;
    if let Ok(mut map) = cache().lock() {
        map.insert(key, handle);
    }
    Ok(stream)
}

/// 在已有流（relay 前一跳）之上建立 SSH 连接（不进缓存）。
pub async fn connect_over(
    via: meta_protocol::BoxStream,
    node: &SshNode,
    target: &Target,
) -> anyhow::Result<meta_protocol::BoxStream> {
    let handle = connect_handle(node, Some(via)).await?;
    // channel 流持有 session 引用，handle 本身需存活到流结束：
    // into_stream 的 ChannelCloseOnDrop 持有 channel，session 任务由
    // russh 内部持有 sender；为保险把 handle 泄漏进流包装。
    let stream = open_channel(&handle, target).await?;
    Ok(Box::new(KeepAliveStream {
        inner: stream,
        _handle: handle,
    }))
}

struct KeepAliveStream {
    inner: meta_protocol::BoxStream,
    _handle: Handle<ClientHandler>,
}

impl tokio::io::AsyncRead for KeepAliveStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for KeepAliveStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::RngCore as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 测试用 CryptoRng（rand_core 0.10 不再提供 OsRng）。
    struct TestRng;

    impl russh::keys::ssh_key::rand_core::TryRng for TestRng {
        type Error = std::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Ok(rand::thread_rng().next_u32())
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Ok(rand::thread_rng().next_u64())
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            rand::thread_rng().fill_bytes(dst);
            Ok(())
        }
    }

    impl russh::keys::ssh_key::rand_core::TryCryptoRng for TestRng {}

    fn node(port: u16) -> SshNode {
        SshNode {
            server: "127.0.0.1".into(),
            port,
            username: "user".into(),
            password: Some("pass".into()),
            private_key: None,
            private_key_passphrase: None,
            host_key: vec![],
            host_key_algorithms: vec![],
        }
    }

    #[test]
    fn host_key_parsing_forms() {
        // 生成一对 ed25519 主机密钥，验证三种 pin 形式。
        let key = PrivateKey::random(&mut TestRng, Algorithm::Ed25519).unwrap();
        let public = key.public_key().clone();
        let openssh = public.to_openssh().unwrap();
        assert!(matches!(parse_host_key(&openssh).unwrap(), HostKeyPin::Key(_)));
        let blob = openssh.split_whitespace().nth(1).unwrap().to_string();
        assert!(matches!(parse_host_key(&blob).unwrap(), HostKeyPin::Key(_)));
        let fp = public.fingerprint(HashAlg::Sha256).to_string();
        assert!(matches!(parse_host_key(&fp).unwrap(), HostKeyPin::Fingerprint(_)));
        assert!(parse_host_key("not-a-key!!!").is_err());
    }

    #[test]
    fn validate_requires_credentials() {
        let mut n = node(22);
        n.password = None;
        assert!(n.validate().is_err());
        n.private_key = Some("/tmp/id".into());
        assert!(n.validate().is_ok());
        n.host_key_algorithms = vec!["bogus-alg".into()];
        assert!(n.validate().is_err());
    }

    /// russh 服务端假冒 SSH 服务器：密码认证 + direct-tcpip 回显。
    #[tokio::test]
    async fn fake_server_direct_tcpip_echo() {
        #[derive(Clone)]
        struct Server;
        impl russh::server::Server for Server {
            type Handler = Self;
            fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self {
                Self
            }
        }
        impl russh::server::Handler for Server {
            type Error = russh::Error;

            async fn auth_password(
                &mut self,
                user: &str,
                password: &str,
            ) -> Result<russh::server::Auth, Self::Error> {
                if user == "user" && password == "pass" {
                    Ok(russh::server::Auth::Accept)
                } else {
                    Ok(russh::server::Auth::reject())
                }
            }

            async fn channel_open_direct_tcpip(
                &mut self,
                channel: russh::Channel<russh::server::Msg>,
                host_to_connect: &str,
                port_to_connect: u32,
                _originator_address: &str,
                _originator_port: u32,
                reply: russh::server::ChannelOpenHandle,
                _session: &mut russh::server::Session,
            ) -> Result<(), Self::Error> {
                assert_eq!(host_to_connect, "example.com");
                assert_eq!(port_to_connect, 80);
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let mut buf = [0u8; 4];
                    if stream.read_exact(&mut buf).await.is_ok() {
                        let _ = stream.write_all(b"pong").await;
                        let _ = stream.flush().await;
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                });
                Ok(())
            }
        }

        let host_key = PrivateKey::random(&mut TestRng, Algorithm::Ed25519).unwrap();
        let host_public = host_key.public_key().to_openssh().unwrap();
        let mut config = russh::server::Config::default();
        config.auth_rejection_time = Duration::from_millis(10);
        config.auth_rejection_time_initial = Some(Duration::from_millis(0));
        config.keys = vec![host_key];
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let mut server = Server;
            let running =
                russh::server::Server::run_on_socket(&mut server, Arc::new(config), &listener);
            let _ = running.await;
        });

        // 正确 host-key pin + 密码认证 + 通道回显。
        let mut n = node(addr.port());
        n.host_key = vec![host_public];
        n.host_key_algorithms = vec!["ssh-ed25519".into()];
        let target = Target { host: "example.com".into(), port: 80 };
        let mut stream = connect(&n, &target).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        drop(stream);

        // 错误 host-key pin 必须拒绝。
        let other = PrivateKey::random(&mut TestRng, Algorithm::Ed25519).unwrap();
        let mut bad = node(addr.port());
        bad.host_key = vec![other.public_key().to_openssh().unwrap()];
        assert!(connect(&bad, &target).await.is_err());

        // 错误密码必须拒绝。
        let mut wrong = node(addr.port());
        wrong.password = Some("wrong".into());
        assert!(connect(&wrong, &target).await.is_err());

        server_task.abort();
    }
}
