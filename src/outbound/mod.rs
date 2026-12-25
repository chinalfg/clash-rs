//! 出站协议模块：负责按选中的节点连接到目标，返回可转发的字节流。

pub mod cns;
pub mod crypto;
pub mod direct;
pub mod hysteria2;
pub mod tuic;
pub mod http;
pub mod shadowsocks;
pub mod socks5;
pub mod ss2022;
pub mod tls;
pub mod trojan;
pub mod vless;
pub mod vmess;
pub mod wireguard;

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::config::{PluginOpts, Proxy};

/// 校验 ss plugin 配置并转成出站参数。仅支持 v2ray-plugin websocket、mux:false。
pub fn ss_plugin(
    plugin: &Option<String>,
    opts: &Option<PluginOpts>,
    server: &str,
) -> anyhow::Result<Option<shadowsocks::SsPlugin>> {
    let Some(name) = plugin.as_deref().map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    if !name.eq_ignore_ascii_case("v2ray-plugin") {
        anyhow::bail!("unsupported ss plugin: {name} (only v2ray-plugin websocket)");
    }
    let opts = opts.clone().unwrap_or_default();
    let mode = opts.mode.as_deref().unwrap_or("websocket");
    if !mode.eq_ignore_ascii_case("websocket") {
        anyhow::bail!("unsupported v2ray-plugin mode: {mode} (only websocket)");
    }
    if opts.mux {
        anyhow::bail!("v2ray-plugin mux:true is not supported (set mux: false)");
    }
    Ok(Some(shadowsocks::SsPlugin {
        host: opts
            .host
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| server.to_string()),
        path: opts
            .path
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "/".to_string()),
        tls: opts.tls,
        skip_cert_verify: opts.skip_cert_verify,
    }))
}

/// 目标地址（可能是域名或 IP）。
#[derive(Debug, Clone)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

/// 统一的出站字节流（明文 TCP、TLS 隧道或 BoringSSL 高级协议栈）。
pub enum ProxyStream {
    Tcp(TcpStream),
    Tls(tokio_rustls::client::TlsStream<TcpStream>),
    Meta(meta_protocol::BoxStream),
    Quic(hysteria2::QuicStream),
    Tuic(tuic::TuicStream),
    /// 任意已握手流（relay 链式转发 / TLS 叠加后）。
    Boxed(meta_protocol::BoxStream),
}

impl AsyncRead for ProxyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_read(cx, buf),
            Self::Meta(s) => Pin::new(s).poll_read(cx, buf),
            Self::Quic(s) => Pin::new(s).poll_read(cx, buf),
            Self::Tuic(s) => Pin::new(s).poll_read(cx, buf),
            Self::Boxed(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ProxyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tls(s) => Pin::new(s).poll_write(cx, buf),
            Self::Meta(s) => Pin::new(s).poll_write(cx, buf),
            Self::Quic(s) => Pin::new(s).poll_write(cx, buf),
            Self::Tuic(s) => Pin::new(s).poll_write(cx, buf),
            Self::Boxed(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(s).poll_flush(cx),
            Self::Meta(s) => Pin::new(s).poll_flush(cx),
            Self::Quic(s) => Pin::new(s).poll_flush(cx),
            Self::Tuic(s) => Pin::new(s).poll_flush(cx),
            Self::Boxed(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(s).poll_shutdown(cx),
            Self::Meta(s) => Pin::new(s).poll_shutdown(cx),
            Self::Quic(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tuic(s) => Pin::new(s).poll_shutdown(cx),
            Self::Boxed(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// 编码目标地址为 `[ATYP][ADDR][PORT]`，供 SOCKS5 / Shadowsocks / VMess / VLESS / Trojan 使用。
pub fn encode_target_addr(target: &Target) -> Vec<u8> {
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

/// 解析 UUID 字符串为 16 字节。
pub fn parse_uuid(s: &str) -> anyhow::Result<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        anyhow::bail!("invalid uuid: {s}");
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)?;
    }
    Ok(out)
}

/// 写入 VMess/VLESS 目标地址 `[AddrType][Addr][Port]`。
pub fn write_socks_addr(out: &mut Vec<u8>, target: &Target) {
    out.extend_from_slice(&encode_target_addr(target));
}

/// 建立到代理服务器的连接，可选包一层 TLS。
pub async fn connect_server(
    server: &str,
    port: u16,
    use_tls: bool,
    skip_cert_verify: bool,
) -> anyhow::Result<ProxyStream> {
    let tcp = TcpStream::connect((server, port)).await?;
    if use_tls {
        Ok(ProxyStream::Tls(tls::connect(tcp, server, skip_cert_verify).await?))
    } else {
        Ok(ProxyStream::Tcp(tcp))
    }
}

/// 通过 BoringSSL 协议栈建立 VLESS 连接，支持 Reality / XTLS Vision / 浏览器 TLS 指纹。
async fn connect_vless_meta(proxy: &Proxy, target: &Target) -> anyhow::Result<meta_protocol::BoxStream> {
    let (server, port) = proxy
        .server_addr()
        .ok_or_else(|| anyhow::anyhow!("expected VLESS proxy"))?;
    let mp = vless_meta_config(proxy)?;
    let mt = meta_protocol::Target::new(target.host.clone(), target.port)?;
    let tcp = TcpStream::connect((server.as_str(), port)).await?;
    meta_protocol::vless::connect(tcp, &mp, &mt, 1).await
}

/// 把 VLESS 节点转成 meta-config 的 Proxy（高级栈配置构造，connect 与 relay 共用）。
fn vless_meta_config(proxy: &Proxy) -> anyhow::Result<meta_config::Proxy> {
    let Proxy::Vless {
        name,
        server,
        port,
        uuid,
        tls,
        skip_cert_verify,
        udp,
        flow,
        servername,
        sni,
        alpn,
        client_fingerprint,
        reality_opts,
        network,
        ws_opts,
    } = proxy
    else {
        anyhow::bail!("expected VLESS proxy");
    };
    let mut doc = serde_yaml::Mapping::new();
    doc.insert("name".into(), name.clone().into());
    doc.insert("type".into(), "vless".into());
    doc.insert("server".into(), server.clone().into());
    doc.insert("port".into(), (*port as u64).into());
    doc.insert("uuid".into(), uuid.clone().into());
    doc.insert("tls".into(), (*tls).into());
    doc.insert("skip-cert-verify".into(), (*skip_cert_verify).into());
    doc.insert("udp".into(), (*udp).into());
    if let Some(f) = flow {
        doc.insert("flow".into(), f.clone().into());
    }
    if let Some(s) = servername {
        doc.insert("servername".into(), s.clone().into());
    }
    if let Some(s) = sni {
        doc.insert("sni".into(), s.clone().into());
    }
    if !alpn.is_empty() {
        doc.insert(
            "alpn".into(),
            serde_yaml::Value::Sequence(alpn.iter().cloned().map(Into::into).collect()),
        );
    }
    if let Some(fp) = client_fingerprint {
        doc.insert("client-fingerprint".into(), fp.clone().into());
    }
    if let Some(ro) = reality_opts {
        let mut r = serde_yaml::Mapping::new();
        r.insert("public-key".into(), ro.public_key.clone().into());
        // meta-config 的 Reality.short_id 是必填 String；订阅里 null 时按空 short-id 处理。
        r.insert(
            "short-id".into(),
            ro.short_id.clone().unwrap_or_default().into(),
        );
        doc.insert("reality-opts".into(), serde_yaml::Value::Mapping(r));
    }
    if let Some(n) = network {
        doc.insert("network".into(), n.clone().into());
    }
    if let Some(w) = ws_opts {
        doc.insert(
            "ws-opts".into(),
            serde_yaml::to_value(w.to_meta()).unwrap_or(serde_yaml::Value::Null),
        );
    }
    Ok(serde_yaml::from_value(serde_yaml::Value::Mapping(doc))?)
}

/// VLESS 高级栈在已有流上连接（relay 用）。
async fn connect_vless_meta_over(
    proxy: &Proxy,
    target: &Target,
    via: meta_protocol::BoxStream,
) -> anyhow::Result<meta_protocol::BoxStream> {
    let mp = vless_meta_config(proxy)?;
    let mt = meta_protocol::Target::new(target.host.clone(), target.port)?;
    meta_protocol::vless::connect(via, &mp, &mt, 1).await
}

/// 出站连接：直连/SOCKS5/HTTP/VLESS/Trojan 握手后为明文流，Shadowsocks/VMess 为加密隧道。
pub enum OutboundConn {
    Plain(ProxyStream),
    Shadowsocks(shadowsocks::SsConn),
    Shadowsocks2022(ss2022::Ss2022Conn),
    Vmess(vmess::VmessConn),
    /// `type: dns` 出站：把 TCP:53 的 DNS 查询交给内置 DNS 或上游 DNS。
    DnsHijack,
    /// WireGuard 隧道内的 TCP 流。
    Wireguard(wireguard::WgStream),
}

impl OutboundConn {
    /// 在客户端与出站连接之间做双向转发。
    pub async fn relay<C>(self, mut client: C) -> anyhow::Result<()>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        crate::core::TRAFFIC.conn_open();
        let result = match self {
            OutboundConn::Plain(mut stream) => {
                // 实时计数：/traffic 速率不依赖连接关闭。
                let mut client = CountingStream { inner: client };
                let _ = tokio::io::copy_bidirectional(&mut client, &mut stream).await?;
                client.inner.shutdown().await.ok();
                Ok(())
            }
            OutboundConn::Shadowsocks(ss) => ss.relay(client).await,
            OutboundConn::Shadowsocks2022(ss) => ss.relay(client).await,
            OutboundConn::Vmess(vm) => vm.relay(client).await,
            OutboundConn::DnsHijack => relay_dns_hijack(client).await,
            OutboundConn::Wireguard(mut stream) => {
                let mut client = CountingStream { inner: client };
                let _ = tokio::io::copy_bidirectional(&mut client, &mut stream).await?;
                Ok(())
            }
        };
        crate::core::TRAFFIC.conn_close();
        result
    }
}

/// 客户端流计数包装：从客户端读到的是上行，写入客户端的是下行。
struct CountingStream<C> {
    inner: C,
}

impl<C: AsyncRead + Unpin> AsyncRead for CountingStream<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.get_mut().inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &result {
            let n = buf.filled().len().saturating_sub(before);
            if n > 0 {
                crate::core::TRAFFIC.add_up(n as u64);
            }
        }
        result
    }
}

impl<C: AsyncWrite + Unpin> AsyncWrite for CountingStream<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.get_mut().inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &result {
            if *n > 0 {
                crate::core::TRAFFIC.add_down(*n as u64);
            }
        }
        result
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl OutboundConn {
    /// 把已建立的出站连接变成一条普通字节流（relay 前一跳用）。
    /// 加密隧道通过 duplex 桥接，转发任务在后台运行。
    pub fn into_boxed_stream(self) -> meta_protocol::BoxStream {
        match self {
            OutboundConn::Plain(stream) => Box::new(stream),
            other => {
                let (client, server) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    let _ = other.relay(server).await;
                });
                Box::new(client)
            }
        }
    }
}

/// relay 链式连接：依次经链中节点转发，最后一跳连到 target。
pub async fn connect_relay(chain: &[Proxy], target: &Target) -> anyhow::Result<OutboundConn> {
    let mut iter = chain.iter().peekable();
    let first = iter
        .next()
        .ok_or_else(|| anyhow::anyhow!("relay chain is empty"))?;
    // 第一跳的目标是第二跳的服务器（无第二跳则直达 target）。
    let first_target = match iter.peek() {
        Some(next) => server_target(next)?,
        None => target.clone(),
    };
    let mut conn = connect_outbound(first, &first_target).await?;
    while let Some(hop) = iter.next() {
        let hop_target = match iter.peek() {
            Some(next) => server_target(next)?,
            None => target.clone(),
        };
        conn = connect_outbound_via(hop, &hop_target, conn.into_boxed_stream()).await?;
    }
    Ok(conn)
}

fn server_target(proxy: &Proxy) -> anyhow::Result<Target> {
    proxy
        .server_addr()
        .map(|(host, port)| Target { host, port })
        .ok_or_else(|| anyhow::anyhow!("relay hop {} has no server address", proxy.name()))
}

/// 在已有流（前一跳隧道）之上建立到 target 的出站连接。
/// QUIC/UDP 类协议（Hysteria2/TUIC/WireGuard）无法在 TCP 流上叠加，明确报错。
pub async fn connect_outbound_via(
    proxy: &Proxy,
    target: &Target,
    via: meta_protocol::BoxStream,
) -> anyhow::Result<OutboundConn> {
    match proxy {
        Proxy::Direct { .. } => Ok(OutboundConn::Plain(ProxyStream::Boxed(via))),
        Proxy::Socks5 {
            username, password, ..
        } => {
            let node = socks5::Socks5Node {
                server: String::new(),
                port: 0,
                username: username.clone(),
                password: password.clone(),
            };
            let stream = socks5::handshake(via, &node, target).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(stream)))
        }
        Proxy::Http {
            username,
            password,
            headers,
            path,
            del_host,
            ..
        } => {
            let node = http::HttpNode {
                server: String::new(),
                port: 0,
                username: username.clone(),
                password: password.clone(),
                headers: headers.clone(),
                path: path.clone(),
                del_host: *del_host,
            };
            let stream = http::handshake(via, &node, target).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(stream)))
        }
        Proxy::Trojan {
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            ..
        } => {
            let node = trojan::TrojanNode {
                server: server.clone(),
                port: *port,
                password: password.clone(),
                sni: sni.clone(),
                skip_cert_verify: *skip_cert_verify,
            };
            Ok(OutboundConn::Plain(trojan::connect_over(via, &node, target).await?))
        }
        Proxy::Vless {
            tls,
            skip_cert_verify,
            server,
            reality_opts,
            flow,
            client_fingerprint,
            alpn,
            servername,
            ..
        } => {
            let advanced = reality_opts.is_some()
                || flow.is_some()
                || client_fingerprint.is_some()
                || !alpn.is_empty()
                || servername.is_some();
            if advanced {
                return Ok(OutboundConn::Plain(ProxyStream::Meta(
                    connect_vless_meta_over(proxy, target, via).await?,
                )));
            }
            let base: meta_protocol::BoxStream = if *tls {
                Box::new(tls::connect_any(via, server, *skip_cert_verify).await?)
            } else {
                via
            };
            let node = vless::VlessNode {
                server: server.clone(),
                port: 0,
                uuid: match proxy {
                    Proxy::Vless { uuid, .. } => uuid.clone(),
                    _ => String::new(),
                },
                tls: *tls,
                skip_cert_verify: *skip_cert_verify,
            };
            Ok(OutboundConn::Plain(vless::handshake(base, &node, target).await?))
        }
        Proxy::Shadowsocks { .. } | Proxy::Vmess { .. } => {
            connect_encrypted_via(proxy, target, via).await
        }
        Proxy::Cns { .. } => {
            let node = cns::node_from_proxy(proxy).expect("cns node");
            let stream = cns::handshake(via, &node, target, false).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(Box::new(stream))))
        }
        Proxy::Hysteria2 { name, .. } | Proxy::Tuic { name, .. } | Proxy::Wireguard { name, .. } => {
            anyhow::bail!(
                "relay: {name} is UDP/QUIC based and cannot be chained over a TCP stream (use it as the first hop)"
            )
        }
        Proxy::Dns { .. } => anyhow::bail!("relay: dns outbound cannot be a relay hop"),
        Proxy::Unsupported { name, kind } => {
            anyhow::bail!("unsupported proxy protocol: {name} ({kind})")
        }
    }
}

/// SS / SS2022 / VMess 在已有流上建加密隧道。
async fn connect_encrypted_via(
    proxy: &Proxy,
    target: &Target,
    via: meta_protocol::BoxStream,
) -> anyhow::Result<OutboundConn> {
    match proxy {
        Proxy::Shadowsocks {
            server,
            port,
            cipher,
            password,
            plugin,
            plugin_opts,
            ..
        } => {
            if let Some(method) = ss2022::Ss2022Method::from_name(cipher) {
                if plugin.is_some() {
                    anyhow::bail!("ss2022 with plugin is not supported");
                }
                let psk_list = ss2022::decode_master_keys(password, method.salt_len)?;
                let master_key = psk_list
                    .last()
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("ss2022 empty password"))?;
                let node = ss2022::Ss2022Node {
                    server: server.clone(),
                    port: *port,
                    method,
                    master_key,
                    psk_list,
                };
                return Ok(OutboundConn::Shadowsocks2022(
                    ss2022::Ss2022Conn::connect_over(via, &node, target).await?,
                ));
            }
            let cipher_kind = crypto::CipherKind::from_name(cipher)
                .ok_or_else(|| anyhow::anyhow!("unsupported ss cipher: {cipher}"))?;
            let node = shadowsocks::SsNode {
                server: server.clone(),
                port: *port,
                cipher: cipher_kind,
                password: password.clone(),
                plugin: ss_plugin(plugin, plugin_opts, server)?,
            };
            Ok(OutboundConn::Shadowsocks(
                shadowsocks::SsConn::connect_over(via, &node, target).await?,
            ))
        }
        Proxy::Vmess {
            server,
            port,
            uuid,
            security,
            tls,
            skip_cert_verify,
            network,
            servername,
            sni,
            ws_opts,
            http_opts,
            ..
        } => {
            let sni_override = sni
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .or_else(|| servername.as_deref().map(str::trim).filter(|v| !v.is_empty()))
                .map(str::to_string);
            let node = vmess::VmessNode {
                server: server.clone(),
                port: *port,
                uuid: uuid.clone(),
                security: vmess::VmessSecurity::from_name(security),
                tls: *tls,
                skip_cert_verify: *skip_cert_verify,
                network: network.clone().unwrap_or_else(|| "tcp".to_string()),
                sni: sni_override,
                ws_opts: ws_opts.as_ref().map(|o| o.to_meta()).unwrap_or_default(),
                http_opts: http_opts.clone(),
            };
            Ok(OutboundConn::Vmess(
                vmess::VmessConn::connect_over(via, &node, target).await?,
            ))
        }
        _ => anyhow::bail!("not an encrypted outbound"),
    }
}

/// TCP DNS 查询（2 字节长度前缀）转发到内置 DNS 监听，失败时退回公共 DNS。
async fn relay_dns_hijack<C>(mut client: C) -> anyhow::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
    let upstreams = ["127.0.0.1:1053", "223.5.5.5:53"];
    loop {
        let mut len_buf = [0u8; 2];
        if client.read_exact(&mut len_buf).await.is_err() {
            break;
        }
        let len = u16::from_be_bytes(len_buf) as usize;
        if len == 0 {
            break;
        }
        let mut query = vec![0u8; len];
        client.read_exact(&mut query).await?;
        let mut answered = false;
        for up in upstreams {
            if sock.send_to(&query, up).await.is_err() {
                continue;
            }
            let mut resp = vec![0u8; 65535];
            if let Ok(Ok((n, _))) = tokio::time::timeout(
                std::time::Duration::from_secs(2),
                sock.recv_from(&mut resp),
            )
            .await
            {
                client.write_all(&(n as u16).to_be_bytes()).await?;
                client.write_all(&resp[..n]).await?;
                answered = true;
                break;
            }
        }
        if !answered {
            break;
        }
    }
    Ok(())
}

/// 根据节点配置建立到目标地址的出站连接。
pub async fn connect_outbound(proxy: &Proxy, target: &Target) -> anyhow::Result<OutboundConn> {
    match proxy {
        Proxy::Direct { .. } => Ok(OutboundConn::Plain(ProxyStream::Tcp(
            direct::connect(target).await?,
        ))),
        Proxy::Dns { .. } => Ok(OutboundConn::DnsHijack),
        Proxy::Shadowsocks {
            server,
            port,
            cipher,
            password,
            plugin,
            plugin_opts,
            ..
        } => {
            if let Some(method) = ss2022::Ss2022Method::from_name(cipher) {
                if plugin.is_some() {
                    anyhow::bail!("ss2022 with plugin is not supported");
                }
                let psk_list = ss2022::decode_master_keys(password, method.salt_len)?;
                let master_key = psk_list
                    .last()
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("ss2022 empty password"))?;
                let node = ss2022::Ss2022Node {
                    server: server.clone(),
                    port: *port,
                    method,
                    master_key,
                    psk_list,
                };
                return Ok(OutboundConn::Shadowsocks2022(
                    ss2022::Ss2022Conn::connect(&node, target).await?,
                ));
            }
            let cipher = crypto::CipherKind::from_name(cipher)
                .ok_or_else(|| anyhow::anyhow!("unsupported ss cipher: {cipher}"))?;
            let node = shadowsocks::SsNode {
                server: server.clone(),
                port: *port,
                cipher,
                password: password.clone(),
                plugin: ss_plugin(plugin, plugin_opts, server)?,
            };
            Ok(OutboundConn::Shadowsocks(
                shadowsocks::SsConn::connect(&node, target).await?,
            ))
        }
        Proxy::Socks5 {
            server,
            port,
            username,
            password,
            ..
        } => {
            let node = socks5::Socks5Node {
                server: server.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
            };
            Ok(OutboundConn::Plain(ProxyStream::Tcp(
                socks5::connect(&node, target).await?,
            )))
        }
        Proxy::Http {
            server,
            port,
            username,
            password,
            headers,
            path,
            del_host,
            ..
        } => {
            let node = http::HttpNode {
                server: server.clone(),
                port: *port,
                username: username.clone(),
                password: password.clone(),
                headers: headers.clone(),
                path: path.clone(),
                del_host: *del_host,
            };
            Ok(OutboundConn::Plain(ProxyStream::Tcp(
                http::connect(&node, target).await?,
            )))
        }
        Proxy::Vmess {
            server,
            port,
            uuid,
            security,
            tls,
            skip_cert_verify,
            network,
            servername,
            sni,
            ws_opts,
            http_opts,
            ..
        } => {
            let sni_override = sni
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .or_else(|| servername.as_deref().map(str::trim).filter(|v| !v.is_empty()))
                .map(str::to_string);
            let node = vmess::VmessNode {
                server: server.clone(),
                port: *port,
                uuid: uuid.clone(),
                security: vmess::VmessSecurity::from_name(security),
                tls: *tls,
                skip_cert_verify: *skip_cert_verify,
                network: network.clone().unwrap_or_else(|| "tcp".to_string()),
                sni: sni_override,
                ws_opts: ws_opts
                    .as_ref()
                    .map(|o| o.to_meta())
                    .unwrap_or_default(),
                http_opts: http_opts.clone(),
            };
            Ok(OutboundConn::Vmess(vmess::VmessConn::connect(&node, target).await?))
        }
        Proxy::Vless {
            server,
            port,
            uuid,
            tls,
            skip_cert_verify,
            flow,
            servername,
            alpn,
            client_fingerprint,
            reality_opts,
            ..
        } => {
            let advanced = reality_opts.is_some()
                || flow.is_some()
                || client_fingerprint.is_some()
                || !alpn.is_empty()
                || servername.is_some();
            if advanced {
                return Ok(OutboundConn::Plain(ProxyStream::Meta(
                    connect_vless_meta(proxy, target).await?,
                )));
            }
            let node = vless::VlessNode {
                server: server.clone(),
                port: *port,
                uuid: uuid.clone(),
                tls: *tls,
                skip_cert_verify: *skip_cert_verify,
            };
            Ok(OutboundConn::Plain(vless::connect(&node, target).await?))
        }
        Proxy::Trojan {
            server,
            port,
            password,
            sni,
            skip_cert_verify,
            ..
        } => {
            let node = trojan::TrojanNode {
                server: server.clone(),
                port: *port,
                password: password.clone(),
                sni: sni.clone(),
                skip_cert_verify: *skip_cert_verify,
            };
            Ok(OutboundConn::Plain(trojan::connect(&node, target).await?))
        }
        Proxy::Hysteria2 {
            server,
            port,
            password,
            sni,
            obfs,
            obfs_password,
            down,
            ..
        } => {
            if let Some(o) = obfs.as_deref().filter(|o| !o.is_empty()) {
                if !o.eq_ignore_ascii_case("salamander") {
                    anyhow::bail!("unsupported hysteria2 obfs: {o}");
                }
            }
            let node = hysteria2::Hysteria2Node {
                server: server.clone(),
                port: *port,
                password: password.clone(),
                sni: sni.clone(),
                obfs: obfs.clone(),
                obfs_password: obfs_password.clone(),
                down: down.clone(),
            };
            Ok(OutboundConn::Plain(ProxyStream::Quic(
                hysteria2::connect(&node, target).await?,
            )))
        }
        Proxy::Tuic {
            server,
            port,
            uuid,
            password,
            token,
            sni,
            alpn,
            skip_cert_verify,
            ..
        } => {
            let node = tuic::TuicNode {
                server: server.clone(),
                port: *port,
                uuid: uuid.clone(),
                password: password.clone(),
                token: token.clone(),
                sni: sni.clone(),
                alpn: alpn.clone(),
                skip_cert_verify: *skip_cert_verify,
            };
            Ok(OutboundConn::Plain(ProxyStream::Tuic(
                tuic::connect(&node, target).await?,
            )))
        }
        Proxy::Wireguard {
            server,
            port,
            ip,
            private_key,
            public_key,
            preshared_key,
            reserved,
            mtu,
            ..
        } => {
            let node = wireguard::build_node(
                server,
                *port,
                ip,
                private_key,
                public_key,
                preshared_key.as_deref(),
                reserved.as_deref(),
                *mtu,
            )?;
            Ok(OutboundConn::Wireguard(
                wireguard::connect(&node, target).await?,
            ))
        }
        Proxy::Cns { .. } => {
            let node = cns::node_from_proxy(proxy).expect("cns node");
            let stream = cns::connect(&node, target).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(Box::new(stream))))
        }
        Proxy::Unsupported { name, kind } => {
            anyhow::bail!("unsupported proxy protocol: {name} ({kind})")
        }
    }
}
