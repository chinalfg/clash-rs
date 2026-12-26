//! 出站协议模块：负责按选中的节点连接到目标，返回可转发的字节流。

pub mod anytls;
pub mod cns;
pub mod crypto;
pub mod direct;
pub mod hysteria;
pub mod hysteria2;
pub mod tuic;
pub mod http;
pub mod mieru;
pub mod shadowtls;
pub mod shadowsocks;
pub mod snell;
pub mod ssh;
pub mod socks5;
pub mod ss2022;
pub mod tls;
pub mod transport;
pub mod trojan;
pub mod vless;
pub mod vmess;
pub mod wireguard;
pub mod xhttp;

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

use crate::config::{PluginOpts, Proxy, RealityOpts, ShadowTlsOpts, XhttpOpts};
use transport::{TransportKind, TransportOpts};

/// 校验 ss plugin 配置并转成出站参数：v2ray-plugin websocket（mux 走 mux.cool）
/// 与 shadow-tls v1/v2/v3。
pub fn ss_plugin(
    plugin: &Option<String>,
    opts: &Option<PluginOpts>,
    server: &str,
) -> anyhow::Result<Option<shadowsocks::SsPlugin>> {
    ss_plugin_fp(plugin, opts, server, None)
}

pub fn ss_plugin_fp(
    plugin: &Option<String>,
    opts: &Option<PluginOpts>,
    server: &str,
    node_fingerprint: Option<&str>,
) -> anyhow::Result<Option<shadowsocks::SsPlugin>> {
    let Some(name) = plugin.as_deref().map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let opts = opts.clone().unwrap_or_default();
    if name.eq_ignore_ascii_case("shadow-tls") || name.eq_ignore_ascii_case("shadowtls") {
        let params = shadowtls::ShadowTlsParams {
            version: opts.version.unwrap_or(3),
            password: opts.password.clone().unwrap_or_default(),
            host: opts
                .host
                .clone()
                .filter(|v| !v.trim().is_empty())
                .unwrap_or_else(|| server.to_string()),
            alpn: opts.alpn.clone(),
            skip_cert_verify: opts.skip_cert_verify,
            strict_mode: opts.strict_mode,
            client_fingerprint: opts
                .client_fingerprint
                .clone()
                .or_else(|| node_fingerprint.map(str::to_string)),
        };
        params.validate()?;
        return Ok(Some(shadowsocks::SsPlugin::ShadowTls(params)));
    }
    if !name.eq_ignore_ascii_case("v2ray-plugin") {
        anyhow::bail!("unsupported ss plugin: {name} (only v2ray-plugin websocket / shadow-tls)");
    }
    let mode = opts.mode.as_deref().unwrap_or("websocket");
    if !mode.eq_ignore_ascii_case("websocket") {
        anyhow::bail!("unsupported v2ray-plugin mode: {mode} (only websocket)");
    }
    Ok(Some(shadowsocks::SsPlugin::V2ray {
        host: opts
            .host
            .clone()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| server.to_string()),
        path: opts
            .path
            .clone()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "/".to_string()),
        tls: opts.tls,
        skip_cert_verify: opts.skip_cert_verify,
        mux: opts.mux,
        headers: opts.headers.clone(),
        http_upgrade: opts.v2ray_http_upgrade,
        http_upgrade_fast_open: opts.v2ray_http_upgrade_fast_open,
    }))
}

/// 传输安全层参数（XHTTP 拨号与 ShadowTLS 包装共用）。
#[derive(Clone, Default)]
pub struct Security {
    pub tls: bool,
    pub skip_cert_verify: bool,
    pub sni: String,
    pub alpn: Vec<String>,
    pub client_fingerprint: Option<String>,
    pub reality_opts: Option<RealityOpts>,
    pub shadow_tls_opts: Option<ShadowTlsOpts>,
}

impl Security {
    pub fn shadow_enabled(&self) -> bool {
        self.shadow_tls_opts
            .as_ref()
            .map(|o| o.enabled())
            .unwrap_or(false)
    }
    pub fn hint(&self) -> xhttp::AutoHint {
        if self.reality_opts.is_some() {
            xhttp::AutoHint::Reality
        } else if self.tls || self.shadow_enabled() {
            xhttp::AutoHint::Tls
        } else {
            xhttp::AutoHint::Plain
        }
    }
}

/// 在 base 流上按 Security 叠加 ShadowTLS 或 TLS，返回流与 HTTP 版本。
/// ShadowTLS 启用时替代 TLS 层（内层 HTTP 版本按 alpn 配置推断）。
pub async fn apply_security(
    base: meta_protocol::BoxStream,
    security: &Security,
) -> anyhow::Result<(meta_protocol::BoxStream, xhttp::HttpVer)> {
    if security.shadow_enabled() {
        if security.reality_opts.is_some() {
            anyhow::bail!("shadow-tls-opts cannot be combined with reality-opts");
        }
        let stream = shadowtls::wrap(
            base,
            security.shadow_tls_opts.as_ref().unwrap(),
            &security.sni,
            security.client_fingerprint.as_deref(),
        )
        .await?;
        let ver = if security.alpn.iter().any(|a| a == "h2")
            && !security.alpn.iter().any(|a| a == "http/1.1")
        {
            xhttp::HttpVer::Http2
        } else {
            xhttp::HttpVer::Http1
        };
        return Ok((stream, ver));
    }
    if security.reality_opts.is_some() || security.client_fingerprint.is_some() {
        if !security.tls && security.reality_opts.is_none() {
            // 仅指纹但未开 TLS：按明文处理。
            return Ok((base, xhttp::HttpVer::Http1));
        }
        let alpn: Vec<String> = if security.alpn.is_empty() {
            vec!["h2".to_string(), "http/1.1".to_string()]
        } else {
            security.alpn.clone()
        };
        if alpn.iter().all(|a| a == "h3") {
            anyhow::bail!("xhttp over HTTP/3 (alpn h3) is not supported");
        }
        let fingerprint = match security
            .client_fingerprint
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            Some(fp) => meta_protocol::tls::TlsFingerprint::parse(fp)?,
            None => meta_protocol::tls::TlsFingerprint::Chrome,
        };
        let config = meta_protocol::tls::TlsConnectConfig {
            server_name: security.sni.clone(),
            alpn,
            verify_cert: !security.skip_cert_verify,
            fingerprint,
            reality: security.reality_opts.as_ref().map(|ro| meta_config::Reality {
                public_key: ro.public_key.clone(),
                short_id: ro.short_id.clone().unwrap_or_default(),
            }),
        };
        let clock = std::sync::Arc::new(meta_protocol::tls::Clock::default());
        let (stream, info) = meta_protocol::tls::SecureConnector::new(clock)
            .connect_with_info(base, &config)
            .await?;
        let ver = if info.alpn.as_deref() == Some("h2") {
            xhttp::HttpVer::Http2
        } else {
            xhttp::HttpVer::Http1
        };
        return Ok((stream, ver));
    }
    if security.tls {
        let alpn: Vec<String> = if security.alpn.is_empty() {
            vec!["h2".to_string(), "http/1.1".to_string()]
        } else {
            security.alpn.clone()
        };
        if alpn.iter().all(|a| a == "h3") {
            anyhow::bail!("xhttp over HTTP/3 (alpn h3) is not supported");
        }
        let (stream, negotiated) =
            tls::connect_any_alpn(base, &security.sni, security.skip_cert_verify, &alpn, false)
                .await?;
        let ver = if negotiated.as_deref() == Some("h2") {
            xhttp::HttpVer::Http2
        } else {
            xhttp::HttpVer::Http1
        };
        return Ok((Box::new(stream), ver));
    }
    Ok((base, xhttp::HttpVer::Http1))
}

/// 构造 XHTTP 拨号函数（每次调用新拨 TCP 并叠加安全层）。
pub fn make_dial(server: &str, port: u16, security: &Security) -> xhttp::DialFn {
    let server = server.to_string();
    let security = security.clone();
    std::sync::Arc::new(move || {
        let server = server.clone();
        let security = security.clone();
        Box::pin(async move {
            let tcp = crate::net::tcp_connect((server.as_str(), port)).await?;
            apply_security(Box::new(tcp), &security).await
        })
    })
}

/// 由节点参数 + xhttp-opts 构造上行/下行腿与 auto 模式提示。
pub fn xhttp_legs(
    server: &str,
    port: u16,
    opts: &XhttpOpts,
    security: &Security,
) -> (xhttp::Leg, Option<xhttp::Leg>, xhttp::AutoHint) {
    let host = opts
        .host
        .clone()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| {
            if security.sni.is_empty() {
                server.to_string()
            } else {
                security.sni.clone()
            }
        });
    let scheme = if security.tls || security.reality_opts.is_some() || security.shadow_enabled() {
        "https"
    } else {
        "http"
    }
    .to_string();
    let pool_key = opts.reuse_settings.as_ref().map(|_| {
        format!(
            "{server}:{port}|{host}|{}|{}|{:?}",
            opts.path.as_deref().unwrap_or("/"),
            security.sni,
            security.alpn
        )
    });
    let up = xhttp::Leg {
        dial: make_dial(server, port, security),
        opts: opts.clone(),
        host: host.clone(),
        scheme: scheme.clone(),
        pool_key: pool_key.clone(),
    };
    let download = opts.download_settings.as_ref().map(|ds| {
        let mut dopts = opts.clone();
        dopts.download_settings = None;
        if let Some(p) = &ds.path {
            dopts.path = Some(p.clone());
        }
        if let Some(h) = &ds.host {
            dopts.host = Some(h.clone());
        }
        if !ds.headers.is_empty() {
            dopts.headers = ds.headers.clone();
        }
        if let Some(nested) = &ds.xhttp_opts {
            if nested.path.is_some() {
                dopts.path = nested.path.clone();
            }
            if nested.host.is_some() {
                dopts.host = nested.host.clone();
            }
            if !nested.headers.is_empty() {
                dopts.headers = nested.headers.clone();
            }
        }
        if ds.reuse_settings.is_some() {
            dopts.reuse_settings = ds.reuse_settings.clone();
        }
        let mut dsec = security.clone();
        if let Some(t) = ds.tls {
            dsec.tls = t;
        }
        if let Some(v) = ds.skip_cert_verify {
            dsec.skip_cert_verify = v;
        }
        if let Some(s) = ds.sni.clone().or_else(|| ds.servername.clone()) {
            dsec.sni = s;
        }
        if let Some(a) = &ds.alpn {
            dsec.alpn = a.clone();
        }
        if ds.client_fingerprint.is_some() {
            dsec.client_fingerprint = ds.client_fingerprint.clone();
        }
        if ds.reality_opts.is_some() {
            dsec.reality_opts = ds.reality_opts.clone();
        }
        let dserver = ds.server.clone().unwrap_or_else(|| server.to_string());
        let dport = ds.port.unwrap_or(port);
        let dhost = dopts
            .host
            .clone()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| {
                if dsec.sni.is_empty() {
                    dserver.clone()
                } else {
                    dsec.sni.clone()
                }
            });
        let dpool = dopts.reuse_settings.as_ref().map(|_| {
            format!(
                "{dserver}:{dport}|{dhost}|{}|{}|{:?}",
                dopts.path.as_deref().unwrap_or("/"),
                dsec.sni,
                dsec.alpn
            )
        });
        xhttp::Leg {
            dial: make_dial(&dserver, dport, &dsec),
            opts: dopts,
            host: dhost,
            scheme: if dsec.tls || dsec.reality_opts.is_some() || dsec.shadow_enabled() {
                "https".to_string()
            } else {
                "http".to_string()
            },
            pool_key: dpool,
        }
    });
    (up, download, security.hint())
}

/// 从 Proxy::Anytls 构造节点参数。
pub fn anytls_node(proxy: &Proxy) -> Option<anytls::AnytlsNode> {
    match proxy {
        Proxy::Anytls {
            server,
            port,
            password,
            sni,
            servername,
            skip_cert_verify,
            alpn,
            client_fingerprint,
            idle_session_check_interval,
            idle_session_timeout,
            min_idle_session,
            disable_reuse,
            client_metadata,
            shadow_tls_opts,
            ..
        } => Some(anytls::AnytlsNode {
            server: server.clone(),
            port: *port,
            password: password.clone(),
            sni: sni
                .clone()
                .filter(|v| !v.trim().is_empty())
                .or_else(|| servername.clone()),
            skip_cert_verify: *skip_cert_verify,
            alpn: alpn.clone(),
            client_fingerprint: client_fingerprint.clone(),
            idle_check_secs: anytls::clamp_idle(*idle_session_check_interval, 30),
            idle_timeout_secs: anytls::clamp_idle(*idle_session_timeout, 30),
            min_idle_session: min_idle_session.unwrap_or(0),
            disable_reuse: *disable_reuse,
            client_metadata: client_metadata.clone(),
            shadow_tls_opts: shadow_tls_opts.clone(),
        }),
        _ => None,
    }
}

/// 从 Proxy::Shadowtls 构造包装参数。
pub fn shadowtls_params(proxy: &Proxy) -> Option<shadowtls::ShadowTlsParams> {
    match proxy {
        Proxy::Shadowtls {
            server,
            password,
            version,
            sni,
            host,
            skip_cert_verify,
            alpn,
            strict_mode,
            client_fingerprint,
            ..
        } => Some(shadowtls::ShadowTlsParams {
            version: version.unwrap_or(3),
            password: password.clone(),
            host: host
                .clone()
                .filter(|v| !v.trim().is_empty())
                .or_else(|| sni.clone().filter(|v| !v.trim().is_empty()))
                .unwrap_or_else(|| server.clone()),
            alpn: alpn.clone(),
            skip_cert_verify: *skip_cert_verify,
            strict_mode: *strict_mode,
            client_fingerprint: client_fingerprint.clone(),
        }),
        _ => None,
    }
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
    let tcp = crate::net::tcp_connect((server, port)).await?;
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
    let tcp = crate::net::tcp_connect((server.as_str(), port)).await?;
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
        ..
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
    if let Proxy::Vless { grpc_opts, .. } = proxy {
        if let Some(g) = grpc_opts {
            let meta = g.to_meta();
            let mut m = serde_yaml::Mapping::new();
            m.insert("grpc-service-name".into(), meta.grpc_service_name.into());
            if !meta.grpc_user_agent.is_empty() {
                m.insert("grpc-user-agent".into(), meta.grpc_user_agent.into());
            }
            if meta.ping_interval > 0 {
                m.insert("ping-interval".into(), meta.ping_interval.into());
            }
            if meta.max_connections > 0 {
                m.insert("max-connections".into(), (meta.max_connections as u64).into());
            }
            if meta.min_streams > 0 {
                m.insert("min-streams".into(), (meta.min_streams as u64).into());
            }
            if meta.max_streams > 0 {
                m.insert("max-streams".into(), (meta.max_streams as u64).into());
            }
            doc.insert("grpc-opts".into(), serde_yaml::Value::Mapping(m));
        }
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


/// VLESS 节点的 Security + xhttp-opts（network=xhttp 时）。
pub fn vless_xhttp(proxy: &Proxy) -> Option<(Security, XhttpOpts)> {
    match proxy {
        Proxy::Vless {
            server,
            tls,
            skip_cert_verify,
            servername,
            sni,
            alpn,
            client_fingerprint,
            reality_opts,
            network,
            xhttp_opts,
            shadow_tls_opts,
            ..
        } if network
            .as_deref()
            .map(|n| n.eq_ignore_ascii_case("xhttp"))
            .unwrap_or(false) =>
        {
            Some((
                Security {
                    tls: *tls || reality_opts.is_some(),
                    skip_cert_verify: *skip_cert_verify,
                    sni: sni
                        .clone()
                        .filter(|v| !v.trim().is_empty())
                        .or_else(|| servername.clone().filter(|v| !v.trim().is_empty()))
                        .unwrap_or_else(|| server.clone()),
                    alpn: alpn.clone(),
                    client_fingerprint: client_fingerprint.clone(),
                    reality_opts: reality_opts.clone(),
                    shadow_tls_opts: shadow_tls_opts.clone(),
                },
                xhttp_opts.clone().unwrap_or_default(),
            ))
        }
        _ => None,
    }
}

/// Trojan 节点的 Security + xhttp-opts（network=xhttp 时）。
pub fn trojan_xhttp(proxy: &Proxy) -> Option<(Security, XhttpOpts)> {
    match proxy {
        Proxy::Trojan {
            server,
            sni,
            servername,
            skip_cert_verify,
            network,
            xhttp_opts,
            alpn,
            client_fingerprint,
            shadow_tls_opts,
            ..
        } if network
            .as_deref()
            .map(|n| n.eq_ignore_ascii_case("xhttp"))
            .unwrap_or(false) =>
        {
            Some((
                Security {
                    tls: true,
                    skip_cert_verify: *skip_cert_verify,
                    sni: sni
                        .clone()
                        .filter(|v| !v.trim().is_empty())
                        .or_else(|| servername.clone().filter(|v| !v.trim().is_empty()))
                        .unwrap_or_else(|| server.clone()),
                    alpn: alpn.clone(),
                    client_fingerprint: client_fingerprint.clone(),
                    reality_opts: None,
                    shadow_tls_opts: shadow_tls_opts.clone(),
                },
                xhttp_opts.clone().unwrap_or_default(),
            ))
        }
        _ => None,
    }
}

/// 在已有流上叠加安全层 + XHTTP stream-one。
async fn xhttp_over_single(
    via: meta_protocol::BoxStream,
    security: &Security,
    opts: &XhttpOpts,
) -> anyhow::Result<meta_protocol::BoxStream> {
    let (base, ver) = apply_security(via, security).await?;
    let leg = xhttp::Leg {
        dial: xhttp::unused_dial(),
        opts: opts.clone(),
        host: opts
            .host
            .clone()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| security.sni.clone()),
        scheme: if security.tls || security.reality_opts.is_some() {
            "https".to_string()
        } else {
            "http".to_string()
        },
        pool_key: None,
    };
    xhttp::connect_over_single(base, ver, &leg, security.hint()).await
}



/// 从 Proxy::Vmess 构造节点参数（TCP/UDP/relay 共用）。
pub fn vmess_node(proxy: &Proxy) -> Option<vmess::VmessNode> {
    match proxy {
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
            xhttp_opts,
            h2_opts,
            grpc_opts,
            http_upgrade_opts,
            alpn,
            client_fingerprint,
            shadow_tls_opts,
            ..
        } => Some(vmess::VmessNode {
            server: server.clone(),
            port: *port,
            uuid: uuid.clone(),
            security: vmess::VmessSecurity::from_name(security),
            tls: *tls,
            skip_cert_verify: *skip_cert_verify,
            network: network.clone().unwrap_or_else(|| "tcp".to_string()),
            sni: sni
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .or_else(|| servername.as_deref().map(str::trim).filter(|v| !v.is_empty()))
                .map(str::to_string),
            ws_opts: ws_opts.as_ref().map(|o| o.to_meta()).unwrap_or_default(),
            http_opts: http_opts.clone(),
            xhttp_opts: xhttp_opts.clone(),
            h2_opts: h2_opts.clone(),
            grpc_opts: grpc_opts.clone(),
            http_upgrade_opts: http_upgrade_opts.clone(),
            alpn: alpn.clone(),
            client_fingerprint: client_fingerprint.clone(),
            shadow_tls_opts: shadow_tls_opts.clone(),
        }),
        _ => None,
    }
}

/// 节点的传输选项 + 安全层参数（VMess/VLESS/Trojan 共用组装）。
pub fn proxy_transport(proxy: &Proxy) -> Option<(TransportOpts, Security)> {
    match proxy {
        Proxy::Vmess {
            server,
            tls,
            skip_cert_verify,
            network,
            servername,
            sni,
            ws_opts,
            h2_opts,
            grpc_opts,
            http_upgrade_opts,
            alpn,
            client_fingerprint,
            shadow_tls_opts,
            ..
        } => Some((
            TransportOpts {
                kind: TransportKind::parse(network.as_deref()).ok(),
                ws_opts: ws_opts.clone(),
                h2_opts: h2_opts.clone(),
                grpc_opts: grpc_opts.clone(),
                http_upgrade_opts: http_upgrade_opts.clone(),
            },
            Security {
                tls: *tls,
                skip_cert_verify: *skip_cert_verify,
                sni: sni
                    .clone()
                    .filter(|v| !v.trim().is_empty())
                    .or_else(|| servername.clone().filter(|v| !v.trim().is_empty()))
                    .unwrap_or_else(|| server.clone()),
                alpn: alpn.clone(),
                client_fingerprint: client_fingerprint.clone(),
                reality_opts: None,
                shadow_tls_opts: shadow_tls_opts.clone(),
            },
        )),
        Proxy::Vless {
            server,
            tls,
            skip_cert_verify,
            servername,
            sni,
            alpn,
            client_fingerprint,
            reality_opts,
            network,
            ws_opts,
            h2_opts,
            grpc_opts,
            http_upgrade_opts,
            shadow_tls_opts,
            ..
        } => Some((
            TransportOpts {
                kind: TransportKind::parse(network.as_deref()).ok(),
                ws_opts: ws_opts.clone(),
                h2_opts: h2_opts.clone(),
                grpc_opts: grpc_opts.clone(),
                http_upgrade_opts: http_upgrade_opts.clone(),
            },
            Security {
                tls: *tls || reality_opts.is_some(),
                skip_cert_verify: *skip_cert_verify,
                sni: sni
                    .clone()
                    .filter(|v| !v.trim().is_empty())
                    .or_else(|| servername.clone().filter(|v| !v.trim().is_empty()))
                    .unwrap_or_else(|| server.clone()),
                alpn: alpn.clone(),
                client_fingerprint: client_fingerprint.clone(),
                reality_opts: reality_opts.clone(),
                shadow_tls_opts: shadow_tls_opts.clone(),
            },
        )),
        Proxy::Trojan {
            server,
            sni,
            servername,
            skip_cert_verify,
            network,
            ws_opts,
            h2_opts,
            grpc_opts,
            http_upgrade_opts,
            alpn,
            client_fingerprint,
            shadow_tls_opts,
            ..
        } => Some((
            TransportOpts {
                kind: TransportKind::parse(network.as_deref()).ok(),
                ws_opts: ws_opts.clone(),
                h2_opts: h2_opts.clone(),
                grpc_opts: grpc_opts.clone(),
                http_upgrade_opts: http_upgrade_opts.clone(),
            },
            Security {
                tls: true,
                skip_cert_verify: *skip_cert_verify,
                sni: sni
                    .clone()
                    .filter(|v| !v.trim().is_empty())
                    .or_else(|| servername.clone().filter(|v| !v.trim().is_empty()))
                    .unwrap_or_else(|| server.clone()),
                alpn: alpn.clone(),
                client_fingerprint: client_fingerprint.clone(),
                reality_opts: None,
                shadow_tls_opts: shadow_tls_opts.clone(),
            },
        )),
        _ => None,
    }
}

/// 节点 network 是否为受支持传输（未知 network 在拨号时明确报错而非裸 TCP）。
pub fn proxy_network_kind(proxy: &Proxy) -> anyhow::Result<Option<TransportKind>> {
    let network = match proxy {
        Proxy::Vmess { network, .. } | Proxy::Vless { network, .. } | Proxy::Trojan { network, .. } => {
            network.as_deref()
        }
        _ => return Ok(None),
    };
    Ok(Some(TransportKind::parse(network)?))
}

/// 建立到节点的传输流（TCP + 安全层 + 传输层），不含协议握手。
/// `base` 为 None 时直连拨号（grpc 允许连接池复用）；Some 为 relay 前一跳流。
pub async fn dial_transport(
    proxy: &Proxy,
    base: Option<meta_protocol::BoxStream>,
) -> anyhow::Result<meta_protocol::BoxStream> {
    let (server, port) = proxy
        .server_addr()
        .ok_or_else(|| anyhow::anyhow!("proxy {} has no server address", proxy.name()))?;
    let kind = proxy_network_kind(proxy)?
        .ok_or_else(|| anyhow::anyhow!("proxy {} has no transport layer", proxy.name()))?;
    if let Proxy::Vless { flow, .. } = proxy {
        if flow.as_deref().map(|f| !f.trim().is_empty()).unwrap_or(false) && kind != TransportKind::Tcp {
            anyhow::bail!("vless flow (xtls-rprx-vision) only supports tcp transport");
        }
    }
    // XHTTP 走专用腿拨号（直连）/ 单流 stream-one（relay）。
    if kind == TransportKind::Xhttp {
        let (security, opts) = match proxy {
            Proxy::Vless { .. } => vless_xhttp(proxy),
            Proxy::Trojan { .. } => trojan_xhttp(proxy),
            Proxy::Vmess {
                xhttp_opts, ..
            } => proxy_transport(proxy).map(|(_, sec)| (sec, xhttp_opts.clone().unwrap_or_default())),
            _ => None,
        }
        .ok_or_else(|| anyhow::anyhow!("xhttp options missing"))?;
        return match base {
            None => {
                let (up, download, hint) = xhttp_legs(&server, port, &opts, &security);
                xhttp::connect(up, download, hint).await
            }
            Some(via) => xhttp_over_single(via, &security, &opts).await,
        };
    }
    let (opts, security) = proxy_transport(proxy).expect("transport proxy");
    let pooled = base.is_none();
    let base: meta_protocol::BoxStream = match base {
        Some(via) => via,
        None => Box::new(crate::net::tcp_connect((server.as_str(), port)).await?),
    };
    // 安全层：ShadowTLS 替代 TLS；Reality/指纹走 BoringSSL 栈；其余 rustls。
    let (stream, scheme): (meta_protocol::BoxStream, &str) = if security.shadow_enabled() {
        if security.reality_opts.is_some() {
            anyhow::bail!("shadow-tls-opts cannot be combined with reality-opts");
        }
        let stream = shadowtls::wrap(
            base,
            security.shadow_tls_opts.as_ref().unwrap(),
            &security.sni,
            security.client_fingerprint.as_deref(),
        )
        .await?;
        (stream, "https")
    } else if security.tls || security.reality_opts.is_some() {
        let alpn: Vec<String> = match kind.alpn() {
            Some(a) => a,
            None => security.alpn.clone(),
        };
        if security.reality_opts.is_some() || security.client_fingerprint.is_some() {
            let fingerprint = match security
                .client_fingerprint
                .as_deref()
                .map(str::trim)
                .filter(|v| !v.is_empty())
            {
                Some(fp) => meta_protocol::tls::TlsFingerprint::parse(fp)?,
                None => meta_protocol::tls::TlsFingerprint::Chrome,
            };
            let config = meta_protocol::tls::TlsConnectConfig {
                server_name: security.sni.clone(),
                alpn: if alpn.is_empty() {
                    vec!["h2".to_string(), "http/1.1".to_string()]
                } else {
                    alpn
                },
                verify_cert: !security.skip_cert_verify,
                fingerprint,
                reality: security.reality_opts.as_ref().map(|ro| meta_config::Reality {
                    public_key: ro.public_key.clone(),
                    short_id: ro.short_id.clone().unwrap_or_default(),
                }),
            };
            let clock = std::sync::Arc::new(meta_protocol::tls::Clock::default());
            let stream = meta_protocol::tls::SecureConnector::new(clock)
                .connect(base, &config)
                .await?;
            (stream, "https")
        } else {
            let (stream, negotiated) = tls::connect_any_alpn(
                base,
                &security.sni,
                security.skip_cert_verify,
                &alpn,
                false,
            )
            .await?;
            if kind == TransportKind::H2 || kind == TransportKind::Grpc {
                if let Some(n) = negotiated.as_deref() {
                    if n != "h2" {
                        anyhow::bail!(
                            "{} transport requires ALPN h2, server negotiated {n}",
                            if kind == TransportKind::H2 { "h2" } else { "grpc" }
                        );
                    }
                }
            }
            (Box::new(stream), "https")
        }
    } else {
        (base, "http")
    };
    // TCP HTTP 伪装头（network: http 或 vless http-opts）。
    if kind == TransportKind::HttpMasquerade {
        let http_opts = match proxy {
            Proxy::Vless { http_opts, .. } => http_opts.clone(),
            Proxy::Vmess { http_opts, .. } => http_opts.clone(),
            _ => None,
        }
        .unwrap_or_default();
        let req = vmess::build_http_masquerade_request(&http_opts, &security.sni);
        return transport::http_masquerade(stream, req).await;
    }
    let authority = match kind {
        TransportKind::Ws | TransportKind::HttpUpgrade => {
            if security.sni.contains(':') {
                security.sni.clone()
            } else {
                format!("{}:{}", security.sni, port)
            }
        }
        _ => security.sni.clone(),
    };
    let pool_key = if pooled && kind == TransportKind::Grpc {
        Some(format!(
            "{}|{server}:{port}|{}|{}|{}|{:?}",
            proxy.name(),
            security.sni,
            security.skip_cert_verify,
            opts.grpc_opts
                .as_ref()
                .map(|g| g.service_name().to_string())
                .unwrap_or_default(),
            security.reality_opts.as_ref().map(|r| r.public_key.clone()),
        ))
    } else {
        None
    };
    transport::apply(stream, &opts, &authority, scheme, pool_key).await
}

/// ShadowTLS 独立节点：包装后按内层 cipher 走 SS，或裸流直达后端。
async fn shadowtls_connect_over(
    base: meta_protocol::BoxStream,
    proxy: &Proxy,
    target: &Target,
) -> anyhow::Result<OutboundConn> {
    let params = shadowtls_params(proxy)
        .ok_or_else(|| anyhow::anyhow!("expected shadowtls proxy"))?;
    let stream = shadowtls::wrap_params(base, &params).await?;
    let (cipher, inner_password) = match proxy {
        Proxy::Shadowtls {
            cipher,
            ss_password,
            inner_password,
            ..
        } => (
            cipher.clone(),
            ss_password.clone().or_else(|| inner_password.clone()),
        ),
        _ => (None, None),
    };
    match cipher {
        Some(cipher) => {
            let password = inner_password.ok_or_else(|| {
                anyhow::anyhow!(
                    "shadowtls with inner ss cipher requires ss-password (or inner-password)"
                )
            })?;
            let (server, port) = proxy.server_addr().unwrap_or_default();
            if let Some(method) = ss2022::Ss2022Method::from_name(&cipher) {
                let psk_list = ss2022::decode_master_keys(&password, method.salt_len)?;
                let master_key = psk_list
                    .last()
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("ss2022 empty password"))?;
                let node = ss2022::Ss2022Node {
                    server,
                    port,
                    method,
                    master_key,
                    psk_list,
                };
                Ok(OutboundConn::Shadowsocks2022(
                    ss2022::Ss2022Conn::connect_over(stream, &node, target).await?,
                ))
            } else {
                let cipher_kind = crypto::CipherKind::from_name(&cipher)
                    .ok_or_else(|| anyhow::anyhow!("unsupported ss cipher: {cipher}"))?;
                let node = shadowsocks::SsNode {
                    server,
                    port,
                    cipher: cipher_kind,
                    password,
                    plugin: None,
                };
                Ok(OutboundConn::Shadowsocks(
                    shadowsocks::SsConn::connect_over(stream, &node, target).await?,
                ))
            }
        }
        None => Ok(OutboundConn::Plain(ProxyStream::Boxed(stream))),
    }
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
            let (stream, extra) = http::handshake(via, &node, target).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(Box::new(
                http::PrefixedStream::new(stream, extra),
            ))))
        }
        Proxy::Trojan { password, .. } => {
            let stream = dial_transport(proxy, Some(via)).await?;
            Ok(OutboundConn::Plain(
                trojan::handshake(stream, password, target).await?,
            ))
        }
        Proxy::Vless { uuid, flow, .. } => {
            if flow.as_deref().map(|f| !f.trim().is_empty()).unwrap_or(false) {
                // XTLS Vision 走 BoringSSL 高级栈（仅 tcp）。
                return Ok(OutboundConn::Plain(ProxyStream::Meta(
                    connect_vless_meta_over(proxy, target, via).await?,
                )));
            }
            let stream = dial_transport(proxy, Some(via)).await?;
            let node = vless::VlessNode {
                server: String::new(),
                port: 0,
                uuid: uuid.clone(),
                tls: false,
                skip_cert_verify: false,
            };
            Ok(OutboundConn::Plain(
                vless::handshake(stream, &node, target).await?,
            ))
        }
        Proxy::Shadowsocks { .. } | Proxy::Vmess { .. } => {
            connect_encrypted_via(proxy, target, via).await
        }
        Proxy::Anytls { .. } => {
            let node = anytls_node(proxy).expect("anytls node");
            let stream = anytls::connect_over(via, &node, target).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(stream)))
        }
        Proxy::Shadowtls { .. } => shadowtls_connect_over(via, proxy, target).await,
        Proxy::Cns { .. } => {
            let node = cns::node_from_proxy(proxy).expect("cns node");
            let stream = cns::handshake(via, &node, target, false).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(Box::new(stream))))
        }
        Proxy::Mieru { .. } => {
            let node = mieru::node_from_proxy(proxy).expect("mieru node")?;
            let stream = mieru::connect_over(via, &node, target).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(stream)))
        }
        Proxy::Snell { .. } => {
            let node = snell::node_from_proxy(proxy).expect("snell node")?;
            let stream = snell::connect_over(via, &node, target).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(stream)))
        }
        Proxy::Ssh { .. } => {
            let node = ssh::node_from_proxy(proxy).expect("ssh node")?;
            let stream = ssh::connect_over(via, &node, target).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(stream)))
        }
        Proxy::Hysteria { name, .. } => {
            anyhow::bail!(
                "relay: {name} is UDP/QUIC based and cannot be chained over a TCP stream (use it as the first hop)"
            )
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
            shadow_tls_opts,
            client_fingerprint,
            ..
        } => {
            // 通用 shadow-tls-opts 先包装（与 plugin 二选一，同时配置时报错）。
            let via = match shadow_tls_opts.as_ref().filter(|o| o.enabled()) {
                Some(opts) => {
                    if plugin.is_some() {
                        anyhow::bail!("ss shadow-tls-opts and plugin cannot both be set");
                    }
                    shadowtls::wrap(via, opts, server, client_fingerprint.as_deref()).await?
                }
                None => via,
            };
            if let Some(method) = ss2022::Ss2022Method::from_name(cipher) {
                let plugin = ss_plugin_fp(
                    plugin,
                    plugin_opts,
                    server,
                    client_fingerprint.as_deref(),
                )?;
                let via = shadowsocks::apply_plugin(via, &plugin, *port).await?;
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
                plugin: ss_plugin_fp(plugin, plugin_opts, server, client_fingerprint.as_deref())?,
            };
            Ok(OutboundConn::Shadowsocks(
                shadowsocks::SsConn::connect_over(via, &node, target).await?,
            ))
        }
        Proxy::Vmess { .. } => {
            let node = vmess_node(proxy).expect("vmess node");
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
            shadow_tls_opts,
            client_fingerprint,
            ..
        } => {
            if shadow_tls_opts.as_ref().map(|o| o.enabled()).unwrap_or(false)
                || (ss2022::Ss2022Method::from_name(cipher).is_some() && plugin.is_some())
            {
                let tcp = crate::net::tcp_connect((server.as_str(), *port)).await?;
                return connect_encrypted_via(proxy, target, Box::new(tcp)).await;
            }
            if let Some(method) = ss2022::Ss2022Method::from_name(cipher) {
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
                plugin: ss_plugin_fp(plugin, plugin_opts, server, client_fingerprint.as_deref())?,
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
            Ok(OutboundConn::Plain(ProxyStream::Boxed(Box::new(
                http::connect(&node, target).await?,
            ))))
        }
        Proxy::Vmess { .. } => {
            let node = vmess_node(proxy).expect("vmess node");
            Ok(OutboundConn::Vmess(vmess::VmessConn::connect(&node, target).await?))
        }
        Proxy::Vless { uuid, flow, .. } => {
            if flow.as_deref().map(|f| !f.trim().is_empty()).unwrap_or(false) {
                return Ok(OutboundConn::Plain(ProxyStream::Meta(
                    connect_vless_meta(proxy, target).await?,
                )));
            }
            let stream = dial_transport(proxy, None).await?;
            let node = vless::VlessNode {
                server: String::new(),
                port: 0,
                uuid: uuid.clone(),
                tls: false,
                skip_cert_verify: false,
            };
            Ok(OutboundConn::Plain(
                vless::handshake(stream, &node, target).await?,
            ))
        }
        Proxy::Trojan { password, .. } => {
            let stream = dial_transport(proxy, None).await?;
            Ok(OutboundConn::Plain(
                trojan::handshake(stream, password, target).await?,
            ))
        }
        Proxy::Anytls { .. } => {
            let node = anytls_node(proxy).expect("anytls node");
            let stream = anytls::connect(&node, target).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(stream)))
        }
        Proxy::Shadowtls { server, port, .. } => {
            let tcp = crate::net::tcp_connect((server.as_str(), *port)).await?;
            shadowtls_connect_over(Box::new(tcp), proxy, target).await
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
        Proxy::Tuic { .. } => {
            let node = tuic::node_from_proxy(proxy).expect("tuic node");
            Ok(OutboundConn::Plain(ProxyStream::Tuic(
                tuic::connect(&node, target).await?,
            )))
        }
        Proxy::Wireguard { .. } => {
            let node = wireguard::node_from_proxy(proxy)
                .expect("wireguard node")?;
            Ok(OutboundConn::Wireguard(
                wireguard::connect(&node, target).await?,
            ))
        }
        Proxy::Cns { .. } => {
            let node = cns::node_from_proxy(proxy).expect("cns node");
            let stream = cns::connect(&node, target).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(Box::new(stream))))
        }
        Proxy::Mieru { .. } => {
            let node = mieru::node_from_proxy(proxy).expect("mieru node")?;
            let stream = mieru::connect(&node, target).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(stream)))
        }
        Proxy::Snell { .. } => {
            let node = snell::node_from_proxy(proxy).expect("snell node")?;
            let stream = snell::connect(&node, target).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(stream)))
        }
        Proxy::Ssh { .. } => {
            let node = ssh::node_from_proxy(proxy).expect("ssh node")?;
            let stream = ssh::connect(&node, target).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(stream)))
        }
        Proxy::Hysteria { .. } => {
            let node = hysteria::node_from_proxy(proxy).expect("hysteria node")?;
            let stream = hysteria::connect(&node, target).await?;
            Ok(OutboundConn::Plain(ProxyStream::Boxed(stream)))
        }
        Proxy::Unsupported { name, kind } => {
            anyhow::bail!("unsupported proxy protocol: {name} ({kind})")
        }
    }
}
