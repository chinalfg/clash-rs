//! 内置 DNS 服务器：支持 fake-ip 与上游转发，为 VPN/TUN 场景提供域名还原能力。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;
use tokio::net::UdpSocket;

use crate::net::bind_udp_for;

/// DNS 配置（`dns:` 段）。
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    pub enable: bool,
    /// 监听地址，默认 127.0.0.1:1053。
    pub listen: String,
    #[serde(alias = "fake-ip")]
    pub fake_ip: bool,
    /// 兼容 Clash/Mihomo 常用的 `enhanced-mode: fake-ip` 写法。
    #[serde(alias = "enhanced-mode")]
    pub enhanced_mode: Option<String>,
    /// 上游 DNS 服务器（IP 或 IP:port）。
    pub nameserver: Vec<String>,
    /// 备用上游（nameserver 失败时使用）。
    pub fallback: Vec<String>,
    /// fake-ip 网段起始（默认 198.18.0.1）。
    #[serde(alias = "fake-ip-range")]
    pub fake_ip_range: String,
    /// IPv6 fake-ip 网段（默认 fc00::1/18），供 AAAA 查询分配。
    #[serde(alias = "fake-ip-range6")]
    pub fake_ip_range6: String,
    /// 不分配 fake-ip 的域名后缀（如国内域名直连解析）。
    #[serde(alias = "fake-ip-filter")]
    pub fake_ip_filter: Vec<String>,
    /// 按域名后缀指定上游：`"+.example.com": ["https://dns.example/dns-query"]`。
    /// 值兼容单个字符串或字符串列表；键兼容 `+.x` / `.x` / `x` 三种后缀写法。
    #[serde(alias = "nameserver-policy", default)]
    pub nameserver_policy: HashMap<String, PolicyServers>,
    /// DNS 查询本身按路由规则选出站（直连或经代理组转发到上游）。
    #[serde(alias = "respect-rules", default)]
    pub respect_rules: bool,
}

/// nameserver-policy 的值：单个上游或上游列表。
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum PolicyServers {
    One(String),
    Many(Vec<String>),
}

impl PolicyServers {
    pub fn list(&self) -> Vec<String> {
        match self {
            PolicyServers::One(s) => vec![s.clone()],
            PolicyServers::Many(v) => v.clone(),
        }
    }
}

impl DnsConfig {
    /// 按 nameserver-policy 为域名选上游（最长后缀匹配）；无命中返回 None。
    pub fn policy_servers(&self, domain: &str) -> Option<Vec<String>> {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut best: Option<(usize, Vec<String>)> = None;
        for (pattern, servers) in &self.nameserver_policy {
            let pat = pattern
                .trim()
                .trim_start_matches("+.")
                .trim_start_matches('.')
                .to_ascii_lowercase();
            if pat.is_empty() {
                continue;
            }
            if d == pat || d.ends_with(&format!(".{pat}")) {
                if best.as_ref().map(|(len, _)| pat.len() > *len).unwrap_or(true) {
                    best = Some((pat.len(), servers.list()));
                }
            }
        }
        best.map(|(_, servers)| servers)
    }
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: "127.0.0.1:1053".to_string(),
            fake_ip: false,
            enhanced_mode: None,
            nameserver: vec!["223.5.5.5:53".to_string(), "119.29.29.29:53".to_string()],
            fallback: vec!["8.8.8.8:53".to_string(), "1.1.1.1:53".to_string()],
            fake_ip_range: "198.18.0.1/16".to_string(),
            fake_ip_range6: "fc00::1/18".to_string(),
            fake_ip_filter: Vec::new(),
            nameserver_policy: HashMap::new(),
            respect_rules: false,
        }
    }
}

/// fake-ip 映射状态，供路由与 TUN 还原使用。
pub struct DnsState {
    cfg: DnsConfig,
    next_ip: AtomicU32,
    ip_to_domain: Mutex<HashMap<Ipv4Addr, String>>,
    domain_to_ip: Mutex<HashMap<String, Ipv4Addr>>,
    base: u32,
    mask: u32,
    /// IPv6 fake-ip 分配游标与映射（AAAA 查询）。
    v6_next: Mutex<u128>,
    v6_ip_to_domain: Mutex<HashMap<Ipv6Addr, String>>,
    v6_domain_to_ip: Mutex<HashMap<String, Ipv6Addr>>,
    /// respect-rules 时回查路由的 Core 弱引用（避免循环引用）。
    core: Mutex<Option<std::sync::Weak<crate::core::Core>>>,
}

impl DnsState {
    fn new(cfg: &DnsConfig) -> Self {
        let (base, mask) = parse_range(&cfg.fake_ip_range).unwrap_or((0xC6120001, 0xFFFF0000));
        let (v6_base, _) = parse_range6(&cfg.fake_ip_range6).unwrap_or((u128::from(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)), u128::MAX << 110));
        Self {
            cfg: cfg.clone(),
            next_ip: AtomicU32::new(base),
            ip_to_domain: Mutex::new(HashMap::new()),
            domain_to_ip: Mutex::new(HashMap::new()),
            base,
            mask,
            v6_next: Mutex::new(v6_base),
            v6_ip_to_domain: Mutex::new(HashMap::new()),
            v6_domain_to_ip: Mutex::new(HashMap::new()),
            core: Mutex::new(None),
        }
    }

    /// 注入 Core 弱引用（respect-rules 路由查询用）。
    pub fn set_core(&self, core: std::sync::Weak<crate::core::Core>) {
        if let Ok(mut guard) = self.core.lock() {
            *guard = Some(core);
        }
    }

    fn core(&self) -> Option<Arc<crate::core::Core>> {
        self.core
            .lock()
            .ok()
            .and_then(|g| g.as_ref().and_then(|w| w.upgrade()))
    }

    /// 处理一个 DNS 查询报文（TUN DNS 劫持与内置监听共用）。
    pub async fn handle(&self, query: &[u8]) -> Option<Vec<u8>> {
        handle_query(query, &self.cfg, self).await.ok()
    }

    /// 为域名分配（或复用）一个 IPv6 fake-ip。
    pub fn allocate_v6(&self, domain: &str) -> Ipv6Addr {
        let key = domain.to_ascii_lowercase();
        if let Some(ip) = lock(&self.v6_domain_to_ip).get(&key) {
            return *ip;
        }
        let ip = {
            let mut next = lock(&self.v6_next);
            let ip = Ipv6Addr::from(*next);
            *next = next.wrapping_add(1);
            ip
        };
        lock(&self.v6_ip_to_domain).insert(ip, key.clone());
        lock(&self.v6_domain_to_ip).insert(key, ip);
        ip
    }

    /// 为域名分配（或复用）一个 fake-ip。
    pub fn allocate(&self, domain: &str) -> Ipv4Addr {
        let key = domain.to_ascii_lowercase();
        if let Some(ip) = lock(&self.domain_to_ip).get(&key) {
            return *ip;
        }
        let n = self.next_ip.fetch_add(1, Ordering::Relaxed);
        let ip = Ipv4Addr::from(if (n & self.mask) == self.mask {
            self.next_ip.store(self.base, Ordering::Relaxed);
            self.base
        } else {
            n
        });
        lock(&self.ip_to_domain).insert(ip, key.clone());
        lock(&self.domain_to_ip).insert(key, ip);
        ip
    }

    /// 将 fake-ip 还原为域名。
    pub fn resolve_fake(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(v4) => lock(&self.ip_to_domain).get(&v4).cloned(),
            IpAddr::V6(v6) => lock(&self.v6_ip_to_domain).get(&v6).cloned(),
        }
    }

    /// 判断 IP 是否落在 fake-ip 网段内。
    pub fn is_fake(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => (u32::from(v4) & self.mask) == (self.base & self.mask),
            IpAddr::V6(v6) => {
                let (base6, mask6) = parse_range6(&self.cfg.fake_ip_range6)
                    .unwrap_or((u128::from(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)), u128::MAX << 110));
                (u128::from(v6) & mask6) == (base6 & mask6)
            }
        }
    }
}

/// 锁中毒时恢复内部数据继续用，避免 DNS 线程连环 panic。
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn parse_range6(s: &str) -> Option<(u128, u128)> {
    let (ip_str, prefix) = s.split_once('/')?;
    let ip: Ipv6Addr = ip_str.parse().ok()?;
    let prefix: u32 = prefix.parse().ok()?;
    if prefix > 128 {
        return None;
    }
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    Some((u128::from(ip), mask))
}

fn parse_range(s: &str) -> Option<(u32, u32)> {
    let (ip_str, prefix) = s.split_once('/')?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix: u32 = prefix.parse().ok()?;
    if prefix > 32 {
        return None;
    }
    let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
    Some((u32::from(ip), mask))
}

impl DnsConfig {
    /// 兼容 Mihomo/Clash 常用的 `enhanced-mode: fake-ip` 写法。
    pub fn normalize(&mut self) {
        if self
            .enhanced_mode
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("fake-ip"))
        {
            self.fake_ip = true;
        }
    }
}

/// 启动内置 DNS 服务，返回共享状态与后台任务句柄。
pub async fn start(
    mut cfg: DnsConfig,
) -> anyhow::Result<(Arc<DnsState>, tokio::task::JoinHandle<()>)> {
    cfg.normalize();
    let state = Arc::new(DnsState::new(&cfg));
    let sock = Arc::new(UdpSocket::bind(&cfg.listen).await?);
    tracing::info!("DNS server listening on {} (fake_ip={})", cfg.listen, cfg.fake_ip);

    let state_clone = state.clone();
    let handle = tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let (n, peer) = match sock.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    tracing::warn!("dns recv error: {e}");
                    continue;
                }
            };
            if n < 12 {
                continue;
            }
            let query = buf[..n].to_vec();
            let sock = sock.clone();
            let state = state_clone.clone();
            let cfg = cfg.clone();
            tokio::spawn(async move {
                if let Ok(resp) = handle_query(&query, &cfg, &state).await {
                    let _ = sock.send_to(&resp, peer).await;
                }
            });
        }
    });

    Ok((state, handle))
}

async fn handle_query(
    query: &[u8],
    cfg: &DnsConfig,
    state: &DnsState,
) -> anyhow::Result<Vec<u8>> {
    let txid = u16::from_be_bytes([query[0], query[1]]);
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount == 0 || (flags & 0x8000) != 0 {
        anyhow::bail!("not a standard dns query");
    }
    let (qname, off) = parse_qname(query, 12).ok_or_else(|| anyhow::anyhow!("bad qname"))?;
    if off + 4 > query.len() {
        anyhow::bail!("truncated question");
    }
    let qtype = u16::from_be_bytes([query[off], query[off + 1]]);
    let qclass = u16::from_be_bytes([query[off + 2], query[off + 3]]);
    let question_end = off + 4;

    // fake-ip 模式：对未被 filter 排除的域名直接分配假 IP（A → IPv4，AAAA → IPv6）。
    if cfg.fake_ip && !is_filtered(&qname, &cfg.fake_ip_filter) {
        if qtype == 1 {
            let ip = state.allocate(&qname);
            tracing::debug!("dns fake-ip {qname} -> {ip}");
            return Ok(build_response(
                txid,
                &query[12..question_end],
                qtype,
                qclass,
                Some(IpAddr::V4(ip)),
            ));
        }
        if qtype == 28 {
            let ip = state.allocate_v6(&qname);
            tracing::debug!("dns fake-ip6 {qname} -> {ip}");
            return Ok(build_response(
                txid,
                &query[12..question_end],
                qtype,
                qclass,
                Some(IpAddr::V6(ip)),
            ));
        }
        // HTTPS(65)/SVCB(64) 在 fake-ip 模式下直接回空 NOERROR，避免走上游超时拖慢解析。
        if qtype == 64 || qtype == 65 {
            return Ok(build_nodata(txid, &query[12..question_end]));
        }
    }

    // 转发到上游 DNS：nameserver-policy 优先，其次 nameserver，失败退 fallback。
    let policy = cfg.policy_servers(&qname);
    let primary: &[String] = policy.as_deref().unwrap_or(&cfg.nameserver);
    let upstream = query_upstream_routed(query, &qname, primary, cfg, state).await;
    let answer = match upstream {
        Some(resp) => extract_answer_ip(&resp, qtype),
        None if policy.is_none() && !cfg.fallback.is_empty() => {
            match query_upstream_routed(query, &qname, &cfg.fallback, cfg, state).await {
                Some(resp) => extract_answer_ip(&resp, qtype),
                None => None,
            }
        }
        None => None,
    };
    Ok(build_response(txid, &query[12..question_end], qtype, qclass, answer))
}

/// 按 respect-rules 决定直连查询还是经代理组转发到上游。
async fn query_upstream_routed(
    query: &[u8],
    qname: &str,
    servers: &[String],
    cfg: &DnsConfig,
    state: &DnsState,
) -> Option<Vec<u8>> {
    if cfg.respect_rules {
        if let Some(core) = state.core() {
            let target = crate::outbound::Target {
                host: qname.to_string(),
                port: 53,
            };
            let meta = crate::core::ConnMeta::default();
            if let Ok(resolved) = core.select_resolved(&target, &meta).await {
                let is_direct = matches!(
                    resolved.representative(),
                    Some(crate::config::Proxy::Direct { .. })
                );
                if !is_direct {
                    // 经代理组把 DNS 查询转发到上游（TCP/DoT/DoH 均可）。
                    for server in servers {
                        if let Some(resp) =
                            query_via_proxy(query, server, &core, &resolved).await
                        {
                            return Some(resp);
                        }
                    }
                    return None;
                }
            }
        }
    }
    query_upstream(query, servers).await
}

/// 经代理出站查询上游 DNS：plain/tls 走 DNS-over-TCP，https 走 DoH POST。
async fn query_via_proxy(
    query: &[u8],
    server: &str,
    core: &Arc<crate::core::Core>,
    resolved: &crate::proxy::Resolved,
) -> Option<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (host, port, kind) = parse_upstream(server)?;
    let target = crate::outbound::Target {
        host: host.clone(),
        port,
    };
    let conn = core.connect_via_resolved(resolved, &target).await.ok()?;
    let mut stream = conn.into_boxed_stream();
    let fut = async {
        match kind {
            UpstreamKind::Doh { path } => {
                let mut tls = crate::outbound::tls::connect_any(stream, &host, false)
                    .await
                    .ok()?;
                let req = format!(
                    "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    query.len()
                );
                tls.write_all(req.as_bytes()).await.ok()?;
                tls.write_all(query).await.ok()?;
                let mut raw = Vec::new();
                tls.read_to_end(&mut raw).await.ok()?;
                let split = raw.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
                let body = &raw[split..];
                // chunked 传输时粗略解码；Content-Length 时 body 即报文。
                decode_http_body(&raw[..split], body)
            }
            UpstreamKind::Dot => {
                let mut tls = crate::outbound::tls::connect_any(stream, &host, false)
                    .await
                    .ok()?;
                write_dns_tcp(&mut tls, query).await?;
                read_dns_tcp(&mut tls).await
            }
            UpstreamKind::Udp => {
                write_dns_tcp(&mut stream, query).await?;
                read_dns_tcp(&mut stream).await
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .ok()
        .flatten()
}

async fn write_dns_tcp<S>(stream: &mut S, query: &[u8]) -> Option<()>
where
    S: tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    stream
        .write_all(&(query.len() as u16).to_be_bytes())
        .await
        .ok()?;
    stream.write_all(query).await.ok()?;
    stream.flush().await.ok()
}

async fn read_dns_tcp<S>(stream: &mut S) -> Option<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await.ok()?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len < 12 || len > 65535 {
        return None;
    }
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).await.ok()?;
    Some(resp)
}

fn decode_http_body(head: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    let head_text = String::from_utf8_lossy(head).to_ascii_lowercase();
    if !head_text.contains(" 200") {
        return None;
    }
    if head_text.contains("transfer-encoding: chunked") {
        let mut out = Vec::new();
        let mut rest = body;
        loop {
            let line_end = rest.windows(2).position(|w| w == b"\r\n")?;
            let size = usize::from_str_radix(
                String::from_utf8_lossy(&rest[..line_end]).trim(),
                16,
            )
            .ok()?;
            rest = &rest[line_end + 2..];
            if size == 0 {
                break;
            }
            if rest.len() < size {
                return None;
            }
            out.extend_from_slice(&rest[..size]);
            rest = &rest[size..];
            if rest.starts_with(b"\r\n") {
                rest = &rest[2..];
            }
        }
        return Some(out);
    }
    Some(body.to_vec())
}

#[derive(Debug, PartialEq)]
enum UpstreamKind {
    Udp,
    Dot,
    Doh { path: String },
}

/// 解析上游写法：`1.1.1.1` / `1.1.1.1:53` / `tls://dns.google` / `https://dns.google/dns-query`。
fn parse_upstream(server: &str) -> Option<(String, u16, UpstreamKind)> {
    let s = server.trim();
    if let Some(rest) = s.strip_prefix("https://") {
        let (authority, path) = match rest.split_once('/') {
            Some((a, p)) => (a, format!("/{p}")),
            None => (rest, "/dns-query".to_string()),
        };
        let (host, port) = split_host_port(authority, 443);
        return Some((host, port, UpstreamKind::Doh { path }));
    }
    if let Some(rest) = s.strip_prefix("tls://") {
        let authority = rest.split('/').next().unwrap_or(rest);
        let (host, port) = split_host_port(authority, 853);
        return Some((host, port, UpstreamKind::Dot));
    }
    let plain = s.strip_prefix("udp://").unwrap_or(s);
    let (host, port) = split_host_port(plain, 53);
    Some((host, port, UpstreamKind::Udp))
}

fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail
                .strip_prefix(':')
                .and_then(|p| p.parse().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    match authority.rsplit_once(':') {
        Some((host, p)) => match p.parse::<u16>() {
            Ok(port) => (host.to_string(), port),
            Err(_) => (authority.to_string(), default_port),
        },
        None => (authority.to_string(), default_port),
    }
}

async fn query_upstream(query: &[u8], servers: &[String]) -> Option<Vec<u8>> {
    let txid = u16::from_be_bytes([query[0], query[1]]).wrapping_add(1);
    let mut out = query.to_vec();
    out[0..2].copy_from_slice(&txid.to_be_bytes());
    for s in servers {
        let resp = match parse_upstream(s) {
            Some((host, port, UpstreamKind::Doh { path })) => {
                query_doh(&out, &host, port, &path).await
            }
            Some((host, port, UpstreamKind::Dot)) => query_dot(&out, &host, port).await,
            _ => query_udp(&out, s).await,
        };
        if let Some(mut resp) = resp {
            if resp.len() >= 12 {
                resp[0] = query[0];
                resp[1] = query[1];
                return Some(resp);
            }
        }
    }
    None
}

async fn query_udp(out: &[u8], server: &str) -> Option<Vec<u8>> {
    let addr = resolve_server(server).await?;
    // 按上游地址族绑定 UDP socket，IPv6 DNS 服务器也能用。
    let send = bind_udp_for(addr).await.ok()?;
    let mut buf = vec![0u8; 4096];
    send.send_to(out, addr).await.ok()?;
    let recv = tokio::time::timeout(Duration::from_secs(2), send.recv_from(&mut buf)).await;
    match recv {
        Ok(Ok((n, _))) if n >= 12 => Some(buf[..n].to_vec()),
        _ => None,
    }
}

/// DoT：TLS(853) 上的 DNS-over-TCP。
async fn query_dot(query: &[u8], host: &str, port: u16) -> Option<Vec<u8>> {
    let fut = async {
        let tcp = tokio::net::TcpStream::connect((host, port)).await.ok()?;
        let mut tls = crate::outbound::tls::connect_any(tcp, host, false)
            .await
            .ok()?;
        write_dns_tcp(&mut tls, query).await?;
        read_dns_tcp(&mut tls).await
    };
    tokio::time::timeout(Duration::from_secs(5), fut)
        .await
        .ok()
        .flatten()
}

/// DoH：RFC 8484，POST application/dns-message，失败退 GET ?dns=base64url。
/// reqwest 是 blocking 客户端，放 spawn_blocking 避免阻塞 runtime。
async fn query_doh(query: &[u8], host: &str, port: u16, path: &str) -> Option<Vec<u8>> {
    let url = if port == 443 {
        format!("https://{host}{path}")
    } else {
        format!("https://{host}:{port}{path}")
    };
    let query = query.to_vec();
    let fut = tokio::task::spawn_blocking(move || -> Option<Vec<u8>> {
        use base64::Engine;
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .ok()?;
        let resp = client
            .post(&url)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(query.clone())
            .send()
            .ok()?;
        if resp.status().is_success() {
            if let Ok(bytes) = resp.bytes() {
                if bytes.len() >= 12 {
                    return Some(bytes.to_vec());
                }
            }
        }
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&query);
        let resp = client
            .get(format!("{url}?dns={encoded}"))
            .header("accept", "application/dns-message")
            .send()
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let bytes = resp.bytes().ok()?;
        (bytes.len() >= 12).then(|| bytes.to_vec())
    });
    tokio::time::timeout(Duration::from_secs(8), fut)
        .await
        .ok()
        .and_then(|r| r.ok())
        .flatten()
}

async fn resolve_server(s: &str) -> Option<SocketAddr> {
    if let Ok(addr) = s.parse::<SocketAddr>() {
        return Some(addr);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    tokio::net::lookup_host((s, 53)).await.ok()?.next()
}

fn is_filtered(domain: &str, filters: &[String]) -> bool {
    let d = domain.to_ascii_lowercase();
    filters.iter().any(|f| {
        let f = f.trim().to_ascii_lowercase();
        if let Some(suffix) = f.strip_prefix('.') {
            d == suffix || d.ends_with(&format!(".{suffix}"))
        } else {
            d == f || d.ends_with(&format!(".{f}"))
        }
    })
}

fn parse_qname(pkt: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    loop {
        let len = *pkt.get(off)? as usize;
        off += 1;
        if len == 0 {
            break;
        }
        if len > 63 || off + len > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[off..off + len]).to_string());
        off += len;
    }
    Some((labels.join("."), off))
}

/// 从 DNS 响应中提取 A / AAAA 记录（跳过 CNAME 链）。
fn extract_answer_ip(resp: &[u8], qtype: u16) -> Option<IpAddr> {
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if ancount == 0 {
        return None;
    }
    let (_, off) = parse_qname(resp, 12)?;
    let mut off = off + 4;
    for _ in 0..ancount {
        // 名称可能是指针（0xC0）或标签序列。
        let rtype;
        let rdlength;
        if off + 2 > resp.len() {
            return None;
        }
        if resp[off] & 0xC0 == 0xC0 {
            off += 2;
        } else {
            let (_, next) = parse_qname(resp, off)?;
            off = next;
        }
        if off + 10 > resp.len() {
            return None;
        }
        rtype = u16::from_be_bytes([resp[off], resp[off + 1]]);
        rdlength = u16::from_be_bytes([resp[off + 8], resp[off + 9]]) as usize;
        off += 10;
        if off + rdlength > resp.len() {
            return None;
        }
        if rtype == qtype && rtype == 1 && rdlength == 4 {
            return Some(IpAddr::V4(Ipv4Addr::new(
                resp[off], resp[off + 1], resp[off + 2], resp[off + 3],
            )));
        }
        if rtype == qtype && rtype == 28 && rdlength == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&resp[off..off + 16]);
            return Some(IpAddr::V6(std::net::Ipv6Addr::from(octets)));
        }
        off += rdlength;
    }
    None
}

/// 构造空应答（NOERROR，0 条记录）。
fn build_nodata(txid: u16, question: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(question.len() + 12);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(question);
    out
}

fn build_response(
    txid: u16,
    question: &[u8],
    qtype: u16,
    qclass: u16,
    answer: Option<IpAddr>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&txid.to_be_bytes());
    let flags = if answer.is_some() { 0x8180u16 } else { 0x8183u16 };
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&(if answer.is_some() { 1u16 } else { 0u16 }).to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out.extend_from_slice(question);
    if let Some(ip) = answer {
        // Name pointer -> question name
        out.extend_from_slice(&[0xC0, 0x0C]);
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&1u16.to_be_bytes()); // A
                out.extend_from_slice(&qclass.to_be_bytes());
                out.extend_from_slice(&60u32.to_be_bytes()); // TTL
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&28u16.to_be_bytes()); // AAAA
                out.extend_from_slice(&qclass.to_be_bytes());
                out.extend_from_slice(&60u32.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    let _ = qtype;
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fake_ip_allocation() {
        let cfg = DnsConfig::default();
        let state = DnsState::new(&cfg);
        let ip1 = state.allocate("example.com");
        let ip2 = state.allocate("example.com");
        let ip3 = state.allocate("other.com");
        assert_eq!(ip1, ip2);
        assert_ne!(ip1, ip3);
        assert_eq!(state.resolve_fake(IpAddr::V4(ip1)).as_deref(), Some("example.com"));
        assert!(state.is_fake(IpAddr::V4(ip3)));
        assert!(!state.is_fake(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));

        // IPv6 fake-ip
        let v6a = state.allocate_v6("example.com");
        let v6b = state.allocate_v6("example.com");
        let v6c = state.allocate_v6("other.com");
        assert_eq!(v6a, v6b);
        assert_ne!(v6a, v6c);
        assert_eq!(state.resolve_fake(IpAddr::V6(v6a)).as_deref(), Some("example.com"));
        assert!(state.is_fake(IpAddr::V6(v6c)));
        assert!(!state.is_fake(IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, 0x8888))));
    }

    #[test]
    fn enhanced_mode_fake_ip_compat() {
        let mut cfg: DnsConfig = serde_yaml::from_str(
            "enable: true\nlisten: 127.0.0.1:1053\nenhanced-mode: fake-ip\nfake-ip-range: 198.18.0.1/16\n",
        )
        .unwrap();
        assert!(!cfg.fake_ip);
        cfg.normalize();
        assert!(cfg.fake_ip);

        let mut redir: DnsConfig = serde_yaml::from_str("enhanced-mode: redir-host\n").unwrap();
        redir.normalize();
        assert!(!redir.fake_ip);
    }

    #[tokio::test]
    async fn fake_ip_answers_a_and_aaaa() {
        let cfg = DnsConfig {
            fake_ip: true,
            ..Default::default()
        };
        let state = DnsState::new(&cfg);
        // 构造 example.com 的 A / AAAA 查询
        let mut q = Vec::new();
        q.extend_from_slice(&[0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        for label in ["example", "com"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        let mut a = q.clone();
        a.extend_from_slice(&1u16.to_be_bytes());
        a.extend_from_slice(&1u16.to_be_bytes());
        let resp = state.handle(&a).await.unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1); // ANCOUNT
        assert_eq!(&resp[resp.len() - 4..], &state.allocate("example.com").octets());

        let mut aaaa = q;
        aaaa.extend_from_slice(&28u16.to_be_bytes());
        aaaa.extend_from_slice(&1u16.to_be_bytes());
        let resp6 = state.handle(&aaaa).await.unwrap();
        assert_eq!(u16::from_be_bytes([resp6[6], resp6[7]]), 1);
        assert_eq!(
            u16::from_be_bytes([resp6[resp6.len() - 26], resp6[resp6.len() - 25]]),
            28
        );
        let mut got = [0u8; 16];
        got.copy_from_slice(&resp6[resp6.len() - 16..]);
        assert_eq!(Ipv6Addr::from(got), state.allocate_v6("example.com"));
    }

    #[tokio::test]
    async fn fake_ip_https_svcb_returns_fast_nodata() {
        let cfg = DnsConfig {
            fake_ip: true,
            ..Default::default()
        };
        let state = DnsState::new(&cfg);
        let mut q = Vec::new();
        q.extend_from_slice(&[0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        for label in ["example", "com"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&65u16.to_be_bytes()); // HTTPS / SVCB
        q.extend_from_slice(&1u16.to_be_bytes());
        let start = std::time::Instant::now();
        let resp = state.handle(&q).await.unwrap();
        assert!(start.elapsed() < std::time::Duration::from_millis(200));
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0); // ANCOUNT = 0
        assert_eq!(resp[3] & 0x0f, 0); // NOERROR
    }

    #[test]
    fn nameserver_policy_longest_suffix() {
        let cfg: DnsConfig = serde_yaml::from_str(
            "nameserver-policy:\n  '+.example.com': ['https://dns.example/dns-query']\n  'sub.example.com': 'tls://dns.sub'\n  'cn': '223.5.5.5'\n",
        )
        .unwrap();
        assert_eq!(
            cfg.policy_servers("www.example.com").unwrap(),
            vec!["https://dns.example/dns-query"]
        );
        assert_eq!(
            cfg.policy_servers("a.sub.example.com").unwrap(),
            vec!["tls://dns.sub"]
        );
        assert_eq!(cfg.policy_servers("x.cn").unwrap(), vec!["223.5.5.5"]);
        assert!(cfg.policy_servers("other.org").is_none());
    }

    #[test]
    fn upstream_kinds_parse() {
        assert_eq!(
            parse_upstream("https://dns.google/dns-query"),
            Some((
                "dns.google".into(),
                443,
                UpstreamKind::Doh {
                    path: "/dns-query".into()
                }
            ))
        );
        assert_eq!(
            parse_upstream("tls://1.1.1.1"),
            Some(("1.1.1.1".into(), 853, UpstreamKind::Dot))
        );
        assert_eq!(
            parse_upstream("223.5.5.5"),
            Some(("223.5.5.5".into(), 53, UpstreamKind::Udp))
        );
    }

    /// 真实网络冒烟（手动跑：cargo test -- --ignored doh_dot_live）。
    #[tokio::test]
    #[ignore]
    async fn doh_dot_live() {
        let mut q = Vec::new();
        q.extend_from_slice(&[0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        for label in ["example", "com"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        let resp = query_doh(&q, "dns.google", 443, "/dns-query")
            .await
            .expect("doh response");
        assert!(extract_answer_ip(&resp, 1).is_some(), "doh answer ip");
        let resp = query_dot(&q, "1.1.1.1", 853).await.expect("dot response");
        assert!(extract_answer_ip(&resp, 1).is_some(), "dot answer ip");
    }

    #[test]
    fn http_body_decode() {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n";
        assert_eq!(decode_http_body(head, b"abcd").unwrap(), b"abcd");
        let head = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert_eq!(
            decode_http_body(head, b"2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n").unwrap(),
            b"abcd"
        );
        assert!(decode_http_body(b"HTTP/1.1 500 Err\r\n\r\n", b"x").is_none());
    }

    #[test]
    fn qname_parse() {
        let pkt = [3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0];
        let (name, off) = parse_qname(&pkt, 0).unwrap();
        assert_eq!(name, "www.example.com");
        assert_eq!(off, pkt.len());
    }
}
