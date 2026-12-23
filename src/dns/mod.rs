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
        }
    }

    /// 处理一个 DNS 查询报文（TUN DNS 劫持与内置监听共用）。
    pub async fn handle(&self, query: &[u8]) -> Option<Vec<u8>> {
        handle_query(query, &self.cfg, self).await.ok()
    }

    /// 为域名分配（或复用）一个 IPv6 fake-ip。
    pub fn allocate_v6(&self, domain: &str) -> Ipv6Addr {
        let key = domain.to_ascii_lowercase();
        if let Some(ip) = self.v6_domain_to_ip.lock().unwrap().get(&key) {
            return *ip;
        }
        let ip = {
            let mut next = self.v6_next.lock().unwrap();
            let ip = Ipv6Addr::from(*next);
            *next = next.wrapping_add(1);
            ip
        };
        self.v6_ip_to_domain.lock().unwrap().insert(ip, key.clone());
        self.v6_domain_to_ip.lock().unwrap().insert(key, ip);
        ip
    }

    /// 为域名分配（或复用）一个 fake-ip。
    pub fn allocate(&self, domain: &str) -> Ipv4Addr {
        let key = domain.to_ascii_lowercase();
        if let Some(ip) = self.domain_to_ip.lock().unwrap().get(&key) {
            return *ip;
        }
        let n = self.next_ip.fetch_add(1, Ordering::Relaxed);
        let ip = Ipv4Addr::from(if (n & self.mask) == self.mask {
            self.next_ip.store(self.base, Ordering::Relaxed);
            self.base
        } else {
            n
        });
        self.ip_to_domain.lock().unwrap().insert(ip, key.clone());
        self.domain_to_ip.lock().unwrap().insert(key, ip);
        ip
    }

    /// 将 fake-ip 还原为域名。
    pub fn resolve_fake(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(v4) => self.ip_to_domain.lock().unwrap().get(&v4).cloned(),
            IpAddr::V6(v6) => self.v6_ip_to_domain.lock().unwrap().get(&v6).cloned(),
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

    // 转发到上游 DNS，解析应答中的 A/AAAA 记录。
    let upstream = query_upstream(query, &cfg.nameserver).await;
    let answer = match upstream {
        Some(resp) => extract_answer_ip(&resp, qtype),
        None if !cfg.fallback.is_empty() => {
            match query_upstream(query, &cfg.fallback).await {
                Some(resp) => extract_answer_ip(&resp, qtype),
                None => None,
            }
        }
        None => None,
    };
    Ok(build_response(txid, &query[12..question_end], qtype, qclass, answer))
}

async fn query_upstream(query: &[u8], servers: &[String]) -> Option<Vec<u8>> {
    let txid = u16::from_be_bytes([query[0], query[1]]).wrapping_add(1);
    let mut out = query.to_vec();
    out[0..2].copy_from_slice(&txid.to_be_bytes());
    for s in servers {
        let addr = match resolve_server(s).await {
            Some(a) => a,
            None => continue,
        };
        // 按上游地址族绑定 UDP socket，IPv6 DNS 服务器也能用。
        let send = match bind_udp_for(addr).await {
            Ok(s) => s,
            Err(_) => continue,
        };
        let mut buf = vec![0u8; 4096];
        if send.send_to(&out, addr).await.is_err() {
            continue;
        }
        let recv = tokio::time::timeout(Duration::from_secs(2), send.recv_from(&mut buf)).await;
        if let Ok(Ok((n, _))) = recv {
            if n >= 12 {
                let mut resp = buf[..n].to_vec();
                resp[0] = query[0];
                resp[1] = query[1];
                return Some(resp);
            }
        }
    }
    None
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
    fn qname_parse() {
        let pkt = [3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0];
        let (name, off) = parse_qname(&pkt, 0).unwrap();
        assert_eq!(name, "www.example.com");
        assert_eq!(off, pkt.len());
    }
}
