//! 内置 DNS 服务器：支持 fake-ip 与上游转发，为 VPN/TUN 场景提供域名还原能力。

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::net::UdpSocket;

use crate::net::bind_udp_for;
use crate::router::rule_provider::RuleProviderStore;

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
    /// 是否启用 IPv6 解析（默认 true 保持旧行为）；显式 false 时 AAAA 返回空应答，
    /// 且不分配 IPv6 fake-ip。
    pub ipv6: bool,
    /// 解析代理节点域名用的上游；条目可带 `#组名` 后缀表示经该组查询，
    /// 如 `https://doh.pub/dns-query#PROXY`、`223.5.5.5#DIRECT`。
    #[serde(alias = "proxy-server-nameserver", default)]
    pub proxy_server_nameserver: Vec<String>,
    /// respect-rules 下规则判 DIRECT 的查询优先用的上游。
    #[serde(alias = "direct-nameserver", default)]
    pub direct_nameserver: Vec<String>,
    /// 解析 DoH/DoT 上游主机名用的上游（应为纯 IP 的 UDP 服务器）。
    #[serde(alias = "default-nameserver", default)]
    pub default_nameserver: Vec<String>,
    /// 是否使用顶层 `hosts:` 映射（默认 true，同 mihomo）；映射本身经
    /// `DnsState::set_hosts` 注入。
    #[serde(alias = "use-hosts")]
    pub use_hosts: bool,
    /// fake-ip 映射落盘（profile.store-fake-ip 由整合方注入到此或调
    /// `DnsState::set_store_fake_ip`）。
    #[serde(alias = "store-fake-ip", default)]
    pub store_fake_ip: bool,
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
    /// 按 nameserver-policy 为域名选上游；无命中返回 None。
    /// 优先级：域名后缀键最长匹配优先；无后缀命中时再查 `rule-set:名字` 键
    /// （需经 `DnsState::set_rule_providers` 注入 store，多个命中按键名排序取第一个，
    /// 保证确定性）。
    pub fn policy_servers(
        &self,
        domain: &str,
        store: Option<&RuleProviderStore>,
    ) -> Option<Vec<String>> {
        let d = domain.trim_end_matches('.').to_ascii_lowercase();
        let mut best: Option<(usize, Vec<String>)> = None;
        for (pattern, servers) in &self.nameserver_policy {
            let pat = pattern.trim();
            if pat.to_ascii_lowercase().starts_with("rule-set:") {
                continue;
            }
            let pat = pat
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
        if let Some((_, servers)) = best {
            return Some(servers);
        }
        let store = store?;
        let mut rule_set_keys: Vec<(&String, &PolicyServers)> = self
            .nameserver_policy
            .iter()
            .filter(|(k, _)| k.trim().to_ascii_lowercase().starts_with("rule-set:"))
            .collect();
        rule_set_keys.sort_by(|a, b| a.0.cmp(b.0));
        for (pattern, servers) in rule_set_keys {
            let name = pattern.trim()[ "rule-set:".len()..].trim();
            if !name.is_empty() && store.matches_domain(name, &d) {
                return Some(servers.list());
            }
        }
        None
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
            ipv6: true,
            proxy_server_nameserver: Vec::new(),
            direct_nameserver: Vec::new(),
            default_nameserver: Vec::new(),
            use_hosts: true,
            store_fake_ip: false,
        }
    }
}

/// fake-ip 每池（v4 / v6 各一池）映射上限，超出按分配顺序淘汰最旧条目，
/// 防止长跑时映射表只增不减吃内存（参考 concord 的 65536/池）。
pub const FAKE_IP_POOL_CAP: usize = 65536;

/// fake-ip 映射状态，供路由与 TUN 还原使用。
pub struct DnsState {
    cfg: DnsConfig,
    next_ip: AtomicU32,
    ip_to_domain: Mutex<HashMap<Ipv4Addr, String>>,
    domain_to_ip: Mutex<HashMap<String, Ipv4Addr>>,
    /// v4 分配顺序（FIFO 淘汰用，只记域名）。
    v4_order: Mutex<VecDeque<String>>,
    base: u32,
    mask: u32,
    /// IPv6 fake-ip 分配游标与映射（AAAA 查询）。
    v6_next: Mutex<u128>,
    v6_ip_to_domain: Mutex<HashMap<Ipv6Addr, String>>,
    v6_domain_to_ip: Mutex<HashMap<String, Ipv6Addr>>,
    /// v6 分配顺序（FIFO 淘汰用，只记域名）。
    v6_order: Mutex<VecDeque<String>>,
    /// respect-rules 时回查路由的 Core 弱引用（避免循环引用）。
    core: Mutex<Option<std::sync::Weak<crate::core::Core>>>,
    /// 顶层 `hosts:` 映射（域名小写 → IP 或域名列表），整合方经 set_hosts 注入。
    hosts: Mutex<HashMap<String, Vec<String>>>,
    /// rule-providers 仓库（fake-ip-filter / nameserver-policy 的 `rule-set:` 引用）。
    rule_providers: Mutex<Option<Arc<RuleProviderStore>>>,
    /// store-fake-ip 落盘状态：(路径, 上次写入时刻)，None 表示不落盘。
    persist: Mutex<Option<(PathBuf, Instant)>>,
}

/// store-fake-ip 默认落盘路径（当前目录）。
pub const DEFAULT_FAKEIP_STORE_PATH: &str = ".dance-rs-fakeip.json";

impl DnsState {
    fn new(cfg: &DnsConfig) -> Self {
        let (base, mask) = parse_range(&cfg.fake_ip_range).unwrap_or((0xC6120001, 0xFFFF0000));
        let (v6_base, _) = parse_range6(&cfg.fake_ip_range6).unwrap_or((u128::from(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)), u128::MAX << 110));
        let state = Self {
            cfg: cfg.clone(),
            next_ip: AtomicU32::new(base),
            ip_to_domain: Mutex::new(HashMap::new()),
            domain_to_ip: Mutex::new(HashMap::new()),
            v4_order: Mutex::new(VecDeque::new()),
            base,
            mask,
            v6_next: Mutex::new(v6_base),
            v6_ip_to_domain: Mutex::new(HashMap::new()),
            v6_domain_to_ip: Mutex::new(HashMap::new()),
            v6_order: Mutex::new(VecDeque::new()),
            core: Mutex::new(None),
            hosts: Mutex::new(HashMap::new()),
            rule_providers: Mutex::new(None),
            persist: Mutex::new(None),
        };
        if cfg.store_fake_ip {
            state.set_store_fake_ip(true, None);
        }
        state
    }

    /// 注入 Core 弱引用（respect-rules 路由查询用）。
    /// 同时更新全局配置里的 Core 弱引用（proxy-server-nameserver 的 `#组名` 查询用）。
    pub fn set_core(&self, core: std::sync::Weak<crate::core::Core>) {
        if let Ok(mut guard) = self.core.lock() {
            *guard = Some(core.clone());
        }
        install_global_core(&self.cfg, core);
    }

    /// 注入顶层 `hosts:` 映射（键域名大小写不敏感；值可为 IP 或域名，域名值答 CNAME）。
    pub fn set_hosts(&self, hosts: HashMap<String, Vec<String>>) {
        let normalized = hosts
            .into_iter()
            .map(|(k, v)| {
                (
                    k.trim().trim_end_matches('.').to_ascii_lowercase(),
                    v.into_iter().map(|s| s.trim().to_string()).collect(),
                )
            })
            .collect();
        *lock(&self.hosts) = normalized;
    }

    /// 注入 rule-providers 仓库，供 fake-ip-filter / nameserver-policy 的
    /// `rule-set:名字` 引用查询（与 Router 共用同一 Arc，刷新自动可见）。
    pub fn set_rule_providers(&self, store: Arc<RuleProviderStore>) {
        *lock(&self.rule_providers) = Some(store);
    }

    fn rule_providers(&self) -> Option<Arc<RuleProviderStore>> {
        lock(&self.rule_providers).clone()
    }

    /// 开关 store-fake-ip 落盘。启用时先读回已有映射（path 为 None 用
    /// 当前目录 `.dance-rs-fakeip.json`），之后 allocate 节流写 JSON。
    pub fn set_store_fake_ip(&self, enabled: bool, path: Option<PathBuf>) {
        if !enabled {
            *lock(&self.persist) = None;
            return;
        }
        let path = path.unwrap_or_else(|| PathBuf::from(DEFAULT_FAKEIP_STORE_PATH));
        self.load_persisted(&path);
        // 上次写入时刻回拨，使首次 allocate 立即落盘。
        let last = Instant::now()
            .checked_sub(Duration::from_secs(60))
            .unwrap_or_else(Instant::now);
        *lock(&self.persist) = Some((path, last));
    }

    /// 读回落盘的 fake-ip 映射（只接受落在 fake 网段内的条目），
    /// 并把分配游标推到已用地址之后，避免新分配撞上旧映射。
    fn load_persisted(&self, path: &PathBuf) {
        let Ok(text) = std::fs::read_to_string(path) else {
            return;
        };
        let Ok(doc) = serde_json::from_str::<serde_json::Value>(&text) else {
            tracing::warn!("store-fake-ip: ignore corrupt {}", path.display());
            return;
        };
        let mut count = 0usize;
        if let Some(v4) = doc.get("v4").and_then(|v| v.as_object()) {
            let mut max_used: Option<u32> = None;
            for (domain, ip) in v4 {
                let Some(ip) = ip.as_str().and_then(|s| s.parse::<Ipv4Addr>().ok()) else {
                    continue;
                };
                if !self.is_fake(IpAddr::V4(ip)) {
                    continue;
                }
                let key = domain.to_ascii_lowercase();
                if lock(&self.domain_to_ip).insert(key.clone(), ip).is_none() {
                    lock(&self.v4_order).push_back(key.clone());
                }
                lock(&self.ip_to_domain).insert(ip, key);
                max_used = Some(max_used.map_or(u32::from(ip), |m| m.max(u32::from(ip))));
                count += 1;
            }
            if let Some(max) = max_used {
                let next = max.wrapping_add(1);
                if (next & self.mask) == (self.base & self.mask) {
                    self.next_ip.store(next, Ordering::Relaxed);
                }
            }
        }
        if let Some(v6) = doc.get("v6").and_then(|v| v.as_object()) {
            let mut max_used: Option<u128> = None;
            for (domain, ip) in v6 {
                let Some(ip) = ip.as_str().and_then(|s| s.parse::<Ipv6Addr>().ok()) else {
                    continue;
                };
                if !self.is_fake(IpAddr::V6(ip)) {
                    continue;
                }
                let key = domain.to_ascii_lowercase();
                if lock(&self.v6_domain_to_ip).insert(key.clone(), ip).is_none() {
                    lock(&self.v6_order).push_back(key.clone());
                }
                lock(&self.v6_ip_to_domain).insert(ip, key);
                max_used = Some(max_used.map_or(u128::from(ip), |m| m.max(u128::from(ip))));
                count += 1;
            }
            if let Some(max) = max_used {
                *lock(&self.v6_next) = max.wrapping_add(1);
            }
        }
        // 落盘文件可能超上限（旧版本无上限）：读回后同样淘汰。
        self.evict_v4_over_cap();
        self.evict_v6_over_cap();
        if count > 0 {
            tracing::info!("store-fake-ip: restored {count} mappings from {}", path.display());
        }
    }

    /// 节流落盘（至多每 5 秒写一次，JSON：{"v4":{域名:IP},"v6":{域名:IP}}）。
    fn maybe_persist(&self) {
        let path = {
            let mut guard = lock(&self.persist);
            match guard.as_mut() {
                Some((path, last)) if last.elapsed() >= Duration::from_secs(5) => {
                    *last = Instant::now();
                    path.clone()
                }
                _ => return,
            }
        };
        let doc = serde_json::json!({
            "v4": lock(&self.domain_to_ip)
                .iter()
                .map(|(d, ip)| (d.clone(), ip.to_string()))
                .collect::<HashMap<_, _>>(),
            "v6": lock(&self.v6_domain_to_ip)
                .iter()
                .map(|(d, ip)| (d.clone(), ip.to_string()))
                .collect::<HashMap<_, _>>(),
        });
        let tmp = path.with_extension("json.tmp");
        if std::fs::write(&tmp, doc.to_string()).is_ok() {
            let _ = std::fs::rename(&tmp, &path);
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

    /// v4 池超上限时按分配顺序淘汰最旧映射（双向表同步删）。
    fn evict_v4_over_cap(&self) {
        let mut order = lock(&self.v4_order);
        let mut d2i = lock(&self.domain_to_ip);
        if d2i.len() <= FAKE_IP_POOL_CAP {
            return;
        }
        let mut i2d = lock(&self.ip_to_domain);
        while d2i.len() > FAKE_IP_POOL_CAP {
            let Some(old) = order.pop_front() else { break };
            if let Some(ip) = d2i.remove(&old) {
                if i2d.get(&ip).map(String::as_str) == Some(old.as_str()) {
                    i2d.remove(&ip);
                }
            }
        }
        // 淘汰后容量远超实际条目时回收桶内存，配合周期 malloc_trim 降 RSS。
        if d2i.capacity() > FAKE_IP_POOL_CAP * 2 {
            d2i.shrink_to_fit();
            i2d.shrink_to_fit();
            order.shrink_to_fit();
        }
    }

    /// v6 池超上限时按分配顺序淘汰最旧映射（双向表同步删）。
    fn evict_v6_over_cap(&self) {
        let mut order = lock(&self.v6_order);
        let mut d2i = lock(&self.v6_domain_to_ip);
        if d2i.len() <= FAKE_IP_POOL_CAP {
            return;
        }
        let mut i2d = lock(&self.v6_ip_to_domain);
        while d2i.len() > FAKE_IP_POOL_CAP {
            let Some(old) = order.pop_front() else { break };
            if let Some(ip) = d2i.remove(&old) {
                if i2d.get(&ip).map(String::as_str) == Some(old.as_str()) {
                    i2d.remove(&ip);
                }
            }
        }
        if d2i.capacity() > FAKE_IP_POOL_CAP * 2 {
            d2i.shrink_to_fit();
            i2d.shrink_to_fit();
            order.shrink_to_fit();
        }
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
        // IP 被复用（游标回绕）时清掉旧域名的正向映射，避免陈旧条目累积。
        let replaced = lock(&self.v6_ip_to_domain).insert(ip, key.clone());
        if let Some(old) = replaced {
            if old != key {
                let mut d2i = lock(&self.v6_domain_to_ip);
                if d2i.get(&old) == Some(&ip) {
                    d2i.remove(&old);
                }
            }
        }
        lock(&self.v6_domain_to_ip).insert(key.clone(), ip);
        lock(&self.v6_order).push_back(key);
        self.evict_v6_over_cap();
        self.maybe_persist();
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
        // v4 网段有限（默认 /16），游标回绕复用 IP 时清掉旧域名正向映射，
        // 否则 domain_to_ip 会越过池上限只增不减。
        let replaced = lock(&self.ip_to_domain).insert(ip, key.clone());
        if let Some(old) = replaced {
            if old != key {
                let mut d2i = lock(&self.domain_to_ip);
                if d2i.get(&old) == Some(&ip) {
                    d2i.remove(&old);
                }
            }
        }
        lock(&self.domain_to_ip).insert(key.clone(), ip);
        lock(&self.v4_order).push_back(key);
        self.evict_v4_over_cap();
        self.maybe_persist();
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

/// 全局 DNS 配置（供 `resolve_via_proxy_ns` 在无 DnsState 句柄处解析节点域名）。
struct GlobalDns {
    cfg: DnsConfig,
    core: Option<std::sync::Weak<crate::core::Core>>,
}

static GLOBAL_DNS: OnceLock<Mutex<Option<GlobalDns>>> = OnceLock::new();

fn global_dns() -> &'static Mutex<Option<GlobalDns>> {
    GLOBAL_DNS.get_or_init(|| Mutex::new(None))
}

/// 安装/更新全局 DNS 配置（`start` 自动调用；DNS 未启用但配了
/// proxy-server-nameserver 时整合方也可直接调）。保留已注入的 Core 弱引用。
pub fn install_global(cfg: &DnsConfig) {
    let mut guard = lock(global_dns());
    match guard.as_mut() {
        Some(g) => g.cfg = cfg.clone(),
        None => {
            *guard = Some(GlobalDns {
                cfg: cfg.clone(),
                core: None,
            })
        }
    }
}

fn install_global_core(cfg: &DnsConfig, core: std::sync::Weak<crate::core::Core>) {
    let mut guard = lock(global_dns());
    match guard.as_mut() {
        Some(g) => g.core = Some(core),
        None => {
            *guard = Some(GlobalDns {
                cfg: cfg.clone(),
                core: Some(core),
            })
        }
    }
}

/// 拆分 nameserver 条目的 `#组名` 后缀：`223.5.5.5#PROXY` → (`223.5.5.5`, Some(`PROXY`))；
/// 无后缀或后缀为空返回 (原条目, None)。
pub fn split_server_group(server: &str) -> (String, Option<String>) {
    let s = server.trim();
    match s.rsplit_once('#') {
        Some((addr, group)) if !addr.is_empty() && !group.trim().is_empty() => {
            (addr.trim().to_string(), Some(group.trim().to_string()))
        }
        _ => (s.to_string(), None),
    }
}

/// 是否配了 proxy-server-nameserver（整合方据此决定是否走 `resolve_via_proxy_ns`）。
pub fn proxy_ns_configured() -> bool {
    lock(global_dns())
        .as_ref()
        .map(|g| !g.cfg.proxy_server_nameserver.is_empty())
        .unwrap_or(false)
}

/// 用 proxy-server-nameserver 解析域名（代理节点 server 域名专用，整合方在
/// resolve_host 里优先调用）。未配置 / 全部失败返回 None，调用方回退系统解析。
/// 条目带 `#组名` 时经该组（或节点名）转发查询，`#DIRECT` 或无后缀直连查询。
tokio::task_local! {
    /// 防 proxy-server-nameserver 经组查询时，组内节点域名解析又绕回来递归。
    static IN_PROXY_NS: ();
}

pub async fn resolve_via_proxy_ns(host: &str) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(ip);
    }
    if IN_PROXY_NS.try_with(|_| ()).is_ok() {
        return None;
    }
    IN_PROXY_NS
        .scope((), resolve_via_proxy_ns_inner(host))
        .await
}

async fn resolve_via_proxy_ns_inner(host: &str) -> Option<IpAddr> {
    let (cfg, core) = {
        let guard = lock(global_dns());
        let g = guard.as_ref()?;
        if g.cfg.proxy_server_nameserver.is_empty() {
            return None;
        }
        (g.cfg.clone(), g.core.as_ref().and_then(|w| w.upgrade()))
    };
    let query = build_query(host, 1);
    for entry in &cfg.proxy_server_nameserver {
        let (server, group) = split_server_group(entry);
        let resp = match group.as_deref() {
            None | Some("DIRECT") => {
                query_upstream(&query, std::slice::from_ref(&server), &cfg.default_nameserver)
                    .await
            }
            Some("REJECT") => None,
            Some(name) => {
                let Some(core) = &core else {
                    tracing::warn!("proxy-server-nameserver #{name}: core not injected yet");
                    continue;
                };
                // 按组/节点名取代表节点（relay 组取最后一跳），经它转发 DNS 查询。
                let Some(proxy) = core.proxy_for_probe(name) else {
                    tracing::warn!("proxy-server-nameserver #{name}: unknown group/node");
                    continue;
                };
                let resolved = crate::proxy::Resolved::Single(proxy);
                query_via_proxy(&query, &server, core, &resolved).await
            }
        };
        if let Some(resp) = resp {
            if let Some(ip) = extract_answer_ip(&resp, 1) {
                return Some(ip);
            }
        }
    }
    None
}

/// 构造一个标准 A/AAAA 查询报文。
fn build_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(name.len() + 18);
    q.extend_from_slice(&[0x2a, 0x2a, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

/// 启动内置 DNS 服务，返回共享状态与后台任务句柄。
pub async fn start(
    mut cfg: DnsConfig,
) -> anyhow::Result<(Arc<DnsState>, tokio::task::JoinHandle<()>)> {
    cfg.normalize();
    install_global(&cfg);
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
    let question = &query[12..question_end];

    // dns.ipv6=false：AAAA 直接回空 NOERROR，不分配 fake v6、也不走上游。
    if qtype == 28 && !cfg.ipv6 {
        return Ok(build_nodata(txid, question));
    }

    // hosts 映射优先于 fake-ip / 上游：IP 值直接答 A/AAAA，域名值答 CNAME
    // （目标也在 hosts 里且有对应 IP 时一并附上地址记录）。
    if cfg.use_hosts {
        if let Some(resp) = hosts_answer(txid, question, &qname, qtype, qclass, state) {
            return Ok(resp);
        }
    }

    let store = state.rule_providers();
    // fake-ip 模式：对未被 filter 排除的域名直接分配假 IP（A → IPv4，AAAA → IPv6）。
    if cfg.fake_ip && !is_filtered(&qname, &cfg.fake_ip_filter, store.as_deref()) {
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
    let policy = cfg.policy_servers(&qname, store.as_deref());
    let primary: &[String] = policy.as_deref().unwrap_or(&cfg.nameserver);
    // direct-nameserver 只在未命中 policy 时接管 DIRECT 查询，避免覆盖 policy 指定。
    let upstream =
        query_upstream_routed(query, &qname, primary, cfg, state, policy.is_none()).await;
    let answer = match upstream {
        Some(resp) => extract_answer_ip(&resp, qtype),
        None if policy.is_none() && !cfg.fallback.is_empty() => {
            match query_upstream_routed(query, &qname, &cfg.fallback, cfg, state, true).await {
                Some(resp) => extract_answer_ip(&resp, qtype),
                None => None,
            }
        }
        None => None,
    };
    Ok(build_response(txid, question, qtype, qclass, answer))
}

/// hosts 命中时的应答；未命中返回 None（继续 fake-ip / 上游）。
/// 命中但无对应记录类型（如只有 IPv4 值查 AAAA）回空 NOERROR，不走上游。
fn hosts_answer(
    txid: u16,
    question: &[u8],
    qname: &str,
    qtype: u16,
    qclass: u16,
    state: &DnsState,
) -> Option<Vec<u8>> {
    let hosts = lock(&state.hosts);
    let values = hosts.get(&qname.trim_end_matches('.').to_ascii_lowercase())?;
    // IP 值优先按查询类型答。
    for v in values {
        if let Ok(ip) = v.parse::<IpAddr>() {
            let matches = (qtype == 1 && ip.is_ipv4()) || (qtype == 28 && ip.is_ipv6());
            if matches {
                return Some(build_response(txid, question, qtype, qclass, Some(ip)));
            }
        }
    }
    // 域名值：答 CNAME；目标也在 hosts 且有对应 IP 时附地址记录。
    if let Some(target) = values.iter().find(|v| v.parse::<IpAddr>().is_err()) {
        let target = target.trim_end_matches('.').to_string();
        let target_ip = hosts.get(&target.to_ascii_lowercase()).and_then(|vs| {
            vs.iter()
                .filter_map(|v| v.parse::<IpAddr>().ok())
                .find(|ip| (qtype == 1 && ip.is_ipv4()) || (qtype == 28 && ip.is_ipv6()))
        });
        return Some(build_cname_response(
            txid, question, qclass, &target, target_ip,
        ));
    }
    Some(build_nodata(txid, question))
}

/// 构造 CNAME 应答（可选附一条目标的 A/AAAA 记录）。
fn build_cname_response(
    txid: u16,
    question: &[u8],
    qclass: u16,
    target: &str,
    target_ip: Option<IpAddr>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(question.len() + 64);
    out.extend_from_slice(&txid.to_be_bytes());
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&(if target_ip.is_some() { 2u16 } else { 1u16 }).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(question);
    // CNAME 记录：name 指针指回 question，rdata 为目标域名（不压缩）。
    let mut rdata = Vec::new();
    for label in target.split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        rdata.push(label.len() as u8);
        rdata.extend_from_slice(label.as_bytes());
    }
    rdata.push(0);
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&5u16.to_be_bytes()); // CNAME
    out.extend_from_slice(&qclass.to_be_bytes());
    out.extend_from_slice(&60u32.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    if let Some(ip) = target_ip {
        // 地址记录：name 为目标域名全称。
        out.extend_from_slice(&rdata);
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&1u16.to_be_bytes());
                out.extend_from_slice(&qclass.to_be_bytes());
                out.extend_from_slice(&60u32.to_be_bytes());
                out.extend_from_slice(&4u16.to_be_bytes());
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&28u16.to_be_bytes());
                out.extend_from_slice(&qclass.to_be_bytes());
                out.extend_from_slice(&60u32.to_be_bytes());
                out.extend_from_slice(&16u16.to_be_bytes());
                out.extend_from_slice(&v6.octets());
            }
        }
    }
    out
}

/// 按 respect-rules 决定直连查询还是经代理组转发到上游。
/// `allow_direct_ns` 为真且规则判 DIRECT、配了 direct-nameserver 时，换用它查询。
async fn query_upstream_routed(
    query: &[u8],
    qname: &str,
    servers: &[String],
    cfg: &DnsConfig,
    state: &DnsState,
    allow_direct_ns: bool,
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
                if allow_direct_ns && !cfg.direct_nameserver.is_empty() {
                    return query_upstream(query, &cfg.direct_nameserver, &cfg.default_nameserver)
                        .await;
                }
            }
        }
    }
    query_upstream(query, servers, &cfg.default_nameserver).await
}

/// 经代理出站查询上游 DNS：plain/tls 走 DNS-over-TCP，https 走 DoH POST。
async fn query_via_proxy(
    query: &[u8],
    server: &str,
    core: &Arc<crate::core::Core>,
    resolved: &crate::proxy::Resolved,
) -> Option<Vec<u8>> {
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
                let tls = crate::outbound::tls::connect_any(stream, &host, false)
                    .await
                    .ok()?;
                doh_post_over_stream(tls, &host, &path, query).await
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

async fn query_upstream(
    query: &[u8],
    servers: &[String],
    default_ns: &[String],
) -> Option<Vec<u8>> {
    let txid = u16::from_be_bytes([query[0], query[1]]).wrapping_add(1);
    let mut out = query.to_vec();
    out[0..2].copy_from_slice(&txid.to_be_bytes());
    for s in servers {
        let resp = match parse_upstream(s) {
            Some((host, port, UpstreamKind::Doh { path })) => {
                query_doh(&out, &host, port, &path, default_ns).await
            }
            Some((host, port, UpstreamKind::Dot)) => {
                query_dot(&out, &host, port, default_ns).await
            }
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

/// 用 default-nameserver（纯 UDP 服务器）查 DoH/DoT 上游主机名的 A 记录。
/// 未配置 / 主机已是 IP / 全部失败返回 None，调用方回退系统解析。
async fn resolve_via_default_ns(host: &str, default_ns: &[String]) -> Option<Ipv4Addr> {
    if default_ns.is_empty() || host.parse::<IpAddr>().is_ok() {
        return None;
    }
    let query = build_query(host, 1);
    for entry in default_ns {
        let (server, _) = split_server_group(entry);
        // default-nameserver 只支持 plain UDP 条目，DoH/DoT 条目跳过防递归。
        let Some((h, port, UpstreamKind::Udp)) = parse_upstream(&server) else {
            continue;
        };
        let addr = if port == 53 { h } else { format!("{h}:{port}") };
        if let Some(resp) = query_udp(&query, &addr).await {
            if let Some(IpAddr::V4(ip)) = extract_answer_ip(&resp, 1) {
                return Some(ip);
            }
        }
    }
    None
}

/// DoT：TLS(853) 上的 DNS-over-TCP。主机名为域名时先用 default-nameserver 解析。
async fn query_dot(
    query: &[u8],
    host: &str,
    port: u16,
    default_ns: &[String],
) -> Option<Vec<u8>> {
    let resolved = resolve_via_default_ns(host, default_ns).await;
    let host = host.to_string();
    let fut = async move {
        let tcp = match resolved {
            Some(ip) => tokio::net::TcpStream::connect((ip, port)).await.ok()?,
            None => tokio::net::TcpStream::connect((host.as_str(), port))
                .await
                .ok()?,
        };
        let mut tls = crate::outbound::tls::connect_any(tcp, &host, false)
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

/// 在已建 TLS 的流上发 DoH POST 并解出 DNS 报文（chunked 粗略解码）。
async fn doh_post_over_stream<S>(mut tls: S, host: &str, path: &str, query: &[u8]) -> Option<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query.len()
    );
    tls.write_all(req.as_bytes()).await.ok()?;
    tls.write_all(query).await.ok()?;
    let mut raw = Vec::new();
    tls.read_to_end(&mut raw).await.ok()?;
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    decode_http_body(&raw[..split], &raw[split..])
}

/// DoH：RFC 8484，POST application/dns-message，失败退 GET ?dns=base64url。
/// 主机名为域名且 default-nameserver 解析成功时直连该 IP（SNI/Host 仍用主机名）；
/// 否则 reqwest 是 blocking 客户端，放 spawn_blocking 避免阻塞 runtime。
async fn query_doh(
    query: &[u8],
    host: &str,
    port: u16,
    path: &str,
    default_ns: &[String],
) -> Option<Vec<u8>> {
    if let Some(ip) = resolve_via_default_ns(host, default_ns).await {
        let host_owned = host.to_string();
        let path_owned = path.to_string();
        let query_owned = query.to_vec();
        let fut = async move {
            let tcp = tokio::net::TcpStream::connect((ip, port)).await.ok()?;
            let tls = crate::outbound::tls::connect_any(tcp, &host_owned, false)
                .await
                .ok()?;
            doh_post_over_stream(tls, &host_owned, &path_owned, &query_owned).await
        };
        if let Some(resp) = tokio::time::timeout(Duration::from_secs(5), fut)
            .await
            .ok()
            .flatten()
        {
            return Some(resp);
        }
        // default-nameserver 路径失败则回退下面的系统解析路径。
    }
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

fn is_filtered(domain: &str, filters: &[String], store: Option<&RuleProviderStore>) -> bool {
    let d = domain.to_ascii_lowercase();
    filters.iter().any(|f| {
        let f = f.trim();
        // `rule-set:名字` 引用 rule-provider（domain/classical 可查，ipcidr 不命中）。
        if f.to_ascii_lowercase().starts_with("rule-set:") {
            let name = f["rule-set:".len()..].trim();
            return store.map(|s| s.matches_domain(name, &d)).unwrap_or(false);
        }
        let f = f.to_ascii_lowercase();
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
    fn fake_ip_pool_cap_evicts_oldest() {
        let cfg = DnsConfig::default();
        let state = DnsState::new(&cfg);
        let first = state.allocate("d0.example");
        let first6 = state.allocate_v6("d0.example");
        for i in 1..=FAKE_IP_POOL_CAP {
            state.allocate(&format!("d{i}.example"));
            state.allocate_v6(&format!("d{i}.example"));
        }
        // 两池都封顶，最旧的 d0 被淘汰、最新的保留。
        assert_eq!(lock(&state.domain_to_ip).len(), FAKE_IP_POOL_CAP);
        assert_eq!(lock(&state.v6_domain_to_ip).len(), FAKE_IP_POOL_CAP);
        assert_eq!(state.resolve_fake(IpAddr::V4(first)), None);
        assert_eq!(state.resolve_fake(IpAddr::V6(first6)), None);
        let last = format!("d{FAKE_IP_POOL_CAP}.example");
        assert!(lock(&state.domain_to_ip).contains_key(&last));
        assert!(lock(&state.v6_domain_to_ip).contains_key(&last));
        // 继续分配仍封顶。
        state.allocate("extra.example");
        assert_eq!(lock(&state.domain_to_ip).len(), FAKE_IP_POOL_CAP);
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
            cfg.policy_servers("www.example.com", None).unwrap(),
            vec!["https://dns.example/dns-query"]
        );
        assert_eq!(
            cfg.policy_servers("a.sub.example.com", None).unwrap(),
            vec!["tls://dns.sub"]
        );
        assert_eq!(cfg.policy_servers("x.cn", None).unwrap(), vec!["223.5.5.5"]);
        assert!(cfg.policy_servers("other.org", None).is_none());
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
        let resp = query_doh(&q, "dns.google", 443, "/dns-query", &[])
            .await
            .expect("doh response");
        assert!(extract_answer_ip(&resp, 1).is_some(), "doh answer ip");
        let resp = query_dot(&q, "1.1.1.1", 853, &[]).await.expect("dot response");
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
    fn new_config_fields_parse() {
        let cfg: DnsConfig = serde_yaml::from_str(
            "ipv6: false\nproxy-server-nameserver: ['223.5.5.5#PROXY']\ndirect-nameserver: ['119.29.29.29']\ndefault-nameserver: ['223.5.5.5']\nuse-hosts: false\nstore-fake-ip: true\n",
        )
        .unwrap();
        assert!(!cfg.ipv6);
        assert_eq!(cfg.proxy_server_nameserver, vec!["223.5.5.5#PROXY"]);
        assert_eq!(cfg.direct_nameserver, vec!["119.29.29.29"]);
        assert_eq!(cfg.default_nameserver, vec!["223.5.5.5"]);
        assert!(!cfg.use_hosts);
        assert!(cfg.store_fake_ip);
        // 缺省：ipv6 / use-hosts 为 true（保持旧行为 / 同 mihomo）。
        let cfg: DnsConfig = serde_yaml::from_str("enable: true\n").unwrap();
        assert!(cfg.ipv6);
        assert!(cfg.use_hosts);
        assert!(!cfg.store_fake_ip);
    }

    #[tokio::test]
    async fn ipv6_false_aaaa_returns_empty() {
        let cfg = DnsConfig {
            fake_ip: true,
            ipv6: false,
            ..Default::default()
        };
        let state = DnsState::new(&cfg);
        let resp = state.handle(&build_query("example.com", 28)).await.unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0); // ANCOUNT = 0
        assert_eq!(resp[3] & 0x0f, 0); // NOERROR
        // 未分配 fake v6：首次 allocate_v6 仍是网段起点。
        assert_eq!(
            state.allocate_v6("example.com"),
            Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1)
        );
        // A 查询不受影响。
        let resp = state.handle(&build_query("example.com", 1)).await.unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
    }

    #[tokio::test]
    async fn hosts_ip_and_cname_answers() {
        let cfg = DnsConfig {
            fake_ip: true,
            ..Default::default()
        };
        let state = DnsState::new(&cfg);
        state.set_hosts(HashMap::from([
            ("Example.COM".to_string(), vec!["1.2.3.4".to_string()]),
            ("alias.com".to_string(), vec!["example.com".to_string()]),
            ("lonely.com".to_string(), vec!["target.org".to_string()]),
            ("v6.com".to_string(), vec!["2001:db8::1".to_string()]),
        ]));
        // IP 值优先于 fake-ip。
        let resp = state.handle(&build_query("example.com", 1)).await.unwrap();
        assert_eq!(extract_answer_ip(&resp, 1), Some(IpAddr::from([1, 2, 3, 4])));
        // 域名值：CNAME + 目标的 A 记录（ancount=2）。
        let resp = state.handle(&build_query("alias.com", 1)).await.unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 2);
        let (_, off) = parse_qname(&resp, 12).unwrap();
        let ans = off + 4;
        assert_eq!(&resp[ans..ans + 2], &[0xC0, 0x0C]);
        assert_eq!(u16::from_be_bytes([resp[ans + 2], resp[ans + 3]]), 5); // CNAME
        assert_eq!(extract_answer_ip(&resp, 1), Some(IpAddr::from([1, 2, 3, 4])));
        // 目标不在 hosts：只有 CNAME 一条。
        let resp = state.handle(&build_query("lonely.com", 1)).await.unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
        // 只有 IPv4 值查 AAAA：空 NOERROR，不走上游/fake。
        let resp = state.handle(&build_query("example.com", 28)).await.unwrap();
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0);
        // IPv6 值答 AAAA。
        let resp = state.handle(&build_query("v6.com", 28)).await.unwrap();
        assert_eq!(
            extract_answer_ip(&resp, 28),
            Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)))
        );
        // use-hosts=false 时不查 hosts（回落 fake-ip）。
        let cfg2 = DnsConfig {
            fake_ip: true,
            use_hosts: false,
            ..Default::default()
        };
        let state2 = DnsState::new(&cfg2);
        state2.set_hosts(HashMap::from([(
            "example.com".to_string(),
            vec!["1.2.3.4".to_string()],
        )]));
        let resp = state2.handle(&build_query("example.com", 1)).await.unwrap();
        assert_eq!(
            extract_answer_ip(&resp, 1),
            Some(IpAddr::V4(state2.allocate("example.com")))
        );
    }

    #[test]
    fn rule_set_filter_and_policy() {
        use crate::router::rule_provider::parse_text_ruleset;
        let store = Arc::new(RuleProviderStore::new());
        store.insert(
            "cn",
            parse_text_ruleset(b"+.example.cn\nads.example.com\n", "domain", "text").unwrap(),
        );
        store.insert(
            "ips",
            parse_text_ruleset(b"10.0.0.0/8\n", "ipcidr", "text").unwrap(),
        );
        // fake-ip-filter 的 rule-set: 引用。
        let filters = vec!["rule-set:cn".to_string(), ".local".to_string()];
        assert!(is_filtered("www.example.cn", &filters, Some(&store)));
        assert!(is_filtered("x.ads.example.com", &filters, Some(&store)));
        assert!(is_filtered("printer.local", &filters, Some(&store)));
        assert!(!is_filtered("example.com", &filters, Some(&store)));
        // 无 store 时 rule-set: 条目不命中（不 panic）。
        assert!(!is_filtered("www.example.cn", &filters, None));
        // nameserver-policy 的 rule-set: 键；后缀键优先于 rule-set 键。
        let cfg: DnsConfig = serde_yaml::from_str(
            "nameserver-policy:\n  'rule-set:cn': ['223.5.5.5']\n  'rule-set:ips': ['9.9.9.9']\n  '+.sub.example.cn': ['119.29.29.29']\n",
        )
        .unwrap();
        assert_eq!(
            cfg.policy_servers("www.example.cn", Some(&store)).unwrap(),
            vec!["223.5.5.5"]
        );
        assert_eq!(
            cfg.policy_servers("a.sub.example.cn", Some(&store)).unwrap(),
            vec!["119.29.29.29"],
            "suffix key wins over rule-set key"
        );
        assert!(cfg.policy_servers("example.com", Some(&store)).is_none());
        assert!(cfg.policy_servers("www.example.cn", None).is_none());
    }

    #[test]
    fn split_server_group_parses() {
        assert_eq!(
            split_server_group("223.5.5.5#PROXY"),
            ("223.5.5.5".to_string(), Some("PROXY".to_string()))
        );
        assert_eq!(
            split_server_group("https://doh.pub/dns-query#节点组"),
            (
                "https://doh.pub/dns-query".to_string(),
                Some("节点组".to_string())
            )
        );
        assert_eq!(
            split_server_group("tls://dns.google#DIRECT"),
            ("tls://dns.google".to_string(), Some("DIRECT".to_string()))
        );
        assert_eq!(split_server_group("223.5.5.5"), ("223.5.5.5".to_string(), None));
        assert_eq!(split_server_group("223.5.5.5#"), ("223.5.5.5#".to_string(), None));
    }

    #[tokio::test]
    async fn resolve_via_proxy_ns_direct_udp() {
        // #REJECT 直接跳过；#组名 但 Core 未注入时跳过（均不发网络请求）。
        // 全局配置是进程级状态，相关断言都放在本测试内串行执行，避免并行互扰。
        install_global(&DnsConfig {
            proxy_server_nameserver: vec![
                "223.5.5.5#REJECT".to_string(),
                "223.5.5.5#NO-SUCH-GROUP".to_string(),
            ],
            ..Default::default()
        });
        assert_eq!(resolve_via_proxy_ns("node.example.com").await, None);
        install_global(&DnsConfig::default());
        // 本地 UDP 假上游：收到查询回 A=9.8.7.6。
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 512];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                let q = &buf[..n];
                let Some((_, off)) = parse_qname(q, 12) else {
                    continue;
                };
                let txid = u16::from_be_bytes([q[0], q[1]]);
                let resp = build_response(
                    txid,
                    &q[12..off + 4],
                    1,
                    1,
                    Some(IpAddr::from([9, 8, 7, 6])),
                );
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        // 沙箱环境可能禁止 UDP 发送：先直连探测，不通则跳过本测试的网络部分。
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pbuf = vec![0u8; 512];
        let udp_ok = probe
            .send_to(&build_query("probe.example", 1), ("127.0.0.1", port))
            .await
            .is_ok()
            && tokio::time::timeout(Duration::from_millis(500), probe.recv_from(&mut pbuf))
                .await
                .map(|r| r.is_ok())
                .unwrap_or(false);
        if !udp_ok {
            eprintln!("skip resolve_via_proxy_ns_direct_udp: UDP loopback unavailable");
            return;
        }
        let cfg = DnsConfig {
            proxy_server_nameserver: vec![format!("127.0.0.1:{port}#DIRECT")],
            ..Default::default()
        };
        install_global(&cfg);
        assert!(proxy_ns_configured());
        let ip = resolve_via_proxy_ns("node.example.com").await;
        // 清理全局配置，避免污染其他测试。
        install_global(&DnsConfig::default());
        assert_eq!(ip, Some(IpAddr::from([9, 8, 7, 6])));
        assert!(!proxy_ns_configured());
        assert_eq!(resolve_via_proxy_ns("node.example.com").await, None);
        // IP 直通。
        assert_eq!(
            resolve_via_proxy_ns("1.2.3.4").await,
            Some(IpAddr::from([1, 2, 3, 4]))
        );
    }

    #[test]
    fn store_fake_ip_persists_and_restores() {
        let path = std::env::temp_dir().join(format!(
            "dance-fakeip-test-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let cfg = DnsConfig::default();
        let state = DnsState::new(&cfg);
        state.set_store_fake_ip(true, Some(path.clone()));
        let ip = state.allocate("example.com");
        let ip6 = state.allocate_v6("example.com");
        // 首次 allocate 立即落盘（5 秒节流内的后续分配等下一次触发才写）。
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(doc["v4"]["example.com"].as_str().unwrap(), ip.to_string());
        // 重新启用会重置节流时钟，下一次 allocate 把 v4+v6 一并写出。
        state.set_store_fake_ip(true, Some(path.clone()));
        state.allocate("trigger.example");
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(doc["v4"]["example.com"].as_str().unwrap(), ip.to_string());
        assert_eq!(doc["v6"]["example.com"].as_str().unwrap(), ip6.to_string());
        // 新状态读回：同域名同 IP，新域名不撞旧映射。
        let state2 = DnsState::new(&cfg);
        state2.set_store_fake_ip(true, Some(path.clone()));
        assert_eq!(state2.allocate("example.com"), ip);
        assert_eq!(state2.allocate_v6("example.com"), ip6);
        assert_ne!(state2.allocate("other.com"), ip);
        assert_eq!(
            state2.resolve_fake(IpAddr::V4(ip)).as_deref(),
            Some("example.com")
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn qname_parse() {
        let pkt = [3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0];
        let (name, off) = parse_qname(&pkt, 0).unwrap();
        assert_eq!(name, "www.example.com");
        assert_eq!(off, pkt.len());
    }
}
