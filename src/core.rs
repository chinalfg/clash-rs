//! 核心调度：连接进来后，路由 → 选节点 → 出站 → 转发。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use serde_json::{json, Value};
use tokio::net::TcpStream;

use crate::config::{Config, Proxy, ProxyGroup, RuleKind, SnifferConfig};
use crate::dns::DnsState;
use crate::outbound::{connect_outbound, connect_relay, OutboundConn, Target};
use crate::proxy::{resolve, HealthStore, PickContext, Resolved};
use crate::udp::UdpSessions;
use crate::router::{RouteContext, Router};

/// 进程级流量统计（单内核实例）。
pub static TRAFFIC: TrafficStats = TrafficStats::new();

pub struct TrafficStats {
    up: AtomicU64,
    down: AtomicU64,
    active: AtomicUsize,
}

impl TrafficStats {
    pub const fn new() -> Self {
        Self {
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            active: AtomicUsize::new(0),
        }
    }

    pub fn add_up(&self, n: u64) {
        self.up.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_down(&self, n: u64) {
        self.down.fetch_add(n, Ordering::Relaxed);
    }

    pub fn conn_open(&self) {
        self.active.fetch_add(1, Ordering::Relaxed);
    }

    pub fn conn_close(&self) {
        let _ = self.active.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
            Some(v.saturating_sub(1))
        });
    }

    pub fn totals(&self) -> (u64, u64, usize) {
        (
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed),
            self.active.load(Ordering::Relaxed),
        )
    }
}

/// 活跃连接记录（供 /connections 显示）。
pub struct ConnInfo {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub chain: Vec<String>,
}

pub struct Core {
    router: Router,
    proxies: HashMap<String, Proxy>,
    groups: HashMap<String, ProxyGroup>,
    /// 代理组当前选中的节点（组名 -> 节点名）。
    selected: Arc<RwLock<HashMap<String, String>>>,
    /// 运行模式（rule / global / direct）。
    mode: Arc<RwLock<String>>,
    /// mixed 端口（供 /configs 使用）。
    mixed_port: u16,
    allow_lan: bool,
    /// 是否启用 IPv6 双栈（/configs 与设置页开关）。
    ipv6: AtomicBool,
    /// DNS 共享状态（fake-ip 映射还原）。
    pub dns_state: Option<Arc<DnsState>>,
    /// UDP 会话表（SOCKS5 UDP ASSOCIATE / TUN 共用）。
    pub udp_sessions: Arc<UdpSessions>,
    /// 节点健康状态（url-test/fallback/load-balance 选节点依据）。
    pub health: Arc<HealthStore>,
    /// 域名嗅探配置。
    sniffer: SnifferConfig,
    /// 需要健康检查的组：(组名, 探测 URL, 间隔秒, 成员)。
    health_groups: Vec<(String, String, u64, Vec<String>)>,
}

/// 连接元数据：路由规则的额外上下文（IN-PORT / PROCESS-* / 嗅探域名）。
#[derive(Debug, Clone, Default)]
pub struct ConnMeta {
    pub src_ip: Option<IpAddr>,
    pub in_port: Option<u16>,
    pub process: Option<String>,
    /// 嗅探还原的域名：参与路由匹配，拨号仍用原目标（除非 override-destination）。
    pub sniffed_host: Option<String>,
}

impl Core {
    pub fn new(cfg: Config, dns_state: Option<Arc<DnsState>>) -> Self {
        let ipv6 = cfg.ipv6;
        let mut proxies: HashMap<String, Proxy> = cfg
            .proxies
            .into_iter()
            .map(|p| (p.name().to_string(), p))
            .collect();
        // 内置 DIRECT 出站：规则可直接引用 "DIRECT" 而无需在 proxies 里定义。
        proxies
            .entry("DIRECT".to_string())
            .or_insert_with(|| Proxy::Direct {
                name: "DIRECT".to_string(),
            });
        let groups: HashMap<String, ProxyGroup> = cfg
            .proxy_groups
            .into_iter()
            .map(|g| (g.name().to_string(), g))
            .collect();
        let providers = Arc::new(crate::router::rule_provider::RuleProviderStore::new());
        let home_dir = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
        crate::router::rule_provider::load_providers(&cfg.rule_providers, &providers, &home_dir);
        let router = Router::with_providers(cfg.rules, providers);
        let selected = groups
            .iter()
            .map(|(name, g)| {
                (
                    name.clone(),
                    g.members().first().cloned().unwrap_or_else(|| "DIRECT".into()),
                )
            })
            .collect();
        let health_groups = groups
            .values()
            .filter_map(|g| match g {
                ProxyGroup::UrlTest {
                    name,
                    proxies,
                    url,
                    interval,
                }
                | ProxyGroup::Fallback {
                    name,
                    proxies,
                    url,
                    interval,
                }
                | ProxyGroup::LoadBalance {
                    name,
                    proxies,
                    url,
                    interval,
                    ..
                } => Some((
                    name.clone(),
                    url.clone(),
                    (*interval).max(10),
                    proxies.clone(),
                )),
                _ => None,
            })
            .collect();
        Self {
            router,
            proxies,
            groups,
            selected: Arc::new(RwLock::new(selected)),
            mode: Arc::new(RwLock::new(cfg.mode)),
            mixed_port: cfg.mixed_port,
            allow_lan: cfg.allow_lan,
            ipv6: AtomicBool::new(ipv6),
            dns_state,
            udp_sessions: Arc::new(UdpSessions::new()),
            health: Arc::new(HealthStore::new()),
            sniffer: cfg.sniffer.clone(),
            health_groups,
        }
    }

    /// 按当前模式与路由规则选出实际出站（TCP / UDP 共用）。
    pub async fn select_resolved(
        &self,
        target: &Target,
        meta: &ConnMeta,
    ) -> anyhow::Result<Resolved> {
        // 嗅探域名只参与路由；override-destination 时也用作选节点哈希键。
        let route_host = meta.sniffed_host.as_deref().unwrap_or(&target.host);
        let ctx = RouteContext {
            host: route_host,
            port: target.port,
            src_ip: meta.src_ip,
            in_port: meta.in_port,
            process: meta.process.as_deref(),
        };
        let mode = self
            .mode
            .read()
            .map(|m| m.clone())
            .unwrap_or_else(|_| "rule".to_string());
        let selected = if mode.eq_ignore_ascii_case("direct") {
            "DIRECT".to_string()
        } else if mode.eq_ignore_ascii_case("global") {
            self.groups
                .keys()
                .next()
                .cloned()
                .unwrap_or_else(|| "DIRECT".to_string())
        } else {
            self.router.route(&ctx).await
        };
        if selected.eq_ignore_ascii_case("REJECT") {
            anyhow::bail!("rejected by rule: {}:{}", target.host, target.port);
        }
        let sel = self
            .selected
            .read()
            .map(|s| s.clone())
            .unwrap_or_default();
        let pick = PickContext {
            host: route_host,
            health: Some(&self.health),
        };
        let resolved = resolve(&selected, &self.proxies, &self.groups, &sel, &pick)?;
        tracing::debug!("{}:{} -> {selected}", target.host, target.port);
        Ok(resolved)
    }

    /// 单节点版选择（UDP 等不支持 relay 的路径；relay 组取最后一跳）。
    pub async fn select_proxy_for(
        &self,
        target: &Target,
        src_ip: Option<IpAddr>,
    ) -> anyhow::Result<Proxy> {
        let meta = ConnMeta {
            src_ip,
            ..Default::default()
        };
        let resolved = self.select_resolved(target, &meta).await?;
        resolved
            .representative()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no proxy resolved for {}", target.host))
    }

    pub async fn connect_target(
        &self,
        target: &Target,
        src_ip: Option<IpAddr>,
    ) -> anyhow::Result<OutboundConn> {
        let meta = ConnMeta {
            src_ip,
            ..Default::default()
        };
        self.connect_target_meta(target, &meta).await
    }

    pub async fn connect_target_meta(
        &self,
        target: &Target,
        meta: &ConnMeta,
    ) -> anyhow::Result<OutboundConn> {
        let resolved = self.select_resolved(target, meta).await?;
        // override-destination：用嗅探域名拨号；否则保持原 IP 目标。
        let dial_target;
        let target = if self.sniffer.override_destination {
            match &meta.sniffed_host {
                Some(host) => {
                    dial_target = Target {
                        host: host.clone(),
                        port: target.port,
                    };
                    &dial_target
                }
                None => target,
            }
        } else {
            target
        };
        match resolved {
            Resolved::Single(proxy) => connect_outbound(&proxy, target).await,
            Resolved::Relay(chain) => connect_relay(&chain, target).await,
        }
    }

    /// 用已解析的出站连接目标（DNS respect-rules 经代理查询上游用，不再走路由）。
    pub async fn connect_via_resolved(
        &self,
        resolved: &Resolved,
        target: &Target,
    ) -> anyhow::Result<OutboundConn> {
        match resolved {
            Resolved::Single(proxy) => connect_outbound(proxy, target).await,
            Resolved::Relay(chain) => connect_relay(chain, target).await,
        }
    }

    /// 是否需要对该目标做域名嗅探（IP 直连且端口在嗅探列表内）。
    pub fn sniff_protocol(&self, target: &Target) -> Option<&'static str> {
        if target.host.parse::<IpAddr>().is_err() {
            return None;
        }
        self.sniffer.protocol_for(target.port)
    }

    /// 处理一个已建立入站握手的客户端连接。
    pub async fn handle(&self, target: Target, client: TcpStream) -> anyhow::Result<()> {
        let src_ip = client.peer_addr().ok().map(|a| a.ip());
        let mut meta = ConnMeta {
            src_ip,
            in_port: Some(self.mixed_port),
            ..Default::default()
        };
        // IP 直连时 peek 首包嗅探域名（不消费字节，转发不受影响）。
        if let Some(proto) = self.sniff_protocol(&target) {
            meta.sniffed_host = sniff_peek(&client, proto).await;
            if let Some(host) = &meta.sniffed_host {
                tracing::debug!("sniffed {}:{} -> {host}", target.host, target.port);
            }
        }
        let conn = self.connect_target_meta(&target, &meta).await?;
        conn.relay(client).await
    }

    /// 启动 url-test/fallback/load-balance 组的定期健康检查。
    /// 需在 tokio runtime 内调用；重复调用只启动一次。
    pub fn spawn_health_checks(self: &Arc<Self>) {
        use std::sync::atomic::AtomicBool;
        static STARTED: AtomicBool = AtomicBool::new(false);
        if self.health_groups.is_empty()
            || STARTED.swap(true, Ordering::Relaxed)
            || tokio::runtime::Handle::try_current().is_err()
        {
            return;
        }
        for (_name, url, interval, members) in self.health_groups.clone() {
            let core = self.clone();
            tokio::spawn(async move {
                loop {
                    for member in &members {
                        if let Some(proxy) = core.proxy_for_probe(member) {
                            let delay = crate::controller::probe_proxy(
                                &proxy,
                                &url,
                                std::time::Duration::from_secs(5),
                            )
                            .await;
                            core.health.record(member, delay);
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
                }
            });
        }
    }

    // ------------------------------------------------ external-controller 接口

    pub fn configs_json(&self) -> Value {
        json!({
            "mode": self.mode.read().map(|m| m.clone()).unwrap_or_else(|_| "rule".into()),
            "mixed-port": self.mixed_port,
            "port": 0,
            "socks-port": 0,
            "allow-lan": self.allow_lan,
            "log-level": "info",
            "ipv6": self.ipv6.load(Ordering::Relaxed),
            "bind-address": if self.allow_lan { "*" } else { "127.0.0.1" },
            "tun": {"enable": true, "stack": "system"}
        })
    }

    pub fn ipv6_enabled(&self) -> bool {
        self.ipv6.load(Ordering::Relaxed)
    }

    pub fn apply_config_patch(&self, patch: &Value) {
        if let Some(ipv6) = patch.get("ipv6").and_then(|v| v.as_bool()) {
            self.ipv6.store(ipv6, Ordering::Relaxed);
        }
        if let Some(mode) = patch.get("mode").and_then(|v| v.as_str()) {
            let m = mode.to_ascii_lowercase();
            if ["rule", "global", "direct"].contains(&m.as_str()) {
                if let Ok(mut guard) = self.mode.write() {
                    *guard = m;
                }
            }
        }
        if patch.get("mixed-port").is_some() || patch.get("allow-lan").is_some() {
            // 端口与 LAN 监听需要重启内核生效，这里不动态改动。
            tracing::info!("config patch requires restart");
        }
    }

    pub fn connections_json(&self) -> Value {
        let (up, down, _active) = TRAFFIC.totals();
        json!({
            "downloadTotal": down,
            "uploadTotal": up,
            "connections": vec![Value::Null; 0]
        })
    }

    pub fn proxies_json(&self) -> Value {
        let mut map = serde_json::Map::new();
        let sel = self.selected.read().map(|s| s.clone()).unwrap_or_default();
        for (name, p) in &self.proxies {
            let kind = match p {
                Proxy::Direct { .. } => "Direct",
                Proxy::Shadowsocks { .. } => "Shadowsocks",
                Proxy::Socks5 { .. } => "Socks5",
                Proxy::Http { .. } => "Http",
                Proxy::Vmess { .. } => "VMess",
                Proxy::Vless { .. } => "VLESS",
                Proxy::Trojan { .. } => "Trojan",
                Proxy::Dns { .. } => "Dns",
                Proxy::Hysteria2 { .. } => "Hysteria2",
                Proxy::Tuic { .. } => "TuIC",
                Proxy::Wireguard { .. } => "WireGuard",
                Proxy::Unsupported { kind, .. } => kind.as_str(),
            };
            let history = match self.health.delay(name) {
                Some(d) => vec![json!({"time": "", "delay": d})],
                None => Vec::new(),
            };
            map.insert(
                name.clone(),
                json!({"name": name, "type": kind, "now": name, "history": history, "alive": self.health.delay(name).map(|d| d > 0).unwrap_or(true)}),
            );
        }
        for (name, g) in &self.groups {
            let kind = match g {
                ProxyGroup::Select { .. } => "Selector",
                ProxyGroup::UrlTest { .. } => "URLTest",
                ProxyGroup::Fallback { .. } => "Fallback",
                ProxyGroup::LoadBalance { .. } => "LoadBalance",
                ProxyGroup::Relay { .. } => "Relay",
            };
            map.insert(
                name.clone(),
                json!({
                    "name": name,
                    "type": kind,
                    "now": self.group_now(name, g, &sel),
                    "all": g.members(),
                    "history": []
                }),
            );
        }
        json!({"proxies": map})
    }

    pub fn rules_json(&self) -> Value {
        let rules: Vec<Value> = self
            .router
            .rules()
            .iter()
            .map(|r| {
                let kind = match r.kind {
                    RuleKind::Domain => "DOMAIN",
                    RuleKind::DomainSuffix => "DOMAIN-SUFFIX",
                    RuleKind::DomainKeyword => "DOMAIN-KEYWORD",
                    RuleKind::DomainRegex => "DOMAIN-REGEX",
                    RuleKind::IpCidr => "IP-CIDR",
                    RuleKind::GeoIp => "GEOIP",
                    RuleKind::GeoSite => "GEOSITE",
                    RuleKind::DstPort => "DST-PORT",
                    RuleKind::InPort => "IN-PORT",
                    RuleKind::SrcIpCidr => "SRC-IP-CIDR",
                    RuleKind::ProcessName => "PROCESS-NAME",
                    RuleKind::ProcessPath => "PROCESS-PATH",
                    RuleKind::And => "AND",
                    RuleKind::Or => "OR",
                    RuleKind::Not => "NOT",
                    RuleKind::RuleSet => "RULE-SET",
                    RuleKind::Match => "MATCH",
                    RuleKind::Unknown => "UNKNOWN",
                };
                json!({"type": kind, "payload": r.payload, "target": r.target})
            })
            .collect();
        json!({"rules": rules})
    }

    /// 按名称取出用于延迟探测的出站：节点名直接返回，组名按其当前选中项解析。
    pub fn proxy_for_probe(&self, name: &str) -> Option<Proxy> {
        if let Some(p) = self.proxies.get(name) {
            return Some(p.clone());
        }
        if self.groups.contains_key(name) {
            let selected = self
                .selected
                .read()
                .map(|s| s.clone())
                .unwrap_or_default();
            let pick = PickContext {
                host: "",
                health: Some(&self.health),
            };
            return resolve(name, &self.proxies, &self.groups, &selected, &pick)
                .ok()
                .and_then(|r| r.representative().cloned());
        }
        None
    }

    /// 组当前生效成员（自动组按健康状态推导，供 /proxies 的 now 字段）。
    fn group_now(
        &self,
        name: &str,
        group: &ProxyGroup,
        sel: &HashMap<String, String>,
    ) -> String {
        let members = group.members();
        match group {
            ProxyGroup::Fallback { .. } => members
                .iter()
                .find(|m| self.health.alive(m))
                .cloned()
                .unwrap_or_else(|| members.first().cloned().unwrap_or_default()),
            ProxyGroup::UrlTest { .. } => members
                .iter()
                .filter_map(|m| self.health.delay(m).filter(|d| *d > 0).map(|d| (d, m)))
                .min_by_key(|(d, _)| *d)
                .map(|(_, m)| m.clone())
                .unwrap_or_else(|| members.first().cloned().unwrap_or_default()),
            _ => sel
                .get(name)
                .cloned()
                .unwrap_or_else(|| members.first().cloned().unwrap_or_default()),
        }
    }

    /// /providers/proxies：把全部节点组织成 mihomo provider 结构。
    pub fn providers_json(&self) -> Value {
        let proxies = self.proxies_json();
        let all: Vec<Value> = proxies
            .get("proxies")
            .and_then(|m| m.as_object())
            .map(|m| {
                m.values()
                    .filter(|v| v.get("all").is_none())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        json!({
            "providers": {
                "default": {
                    "name": "default",
                    "type": "Proxy",
                    "vehicleType": "Compatible",
                    "proxies": all,
                    "updatedAt": ""
                }
            }
        })
    }

    pub fn select_group(&self, group: &str, node: &str) -> bool {
        let Some(g) = self.groups.get(group) else {
            return false;
        };
        if !g.members().iter().any(|m| m == node) {
            return false;
        }
        match self.selected.write() {
            Ok(mut guard) => {
                guard.insert(group.to_string(), node.to_string());
                true
            }
            Err(_) => false,
        }
    }
}

/// peek 客户端首包嗅探域名：最多等 300ms 凑齐可解析的首包，不消费任何字节。
async fn sniff_peek(client: &TcpStream, protocol: &str) -> Option<String> {
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(300);
    loop {
        match tokio::time::timeout_at(deadline, client.peek(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                if let Some(host) = crate::sniffer::sniff_domain(protocol, &buf[..n]) {
                    return Some(host);
                }
                // 首包还不完整：短暂等待更多数据再 peek。
                if tokio::time::Instant::now() >= deadline {
                    return None;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            _ => return None,
        }
    }
}
