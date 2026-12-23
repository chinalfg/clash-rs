//! 核心调度：连接进来后，路由 → 选节点 → 出站 → 转发。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use serde_json::{json, Value};
use tokio::net::TcpStream;

use crate::config::{Config, Proxy, ProxyGroup, RuleKind};
use crate::dns::DnsState;
use crate::outbound::{connect_outbound, OutboundConn, Target};
use crate::proxy::resolve_groups_with_selected;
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
        }
    }

    /// 按路由规则建立到目标出站连接（REJECT 返回错误）。
    /// 按当前模式与路由规则选出实际出站节点（TCP / UDP 共用）。
    pub async fn select_proxy_for(
        &self,
        target: &Target,
        src_ip: Option<IpAddr>,
    ) -> anyhow::Result<Proxy> {
        let ctx = RouteContext {
            host: &target.host,
            port: target.port,
            src_ip,
        };
        let mode = self.mode.read().unwrap().clone();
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
        let sel = self.selected.read().unwrap().clone();
        let proxy = resolve_groups_with_selected(&selected, &self.proxies, &self.groups, &sel)?;
        tracing::debug!("{}:{} -> {selected}", target.host, target.port);
        Ok(proxy)
    }

    pub async fn connect_target(
        &self,
        target: &Target,
        src_ip: Option<IpAddr>,
    ) -> anyhow::Result<OutboundConn> {
        let proxy = self.select_proxy_for(target, src_ip).await?;
        connect_outbound(&proxy, target).await
    }

    /// 处理一个已建立入站握手的客户端连接。
    pub async fn handle(&self, target: Target, client: TcpStream) -> anyhow::Result<()> {
        let src_ip = client.peer_addr().ok().map(|a| a.ip());
        let conn = self.connect_target(&target, src_ip).await?;
        conn.relay(client).await
    }

    // ------------------------------------------------ external-controller 接口

    pub fn configs_json(&self) -> Value {
        json!({
            "mode": self.mode.read().unwrap().clone(),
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
                *self.mode.write().unwrap() = m;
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
        let sel = self.selected.read().unwrap();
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
            map.insert(
                name.clone(),
                json!({"name": name, "type": kind, "now": name, "history": []}),
            );
        }
        for (name, g) in &self.groups {
            let kind = match g {
                ProxyGroup::Select { .. } => "Selector",
                ProxyGroup::UrlTest { .. } => "URLTest",
                ProxyGroup::Fallback { .. } => "Fallback",
            };
            map.insert(
                name.clone(),
                json!({
                    "name": name,
                    "type": kind,
                    "now": sel.get(name).cloned().unwrap_or_default(),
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
                    RuleKind::SrcIpCidr => "SRC-IP-CIDR",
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
            let selected = self.selected.read().unwrap().clone();
            return resolve_groups_with_selected(name, &self.proxies, &self.groups, &selected).ok();
        }
        None
    }

    pub fn select_group(&self, group: &str, node: &str) -> bool {
        let Some(g) = self.groups.get(group) else {
            return false;
        };
        if !g.members().iter().any(|m| m == node) {
            return false;
        }
        self.selected.write().unwrap().insert(group.to_string(), node.to_string());
        true
    }
}
