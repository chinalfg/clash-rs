//! Clash 配置数据模型。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::Deserialize;

/// 顶层 Clash 配置。
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    /// 混合代理端口（同时提供 HTTP 与 SOCKS5）。
    #[serde(alias = "mixed-port")]
    pub mixed_port: u16,
    /// HTTP 代理端口（仅记录供 /configs 返回，入站走 mixed-port）。
    #[serde(default)]
    pub port: u16,
    /// SOCKS5 端口（仅记录供 /configs 返回，入站走 mixed-port）。
    #[serde(alias = "socks-port", default)]
    pub socks_port: u16,
    /// 监听绑定地址（bind-address），未配置时按 allow-lan 推导。
    #[serde(alias = "bind-address", default)]
    pub bind_address: Option<String>,
    /// 是否允许局域网访问。
    #[serde(alias = "allow-lan")]
    pub allow_lan: bool,
    /// 是否启用 IPv6（双栈监听、TUN IPv6、DNS AAAA）。
    #[serde(default)]
    pub ipv6: bool,
    /// 运行模式（rule / global / direct），第一版按 rule 处理。
    pub mode: String,
    /// 日志级别（silent / error / warning / info / debug，mihomo 语义）。
    #[serde(alias = "log-level", default = "default_log_level")]
    pub log_level: String,
    /// 出站代理节点（未知协议降级为 Unsupported，不阻塞整份配置加载）。
    #[serde(default, deserialize_with = "deserialize_proxies")]
    pub proxies: Vec<Proxy>,
    /// 代理组（未知类型跳过，不阻塞整份配置加载）。
    #[serde(alias = "proxy-groups", default, deserialize_with = "deserialize_proxy_groups")]
    pub proxy_groups: Vec<ProxyGroup>,
    /// 路由规则。
    pub rules: Vec<Rule>,
    /// RULE-SET 规则集来源（本地文件或远程下载）。
    #[serde(alias = "rule-providers", default)]
    pub rule_providers: HashMap<String, RuleProviderConfig>,
    /// 代理节点订阅来源（proxy-providers，http/file/inline）。
    #[serde(alias = "proxy-providers", default)]
    pub proxy_providers: HashMap<String, ProxyProviderConfig>,
    /// profile 段（store-selected / store-fake-ip）。
    #[serde(default)]
    pub profile: ProfileConfig,
    /// hosts 段：域名 -> IP 列表（兼容单字符串写法）。
    #[serde(default, deserialize_with = "de_hosts")]
    pub hosts: HashMap<String, Vec<String>>,
    /// 内置 DNS 配置。
    #[serde(default)]
    pub dns: crate::dns::DnsConfig,
    /// 控制接口监听地址（external-controller）。
    #[serde(alias = "external-controller")]
    pub external_controller: Option<String>,
    /// 控制接口 Bearer 密钥。
    pub secret: Option<String>,
    /// TUN 配置（由 App 注入 file-descriptor）。
    #[serde(default)]
    pub tun: Option<TunConfig>,
    /// 域名嗅探配置（sniffer 段）。
    #[serde(default)]
    pub sniffer: SnifferConfig,
    /// tproxy 入站端口（仅存取回显，入站实现不在本路）。
    #[serde(alias = "tproxy-port", default)]
    pub tproxy_port: u16,
    /// find-process-mode（always/strict/off，仅存取回显）。
    #[serde(alias = "find-process-mode", default)]
    pub find_process_mode: Option<String>,
    #[serde(alias = "unified-delay", default)]
    pub unified_delay: bool,
    #[serde(alias = "tcp-concurrent", default)]
    pub tcp_concurrent: bool,
    #[serde(alias = "keep-alive-interval", default)]
    pub keep_alive_interval: Option<serde_yaml::Value>,
    #[serde(alias = "keep-alive-idle", default)]
    pub keep_alive_idle: Option<serde_yaml::Value>,
    #[serde(alias = "disable-keep-alive", default)]
    pub disable_keep_alive: bool,
    /// external-ui 目录（仅存取回显）。
    #[serde(alias = "external-ui", default)]
    pub external_ui: Option<String>,
    #[serde(alias = "external-ui-url", default)]
    pub external_ui_url: Option<String>,
    #[serde(alias = "lgbm-auto-update", default)]
    pub lgbm_auto_update: Option<serde_yaml::Value>,
    #[serde(alias = "lgbm-update-interval", default)]
    pub lgbm_update_interval: Option<serde_yaml::Value>,
    #[serde(alias = "lgbm-model-url", default)]
    pub lgbm_model_url: Option<serde_yaml::Value>,
    #[serde(alias = "geo-auto-update", default)]
    pub geo_auto_update: bool,
    #[serde(alias = "geo-update-interval", default)]
    pub geo_update_interval: Option<serde_yaml::Value>,
    #[serde(alias = "geox-url", default)]
    pub geox_url: Option<serde_yaml::Value>,
    /// listeners 段原样存取（供 /configs 回显，入站实现不在本路）。
    #[serde(default)]
    pub listeners: Vec<serde_yaml::Value>,
    /// 节点名 -> dialer-proxy（前置代理）映射，解析时从 proxies 段提取，不参与反序列化。
    #[serde(skip)]
    pub dialer_proxies: HashMap<String, String>,
    /// 配置解析期间收集的可读警告（不支持的节点/组/规则），不参与反序列化。
    #[serde(skip)]
    pub warnings: Vec<String>,
}

/// profile 段。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ProfileConfig {
    #[serde(alias = "store-selected")]
    pub store_selected: bool,
    #[serde(alias = "store-fake-ip")]
    pub store_fake_ip: bool,
}

/// hosts 段：值兼容单字符串与字符串列表。
fn de_hosts<'de, D>(deserializer: D) -> Result<HashMap<String, Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_yaml::Value>::deserialize(deserializer)?;
    let mut out = HashMap::new();
    if let Some(serde_yaml::Value::Mapping(map)) = value {
        for (k, v) in map {
            let Some(key) = k.as_str().map(str::to_string) else { continue };
            let vals = match v {
                serde_yaml::Value::Sequence(items) => {
                    items.into_iter().filter_map(yaml_scalar_to_string).collect()
                }
                other => yaml_scalar_to_string(other).into_iter().collect(),
            };
            out.insert(key, vals);
        }
    }
    Ok(out)
}

thread_local! {
    static CONFIG_WARNINGS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// 记录一条配置警告，由 `Config::from_str` 汇总到 `Config.warnings`。
pub(crate) fn push_config_warning(msg: String) {
    CONFIG_WARNINGS.with(|w| w.borrow_mut().push(msg));
}

/// TUN 配置子集：只关心是否启用及传入的 fd。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TunConfig {
    pub enable: bool,
    /// TUN 协议栈（system/gvisor/mixed/mips 等，记录供 /configs 返回）。
    #[serde(default)]
    pub stack: Option<String>,
    #[serde(alias = "file-descriptor")]
    pub file_descriptor: Option<i32>,
    #[serde(default)]
    pub mtu: Option<usize>,
    #[serde(default)]
    pub device: Option<String>,
    /// dns-hijack 列表（兼容单字符串），存取回显。
    #[serde(alias = "dns-hijack", default, deserialize_with = "de_string_or_vec")]
    pub dns_hijack: Vec<String>,
    #[serde(alias = "auto-route", default)]
    pub auto_route: bool,
    #[serde(alias = "strict-route", default)]
    pub strict_route: bool,
    #[serde(alias = "auto-redirect", default)]
    pub auto_redirect: bool,
    #[serde(alias = "auto-detect-interface", default)]
    pub auto_detect_interface: bool,
}

/// 域名嗅探配置（`sniffer:` 段，Clash 语法子集）。
///
/// 对 IP 直连的 TCP 首包做 TLS SNI / HTTP Host 嗅探，还原域名参与规则匹配。
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SnifferConfig {
    pub enable: bool,
    /// 嗅探的协议与端口，如 `TLS: { ports: [443, 8443] }`；也兼容 `TLS: [443]` 简写。
    #[serde(default)]
    pub sniff: HashMap<String, SniffPorts>,
    /// 是否把嗅探到的域名写回目标（默认只用于路由，拨号仍用原 IP）。
    #[serde(alias = "override-destination", default)]
    pub override_destination: bool,
}

impl Default for SnifferConfig {
    fn default() -> Self {
        Self {
            enable: false,
            sniff: HashMap::new(),
            override_destination: false,
        }
    }
}

/// 单个协议的嗅探端口集合。
///
/// 兼容 Clash / mihomo 的多种写法：`[443, "8080-8880"]`、`{ ports: [...] }`
/// 以及单个整数或字符串；端口元素可以是数字、`"443"` 或 `"8080-8880"` 区间。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SniffPorts {
    ranges: Vec<(u16, u16)>,
}

impl SniffPorts {
    /// 端口是否落在任一嗅探区间内。
    pub fn contains(&self, port: u16) -> bool {
        self.ranges
            .iter()
            .any(|(start, end)| (*start..=*end).contains(&port))
    }

    fn push_range(&mut self, start: u16, end: u16) {
        self.ranges.push((start.min(end), start.max(end)));
    }

    /// 解析单个端口或 `start-end` 区间字符串。
    fn extend_text(&mut self, raw: &str) -> Result<(), String> {
        let text = raw.trim();
        if text.is_empty() {
            return Err("empty port".to_string());
        }
        let parse_port = |part: &str| -> Result<u16, String> {
            part.trim()
                .parse::<u16>()
                .map_err(|_| format!("invalid port: {raw}"))
        };
        if let Some((a, b)) = text.split_once('-') {
            self.push_range(parse_port(a)?, parse_port(b)?);
        } else {
            let port = parse_port(text)?;
            self.push_range(port, port);
        }
        Ok(())
    }

    fn extend_num(&mut self, value: i64) -> Result<(), String> {
        if !(0..=u16::MAX as i64).contains(&value) {
            return Err(format!("port out of range: {value}"));
        }
        self.push_range(value as u16, value as u16);
        Ok(())
    }
}

impl<'de> Deserialize<'de> for SniffPorts {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct PortsVisitor;

        impl<'de> serde::de::Visitor<'de> for PortsVisitor {
            type Value = SniffPorts;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a port list (numbers or 'start-end' ranges)")
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                let mut out = SniffPorts::default();
                out.extend_num(value as i64).map_err(E::custom)?;
                Ok(out)
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                let mut out = SniffPorts::default();
                out.extend_num(value).map_err(E::custom)?;
                Ok(out)
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                let mut out = SniffPorts::default();
                out.extend_text(value).map_err(E::custom)?;
                Ok(out)
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(SniffPorts::default())
            }

            fn visit_none<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(SniffPorts::default())
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut out = SniffPorts::default();
                while let Some(item) = seq.next_element::<PortSpec>()? {
                    out.ranges.extend(item.ranges);
                }
                Ok(out)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut out = SniffPorts::default();
                while let Some(key) = map.next_key::<String>()? {
                    if key == "ports" || key == "ports-range" {
                        let ports: SniffPorts = map.next_value()?;
                        out.ranges.extend(ports.ranges);
                    } else {
                        let _ = map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(out)
            }
        }

        deserializer.deserialize_any(PortsVisitor)
    }
}

/// 序列 / 列表中的单个端口元素。
struct PortSpec {
    ranges: Vec<(u16, u16)>,
}

impl<'de> Deserialize<'de> for PortSpec {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct ElementVisitor;

        impl<'de> serde::de::Visitor<'de> for ElementVisitor {
            type Value = PortSpec;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a port number or 'start-end' range")
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<Self::Value, E> {
                let mut ports = SniffPorts::default();
                ports.extend_num(value as i64).map_err(E::custom)?;
                Ok(PortSpec { ranges: ports.ranges })
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<Self::Value, E> {
                let mut ports = SniffPorts::default();
                ports.extend_num(value).map_err(E::custom)?;
                Ok(PortSpec { ranges: ports.ranges })
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                let mut ports = SniffPorts::default();
                ports.extend_text(value).map_err(E::custom)?;
                Ok(PortSpec { ranges: ports.ranges })
            }
        }

        deserializer.deserialize_any(ElementVisitor)
    }
}

impl SnifferConfig {
    /// 给定目标端口应嗅探的协议（"TLS" / "HTTP"）；未配置 sniff 时默认 TLS:443 + HTTP:80。
    pub fn protocol_for(&self, port: u16) -> Option<&'static str> {
        if !self.enable {
            return None;
        }
        if self.sniff.is_empty() {
            return match port {
                443 => Some("TLS"),
                80 => Some("HTTP"),
                _ => None,
            };
        }
        // 确定性优先级 TLS > HTTP：同端口多协议重叠（如 HTTP 范围含 8443、
        // TLS 也配 8443）时 TLS 优先，不受 HashMap 迭代顺序影响。
        // QUIC 等其他协议不返回嗅探协议，也不能遮蔽 TLS/HTTP。
        for proto in ["TLS", "HTTP"] {
            for (name, ports) in &self.sniff {
                if name.eq_ignore_ascii_case(proto) && ports.contains(port) {
                    return Some(proto);
                }
            }
        }
        None
    }
}

fn default_log_level() -> String {
    "info".to_string()
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mixed_port: 7890,
            port: 0,
            socks_port: 0,
            bind_address: None,
            allow_lan: false,
            ipv6: false,
            mode: "rule".to_string(),
            log_level: default_log_level(),
            proxies: Vec::new(),
            proxy_groups: Vec::new(),
            rules: Vec::new(),
            rule_providers: HashMap::new(),
            proxy_providers: HashMap::new(),
            profile: ProfileConfig::default(),
            hosts: HashMap::new(),
            dns: Default::default(),
            external_controller: None,
            secret: None,
            tun: None,
            sniffer: SnifferConfig::default(),
            tproxy_port: 0,
            find_process_mode: None,
            unified_delay: false,
            tcp_concurrent: false,
            keep_alive_interval: None,
            keep_alive_idle: None,
            disable_keep_alive: false,
            external_ui: None,
            external_ui_url: None,
            lgbm_auto_update: None,
            lgbm_update_interval: None,
            lgbm_model_url: None,
            geo_auto_update: false,
            geo_update_interval: None,
            geox_url: None,
            listeners: Vec::new(),
            dialer_proxies: HashMap::new(),
            warnings: Vec::new(),
        }
    }
}

impl Config {
    pub fn load(path: &str) -> anyhow::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Self::from_str(&text)
    }

    /// 从 YAML 字符串解析配置（供 Android 等内嵌宿主调用）。
    pub fn from_str(text: &str) -> anyhow::Result<Self> {
        CONFIG_WARNINGS.with(|w| w.borrow_mut().clear());
        let value: serde_yaml::Value = serde_yaml::from_str(text)?;
        // 节点自带的 dialer-proxy 在反序列化前提取（Proxy 变体不加字段，避免全变体改动）。
        let dialer_proxies = extract_dialer_proxies(&value);
        let mut cfg: Config = serde_yaml::from_value(value)?;
        cfg.dialer_proxies = dialer_proxies;
        cfg.warnings = CONFIG_WARNINGS.with(|w| w.borrow().clone());
        Ok(cfg)
    }
}

/// 从 proxies 段提取每个节点的 `dialer-proxy`（前置代理名/组名）。
fn extract_dialer_proxies(value: &serde_yaml::Value) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Some(proxies) = value.get("proxies").and_then(|p| p.as_sequence()) {
        for p in proxies {
            if let (Some(name), Some(dialer)) = (
                p.get("name").and_then(|n| n.as_str()),
                p.get("dialer-proxy").and_then(|d| d.as_str()),
            ) {
                if !dialer.is_empty() {
                    out.insert(name.to_string(), dialer.to_string());
                }
            }
        }
    }
    out
}

/// 出站代理节点。
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
#[allow(dead_code)] // udp 等字段为后续 UDP 支持预留
pub enum Proxy {
    /// 直连。
    #[serde(rename = "direct", alias = "Direct")]
    Direct { name: String },
    /// Shadowsocks（AEAD）。
    #[serde(rename = "ss", alias = "shadowsocks")]
    Shadowsocks {
        name: String,
        server: String,
        port: u16,
        cipher: String,
        password: String,
        #[serde(default)]
        udp: bool,
        /// SIP003 插件名，支持 v2ray-plugin（websocket）与 shadow-tls（v1/v2/v3）。
        #[serde(default)]
        plugin: Option<String>,
        #[serde(alias = "plugin-opts", default)]
        plugin_opts: Option<PluginOpts>,
        /// 通用 ShadowTLS 包装（mihomo shadow-tls-opts），与 plugin 二选一。
        #[serde(alias = "shadow-tls-opts", default)]
        shadow_tls_opts: Option<ShadowTlsOpts>,
        #[serde(alias = "client-fingerprint", default)]
        client_fingerprint: Option<String>,
    },
    /// SOCKS5 上游代理。
    #[serde(rename = "socks5")]
    Socks5 {
        name: String,
        server: String,
        port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    /// HTTP 上游代理（支持 With-At 钉钉直连等自定义 CONNECT 头）。
    #[serde(rename = "http")]
    Http {
        name: String,
        server: String,
        port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
        // 订阅里 X-T5-Auth 等头常为 YAML 数字（如 683556433），需按标量转字符串，
        // 否则整条 http 节点反序列化失败被降级为 Unsupported，测速恒超时。
        #[serde(default, deserialize_with = "de_headers_single")]
        headers: HashMap<String, String>,
        #[serde(default)]
        path: Option<String>,
        #[serde(default, alias = "del_host", rename = "del-host")]
        del_host: bool,
    },
    /// VMess（AEAD，支持 TCP / WebSocket 传输）。
    #[serde(rename = "vmess")]
    Vmess {
        name: String,
        server: String,
        port: u16,
        uuid: String,
        #[serde(default = "default_vmess_security")]
        security: String,
        #[serde(default)]
        tls: bool,
        #[serde(alias = "skip-cert-verify", default)]
        skip_cert_verify: bool,
        #[serde(default)]
        udp: bool,
        #[serde(default)]
        network: Option<String>,
        #[serde(default)]
        servername: Option<String>,
        #[serde(default)]
        sni: Option<String>,
        #[serde(alias = "ws-opts", default)]
        ws_opts: Option<WsOpts>,
        #[serde(alias = "http-opts", default)]
        http_opts: Option<HttpOpts>,
        #[serde(alias = "xhttp-opts", default)]
        xhttp_opts: Option<XhttpOpts>,
        #[serde(alias = "h2-opts", default)]
        h2_opts: Option<H2Opts>,
        #[serde(alias = "grpc-opts", default)]
        grpc_opts: Option<GrpcOpts>,
        #[serde(alias = "http-upgrade-opts", default)]
        http_upgrade_opts: Option<HttpUpgradeOpts>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(alias = "client-fingerprint", default)]
        client_fingerprint: Option<String>,
        #[serde(alias = "shadow-tls-opts", default)]
        shadow_tls_opts: Option<ShadowTlsOpts>,
    },
    /// VLESS（支持 TLS / Reality / XTLS Vision / 浏览器指纹）。
    #[serde(rename = "vless")]
    Vless {
        name: String,
        server: String,
        port: u16,
        uuid: String,
        #[serde(default)]
        tls: bool,
        #[serde(alias = "skip-cert-verify", default)]
        skip_cert_verify: bool,
        #[serde(default)]
        udp: bool,
        #[serde(default)]
        flow: Option<String>,
        #[serde(default)]
        servername: Option<String>,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(alias = "client-fingerprint", default)]
        client_fingerprint: Option<String>,
        #[serde(alias = "reality-opts", default)]
        reality_opts: Option<RealityOpts>,
        /// 传输方式（tcp / ws / grpc / h2 / httpupgrade / xhttp）。
        #[serde(default)]
        network: Option<String>,
        #[serde(alias = "ws-opts", default)]
        ws_opts: Option<WsOpts>,
        #[serde(alias = "http-opts", default)]
        http_opts: Option<HttpOpts>,
        #[serde(alias = "h2-opts", default)]
        h2_opts: Option<H2Opts>,
        #[serde(alias = "grpc-opts", default)]
        grpc_opts: Option<GrpcOpts>,
        #[serde(alias = "http-upgrade-opts", default)]
        http_upgrade_opts: Option<HttpUpgradeOpts>,
        #[serde(alias = "xhttp-opts", default)]
        xhttp_opts: Option<XhttpOpts>,
        #[serde(alias = "shadow-tls-opts", default)]
        shadow_tls_opts: Option<ShadowTlsOpts>,
    },
    /// Trojan（必须 TLS，或 ShadowTLS 包装替代 TLS）。
    #[serde(rename = "trojan")]
    Trojan {
        name: String,
        server: String,
        port: u16,
        password: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        servername: Option<String>,
        #[serde(alias = "skip-cert-verify", default)]
        skip_cert_verify: bool,
        #[serde(default)]
        udp: bool,
        /// 传输方式（tcp / ws / grpc / h2 / httpupgrade / xhttp）。
        #[serde(default)]
        network: Option<String>,
        #[serde(alias = "ws-opts", default)]
        ws_opts: Option<WsOpts>,
        #[serde(alias = "h2-opts", default)]
        h2_opts: Option<H2Opts>,
        #[serde(alias = "grpc-opts", default)]
        grpc_opts: Option<GrpcOpts>,
        #[serde(alias = "http-upgrade-opts", default)]
        http_upgrade_opts: Option<HttpUpgradeOpts>,
        #[serde(alias = "xhttp-opts", default)]
        xhttp_opts: Option<XhttpOpts>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(alias = "client-fingerprint", default)]
        client_fingerprint: Option<String>,
        #[serde(alias = "shadow-tls-opts", default)]
        shadow_tls_opts: Option<ShadowTlsOpts>,
    },
    /// AnyTLS（TLS + 多路复用 session + padding scheme，UDP 走 UoT v2）。
    #[serde(rename = "anytls")]
    Anytls {
        name: String,
        server: String,
        port: u16,
        #[serde(default)]
        password: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        servername: Option<String>,
        #[serde(alias = "skip-cert-verify", default)]
        skip_cert_verify: bool,
        #[serde(default)]
        udp: bool,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(alias = "client-fingerprint", default)]
        client_fingerprint: Option<String>,
        /// 空闲 session 检查间隔（秒，<=5 按参考实现钳制为 30）。
        #[serde(alias = "idle-session-check-interval", default)]
        idle_session_check_interval: Option<u64>,
        /// 空闲 session 超时（秒，<=5 按参考实现钳制为 30）。
        #[serde(alias = "idle-session-timeout", default)]
        idle_session_timeout: Option<u64>,
        #[serde(alias = "min-idle-session", default)]
        min_idle_session: Option<usize>,
        #[serde(alias = "disable-reuse", default)]
        disable_reuse: bool,
        /// cmdSettings 的 client 字段（mihomo client-metadata）。
        #[serde(alias = "client-metadata", default)]
        client_metadata: Option<String>,
        #[serde(alias = "shadow-tls-opts", default)]
        shadow_tls_opts: Option<ShadowTlsOpts>,
    },
    /// ShadowTLS 独立节点（v1/v2/v3 伪装包装层）。
    ///
    /// ShadowTLS 本身不承载目标地址：单独使用时字节流直达后端（适合做
    /// relay/dialer-proxy 前置跳）；带 `cipher` 时内层按 Shadowsocks 处理
    /// （内层密码取 `ss-password`/`inner-password`，缺省用顶层 password
    /// 之外的空串会报错，须显式给出）。
    #[serde(rename = "shadowtls", alias = "shadow-tls")]
    Shadowtls {
        name: String,
        server: String,
        port: u16,
        #[serde(default)]
        password: String,
        /// 协议版本 1/2/3，缺省 3。
        #[serde(default)]
        version: Option<u8>,
        /// 握手 SNI（host 为 plugin 写法别名）。
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        host: Option<String>,
        #[serde(alias = "skip-cert-verify", default)]
        skip_cert_verify: bool,
        #[serde(default)]
        udp: bool,
        /// 缺省 None 表示未配置（用默认 h2,http/1.1）；显式空列表保持为空。
        #[serde(default)]
        alpn: Option<Vec<String>>,
        #[serde(alias = "strict-mode", default)]
        strict_mode: bool,
        #[serde(alias = "client-fingerprint", default)]
        client_fingerprint: Option<String>,
        /// 内层 Shadowsocks cipher（可选）。
        #[serde(default)]
        cipher: Option<String>,
        #[serde(alias = "ss-password", default)]
        ss_password: Option<String>,
        #[serde(alias = "inner-password", default)]
        inner_password: Option<String>,
    },
    /// DNS Hijack 特殊出站（配合 DST-PORT,53 规则交由内置 DNS 处理）。
    #[serde(rename = "dns")]
    Dns { name: String },
    /// Hysteria2（QUIC + HTTP/3 认证）。
    #[serde(rename = "hysteria2", alias = "hy2")]
    Hysteria2 {
        name: String,
        server: String,
        port: u16,
        #[serde(default)]
        password: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        obfs: Option<String>,
        #[serde(alias = "obfs-password", default)]
        obfs_password: Option<String>,
        #[serde(alias = "skip-cert-verify", default)]
        skip_cert_verify: bool,
        #[serde(default)]
        up: Option<String>,
        #[serde(default)]
        down: Option<String>,
    },
    /// TuIC v5（QUIC + TLS Exporter 认证）。
    #[serde(rename = "tuic")]
    Tuic {
        name: String,
        server: String,
        port: u16,
        #[serde(default)]
        uuid: String,
        #[serde(default)]
        password: String,
        #[serde(default)]
        token: Option<String>,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(alias = "skip-cert-verify", default)]
        skip_cert_verify: bool,
        #[serde(alias = "udp-relay-mode", default)]
        udp_relay_mode: Option<String>,
        #[serde(alias = "congestion-control", alias = "congestion-controller", default)]
        congestion_control: Option<String>,
        #[serde(alias = "max-udp-relay-packet-size", default)]
        max_udp_relay_packet_size: Option<usize>,
        #[serde(alias = "heartbeat-interval", default)]
        heartbeat_interval: Option<u64>,
        #[serde(alias = "disable-sni", default)]
        disable_sni: bool,
    },
    /// WireGuard（Noise_IKpsk2 + 用户态 TCP/IP 栈）。
    #[serde(rename = "wireguard", alias = "wg")]
    Wireguard {
        name: String,
        server: String,
        port: u16,
        ip: String,
        #[serde(default)]
        ipv6: Option<String>,
        #[serde(alias = "private-key")]
        private_key: String,
        #[serde(alias = "public-key")]
        public_key: String,
        #[serde(alias = "preshared-key", default)]
        preshared_key: Option<String>,
        #[serde(default)]
        reserved: Option<Vec<u8>>,
        #[serde(default)]
        mtu: Option<usize>,
        #[serde(default)]
        udp: bool,
        #[serde(alias = "persistent-keepalive", default)]
        persistent_keepalive: Option<u16>,
        #[serde(alias = "allowed-ips", default, deserialize_with = "de_string_or_vec")]
        allowed_ips: Vec<String>,
        /// 多 peer 写法（mihomo peers）；非空时取第一个 peer 的
        /// server/port/public-key/preshared-key/reserved 覆盖顶层字段。
        #[serde(default)]
        peers: Vec<WgPeer>,
    },
    /// CNS（CONNECT 伪装 + xor 流，jieluojun/mihomo transport/cns）。
    #[serde(rename = "cns")]
    Cns {
        name: String,
        server: String,
        port: u16,
        /// 承载加密目标的请求头名，默认 Meng。
        #[serde(default = "default_cns_key")]
        key: String,
        #[serde(default)]
        password: String,
        /// UDP 握手标志行，默认 httpUDP。
        #[serde(default = "default_cns_flag")]
        flag: String,
        #[serde(default)]
        udp: bool,
        /// 伪装请求头（Host 决定 CONNECT 目标行），兼容单值/列表写法。
        #[serde(default, deserialize_with = "de_headers_single")]
        headers: HashMap<String, String>,
        #[serde(default)]
        servername: Option<String>,
    },
    /// Mieru（XChaCha20-Poly1305 加密 session 多路复用，TCP/UDP 两种 underlay）。
    #[serde(rename = "mieru")]
    Mieru {
        name: String,
        server: String,
        /// 与 port-range 二选一（mihomo 校验恰好一个）。
        #[serde(default)]
        port: Option<u16>,
        #[serde(alias = "port-range", default)]
        port_range: Option<String>,
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: String,
        /// TCP / UDP（缺省 TCP）。
        #[serde(default)]
        transport: Option<String>,
        #[serde(default)]
        udp: bool,
        /// MULTIPLEXING_OFF/LOW/MIDDLE/HIGH/DEFAULT。
        #[serde(default)]
        multiplexing: Option<String>,
        /// HANDSHAKE_STANDARD / HANDSHAKE_NO_WAIT / HANDSHAKE_DEFAULT。
        #[serde(alias = "handshake-mode", default)]
        handshake_mode: Option<String>,
        /// base64 编码的 TrafficPattern protobuf。
        #[serde(alias = "traffic-pattern", default)]
        traffic_pattern: Option<String>,
    },
    /// Snell v1-v5（v5 按 v4 线格式兼容；v6 明确报错）。
    #[serde(rename = "snell")]
    Snell {
        name: String,
        server: String,
        port: u16,
        #[serde(default)]
        psk: String,
        /// 仅 v6 支持，v1-v5 非空时报错（与 mihomo 一致）。
        #[serde(default)]
        userkey: Option<String>,
        #[serde(default)]
        udp: bool,
        /// 缺省 v1；5 映射为 v4 线格式。
        #[serde(default)]
        version: Option<u8>,
        #[serde(default)]
        reuse: bool,
        /// 仅 v6 支持，v1-v5 非空时报错。
        #[serde(default)]
        mode: Option<String>,
        #[serde(alias = "obfs-opts", default)]
        obfs_opts: Option<SnellObfsOpts>,
        #[serde(alias = "client-fingerprint", default)]
        client_fingerprint: Option<String>,
    },
    /// SSH 出站（direct-tcpip 通道转发，UDP 不支持）。
    #[serde(rename = "ssh")]
    Ssh {
        name: String,
        server: String,
        #[serde(default = "default_ssh_port")]
        port: u16,
        #[serde(default)]
        username: String,
        #[serde(default)]
        password: Option<String>,
        /// 内联 PEM/OpenSSH 私钥文本，或私钥文件路径。
        #[serde(alias = "private-key", default)]
        private_key: Option<String>,
        #[serde(alias = "private-key-passphrase", default)]
        private_key_passphrase: Option<String>,
        /// authorized_keys 形式的主机公钥列表（单字符串或列表）；空表示不校验。
        #[serde(alias = "host-key", default, deserialize_with = "de_string_or_vec")]
        host_key: Vec<String>,
        #[serde(
            alias = "host-key-algorithms",
            default,
            deserialize_with = "de_string_or_vec"
        )]
        host_key_algorithms: Vec<String>,
    },
    /// Hysteria v1（QUIC + 控制流认证 + datagram UDP，与 hysteria2 不兼容）。
    #[serde(rename = "hysteria")]
    Hysteria {
        name: String,
        server: String,
        #[serde(default)]
        port: Option<u16>,
        /// 端口跳跃范围，如 "443,8443-8450"。
        #[serde(default)]
        ports: Option<String>,
        /// udp（默认）/ wechat-video / faketcp。
        #[serde(default)]
        protocol: Option<String>,
        /// Stash 兼容字段，非空时覆盖 protocol。
        #[serde(alias = "obfs-protocol", default)]
        obfs_protocol: Option<String>,
        #[serde(default)]
        up: Option<String>,
        #[serde(alias = "up-speed", default)]
        up_speed: Option<u64>,
        #[serde(default)]
        down: Option<String>,
        #[serde(alias = "down-speed", default)]
        down_speed: Option<u64>,
        /// base64 编码的认证字节，优先于 auth-str。
        #[serde(default)]
        auth: Option<String>,
        #[serde(alias = "auth-str", default)]
        auth_str: Option<String>,
        /// XPlus 混淆密码。
        #[serde(default)]
        obfs: Option<String>,
        #[serde(default)]
        sni: Option<String>,
        #[serde(default)]
        alpn: Vec<String>,
        #[serde(alias = "skip-cert-verify", default)]
        skip_cert_verify: bool,
        #[serde(alias = "recv-window-conn", default)]
        recv_window_conn: Option<u64>,
        #[serde(alias = "recv-window", default)]
        recv_window: Option<u64>,
        #[serde(alias = "disable-mtu-discovery", default)]
        disable_mtu_discovery: bool,
        #[serde(alias = "hop-interval", default)]
        hop_interval: Option<u64>,
        #[serde(alias = "fast-open", default)]
        fast_open: bool,
        #[serde(default)]
        udp: bool,
    },
    /// 暂不支持的协议类型：保留名称以便界面展示，选中时给出明确错误。
    Unsupported { name: String, kind: String },
}

fn default_ssh_port() -> u16 {
    22
}

fn default_cns_key() -> String {
    "Meng".to_string()
}

fn default_cns_flag() -> String {
    "httpUDP".to_string()
}

/// REALITY 握手参数（X25519 公钥 + short id）。
#[derive(Debug, Clone, Deserialize)]
pub struct RealityOpts {
    #[serde(alias = "public-key")]
    pub public_key: String,
    /// 订阅里可能是 `short-id: null`，用 Option 兼容。
    #[serde(alias = "short-id", default)]
    pub short_id: Option<String>,
}

/// 兼容单个字符串或字符串列表（如 `path: /ws` 与 `path: [/ws]`）。
fn de_string_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_yaml::Value>::deserialize(deserializer)?;
    Ok(match value {
        None | Some(serde_yaml::Value::Null) => Vec::new(),
        Some(serde_yaml::Value::Sequence(items)) => items
            .into_iter()
            .filter_map(yaml_scalar_to_string)
            .collect(),
        Some(other) => yaml_scalar_to_string(other).into_iter().collect(),
    })
}

/// 兼容竖线字符串（`ss|vmess|dns`）与字符串列表（exclude-type 写法）。
fn de_pipe_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_yaml::Value>::deserialize(deserializer)?;
    Ok(match value {
        None | Some(serde_yaml::Value::Null) => Vec::new(),
        Some(serde_yaml::Value::Sequence(items)) => items
            .into_iter()
            .filter_map(yaml_scalar_to_string)
            .flat_map(|s| {
                s.split('|')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect::<Vec<_>>()
            })
            .collect(),
        Some(other) => yaml_scalar_to_string(other)
            .map(|s| {
                s.split('|')
                    .map(|x| x.trim().to_string())
                    .filter(|x| !x.is_empty())
                    .collect()
            })
            .unwrap_or_default(),
    })
}

fn yaml_scalar_to_string(v: serde_yaml::Value) -> Option<String> {
    match v {
        serde_yaml::Value::String(s) => Some(s),
        serde_yaml::Value::Number(n) => Some(n.to_string()),
        serde_yaml::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// HTTP 头多值形式：接受 `Host: example.com` 或 `Host: [example.com]`。
fn de_headers_multi<'de, D>(
    deserializer: D,
) -> Result<std::collections::HashMap<String, Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_yaml::Value>::deserialize(deserializer)?;
    let mut out = std::collections::HashMap::new();
    if let Some(serde_yaml::Value::Mapping(map)) = value {
        for (k, v) in map {
            let Some(key) = k.as_str().map(str::to_string) else { continue };
            let vals = match v {
                serde_yaml::Value::Sequence(items) => {
                    items.into_iter().filter_map(yaml_scalar_to_string).collect()
                }
                other => yaml_scalar_to_string(other).into_iter().collect(),
            };
            out.insert(key, vals);
        }
    }
    Ok(out)
}

/// WebSocket 头单值形式：兼容字符串或单元素列表，列表取第一个元素（避免多 Host 拼接）。
fn de_headers_single<'de, D>(deserializer: D) -> Result<HashMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<serde_yaml::Value>::deserialize(deserializer)?;
    let mut out = HashMap::new();
    if let Some(serde_yaml::Value::Mapping(map)) = value {
        for (k, v) in map {
            let Some(key) = k.as_str().map(str::to_string) else { continue };
            let first = match v {
                serde_yaml::Value::Sequence(mut items) if !items.is_empty() => {
                    yaml_scalar_to_string(items.remove(0))
                }
                serde_yaml::Value::Sequence(_) => None,
                other => yaml_scalar_to_string(other),
            };
            if let Some(val) = first {
                out.insert(key, val);
            }
        }
    }
    Ok(out)
}

/// TCP HTTP 伪装头选项（VMess tcp + type:http，mihomo http-opts）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct HttpOpts {
    pub method: Option<String>,
    #[serde(default, deserialize_with = "de_string_or_vec")]
    pub path: Vec<String>,
    #[serde(default, deserialize_with = "de_headers_multi")]
    pub headers: std::collections::HashMap<String, Vec<String>>,
}

/// Shadowsocks plugin-opts（v2ray-plugin websocket / shadow-tls 两种插件共用字段集）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct PluginOpts {
    pub mode: Option<String>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub tls: bool,
    pub mux: bool,
    #[serde(alias = "skip-cert-verify")]
    pub skip_cert_verify: bool,
    /// shadow-tls 插件密码（v2/v3 必填，v1 忽略）。
    pub password: Option<String>,
    /// shadow-tls 插件版本 1/2/3。
    pub version: Option<u8>,
    /// shadow-tls ALPN；None 表示未配置（默认 h2,http/1.1），显式空列表保持为空。
    pub alpn: Option<Vec<String>>,
    #[serde(alias = "strict-mode")]
    pub strict_mode: bool,
    #[serde(alias = "client-fingerprint")]
    pub client_fingerprint: Option<String>,
    /// v2ray-plugin 附加请求头。
    #[serde(default, deserialize_with = "de_headers_single")]
    pub headers: HashMap<String, String>,
    #[serde(alias = "v2ray-http-upgrade")]
    pub v2ray_http_upgrade: bool,
    #[serde(alias = "v2ray-http-upgrade-fast-open")]
    pub v2ray_http_upgrade_fast_open: bool,
}

/// 通用 ShadowTLS 包装选项（mihomo `shadow-tls-opts`，可挂在 ss/vmess/vless/trojan/anytls 上）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ShadowTlsOpts {
    /// 是否启用；缺省（None）视为启用，显式 false 时不包装。
    pub enable: Option<bool>,
    pub password: Option<String>,
    /// 协议版本 1/2/3，缺省 3。
    pub version: Option<u8>,
    /// 握手 SNI；缺省用节点 sni/servername/server。
    pub host: Option<String>,
    pub sni: Option<String>,
    /// None 表示未配置（默认 h2,http/1.1），显式空列表保持为空。
    pub alpn: Option<Vec<String>>,
    #[serde(alias = "skip-cert-verify")]
    pub skip_cert_verify: Option<bool>,
    #[serde(alias = "strict-mode")]
    pub strict_mode: bool,
    #[serde(alias = "client-fingerprint")]
    pub client_fingerprint: Option<String>,
}

impl ShadowTlsOpts {
    pub fn enabled(&self) -> bool {
        self.enable.unwrap_or(true)
    }
}

/// Snell `obfs-opts`：mode 为 http / tls（simple-obfs）或 shadow-tls。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct SnellObfsOpts {
    pub mode: Option<String>,
    pub host: Option<String>,
    /// shadow-tls 密码。
    pub password: Option<String>,
    /// shadow-tls 版本 1/2/3，缺省 2（与 mihomo snell 一致）。
    pub version: Option<u8>,
    /// shadow-tls ALPN；None 表示未配置（默认 h2,http/1.1）。
    pub alpn: Option<Vec<String>>,
    #[serde(alias = "skip-cert-verify")]
    pub skip_cert_verify: bool,
    #[serde(alias = "strict-mode")]
    pub strict_mode: bool,
    #[serde(alias = "client-fingerprint")]
    pub client_fingerprint: Option<String>,
}

/// XHTTP 传输选项（mihomo `xhttp-opts`）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct XhttpOpts {
    pub path: Option<String>,
    pub host: Option<String>,
    /// auto / packet-up / stream-up / stream-one。
    pub mode: Option<String>,
    #[serde(default, deserialize_with = "de_headers_single")]
    pub headers: HashMap<String, String>,
    /// 关闭 stream-up/stream-one 的 gRPC Content-Type 头。
    #[serde(alias = "no-grpc-header")]
    pub no_grpc_header: bool,
    /// padding 长度范围，如 "100-1000" 或单个数字。
    #[serde(alias = "x-padding-bytes")]
    pub x_padding_bytes: Option<serde_yaml::Value>,
    /// packet-up 单个 POST 最大字节数。
    #[serde(alias = "sc-max-each-post-bytes")]
    pub sc_max_each_post_bytes: Option<usize>,
    /// packet-up POST 最小间隔（毫秒）。
    #[serde(alias = "sc-min-posts-interval-ms")]
    pub sc_min_posts_interval_ms: Option<u64>,
    /// XMUX 连接复用设置；缺省不跨流复用。
    #[serde(alias = "reuse-settings")]
    pub reuse_settings: Option<XhttpReuseSettings>,
    /// 上下行分离：下载腿独立连接参数，未设置项继承上行。
    #[serde(alias = "download-settings")]
    pub download_settings: Option<Box<XhttpDownloadSettings>>,
}

impl XhttpOpts {
    /// 解析 x-padding-bytes 为 (min, max)，缺省 (100, 1000)。
    pub fn padding_range(&self) -> (usize, usize) {
        parse_range_value(self.x_padding_bytes.as_ref()).unwrap_or((100, 1000))
    }
}

/// 解析 "100-1000" / 100 / "100" 形式的范围值。
pub fn parse_range_value(v: Option<&serde_yaml::Value>) -> Option<(usize, usize)> {
    match v? {
        serde_yaml::Value::Number(n) => {
            let x = n.as_u64()? as usize;
            Some((x, x))
        }
        serde_yaml::Value::String(s) => {
            let s = s.trim();
            if let Some((a, b)) = s.split_once('-') {
                let a: usize = a.trim().parse().ok()?;
                let b: usize = b.trim().parse().ok()?;
                Some((a.min(b), a.max(b)))
            } else {
                let x: usize = s.parse().ok()?;
                Some((x, x))
            }
        }
        _ => None,
    }
}

/// XHTTP XMUX 复用设置（值可为数字或 "a-b" 范围字符串，取下限参与池化决策）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct XhttpReuseSettings {
    #[serde(alias = "max-concurrency")]
    pub max_concurrency: Option<serde_yaml::Value>,
    #[serde(alias = "max-connections")]
    pub max_connections: Option<serde_yaml::Value>,
    #[serde(alias = "c-max-reuse-times")]
    pub c_max_reuse_times: Option<serde_yaml::Value>,
    #[serde(alias = "h-max-request-times")]
    pub h_max_request_times: Option<serde_yaml::Value>,
    #[serde(alias = "h-max-reusable-secs")]
    pub h_max_reusable_secs: Option<serde_yaml::Value>,
    #[serde(alias = "h-keep-alive-period")]
    pub h_keep_alive_period: Option<serde_yaml::Value>,
}

impl XhttpReuseSettings {
    pub fn max_concurrency(&self) -> usize {
        parse_range_value(self.max_concurrency.as_ref())
            .map(|(a, _)| a)
            .unwrap_or(0)
    }
    pub fn max_connections(&self) -> usize {
        parse_range_value(self.max_connections.as_ref())
            .map(|(a, _)| a)
            .unwrap_or(0)
    }
}

/// XHTTP download-settings（下载腿覆盖项）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct XhttpDownloadSettings {
    pub server: Option<String>,
    pub port: Option<u16>,
    pub path: Option<String>,
    pub host: Option<String>,
    #[serde(default, deserialize_with = "de_headers_single")]
    pub headers: HashMap<String, String>,
    pub tls: Option<bool>,
    #[serde(alias = "skip-cert-verify")]
    pub skip_cert_verify: Option<bool>,
    pub sni: Option<String>,
    pub servername: Option<String>,
    pub alpn: Option<Vec<String>>,
    #[serde(alias = "client-fingerprint")]
    pub client_fingerprint: Option<String>,
    #[serde(alias = "reality-opts")]
    pub reality_opts: Option<RealityOpts>,
    #[serde(alias = "reuse-settings")]
    pub reuse_settings: Option<XhttpReuseSettings>,
    /// 嵌套 xhttp-opts 写法（path/host/headers 亦可写在这里）。
    #[serde(alias = "xhttp-opts")]
    pub xhttp_opts: Option<Box<XhttpOpts>>,
}

/// HTTP/2 传输选项（mihomo `h2-opts`，network: h2）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct H2Opts {
    /// :authority 候选列表（单字符串或列表）；缺省用 servername/server。
    #[serde(default, deserialize_with = "de_string_or_vec")]
    pub host: Vec<String>,
    pub path: Option<String>,
    /// 附加请求头（sing-box http transport 写法兼容）。
    #[serde(default, deserialize_with = "de_headers_single")]
    pub headers: HashMap<String, String>,
}

/// gRPC（Gun）传输选项（mihomo `grpc-opts`，network: grpc）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct GrpcOpts {
    /// 服务名；请求路径为 `/{service-name}/Tun`，缺省 GunService。
    /// 以 `/` 开头时视为完整路径（Xray serviceName 含路径写法兼容）。
    #[serde(alias = "grpc-service-name", alias = "service-name", alias = "service_name")]
    pub service_name: Option<String>,
    #[serde(alias = "grpc-user-agent", alias = "user-agent")]
    pub user_agent: Option<String>,
    /// HTTP/2 PING 间隔（秒），0/缺省不发。
    #[serde(alias = "ping-interval")]
    pub ping_interval: Option<u64>,
    #[serde(alias = "max-connections")]
    pub max_connections: Option<usize>,
    #[serde(alias = "min-streams")]
    pub min_streams: Option<usize>,
    #[serde(alias = "max-streams")]
    pub max_streams: Option<usize>,
}

impl GrpcOpts {
    pub fn service_name(&self) -> &str {
        self.service_name
            .as_deref()
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("GunService")
    }
    /// Gun 请求路径：`/{service-name}/Tun`（service-name 以 / 开头时原样用）。
    pub fn path(&self) -> String {
        let name = self.service_name();
        if name.starts_with('/') {
            name.to_string()
        } else {
            format!("/{name}/Tun")
        }
    }
    pub fn to_meta(&self) -> meta_config::GrpcOptions {
        meta_config::GrpcOptions {
            grpc_service_name: self.service_name().to_string(),
            grpc_user_agent: self.user_agent.clone().unwrap_or_default(),
            ping_interval: self.ping_interval.unwrap_or(0),
            max_connections: self.max_connections.unwrap_or(0),
            min_streams: self.min_streams.unwrap_or(0),
            max_streams: self.max_streams.unwrap_or(0),
        }
    }
}

/// HTTP Upgrade 传输选项（network: httpupgrade，sing-box 写法兼容；
/// mihomo 写法为 ws-opts.v2ray-http-upgrade，两者都支持）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct HttpUpgradeOpts {
    pub host: Option<String>,
    pub path: Option<String>,
    #[serde(default, deserialize_with = "de_headers_single")]
    pub headers: HashMap<String, String>,
}

/// WireGuard peer（mihomo `peers` 列表项）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct WgPeer {
    pub server: Option<String>,
    pub port: Option<u16>,
    pub ip: Option<String>,
    pub ipv6: Option<String>,
    #[serde(alias = "public-key")]
    pub public_key: Option<String>,
    #[serde(alias = "preshared-key")]
    pub preshared_key: Option<String>,
    pub reserved: Option<Vec<u8>>,
    #[serde(alias = "allowed-ips", default, deserialize_with = "de_string_or_vec")]
    pub allowed_ips: Vec<String>,
    #[serde(alias = "persistent-keepalive")]
    pub persistent_keepalive: Option<u16>,
}

/// WebSocket 传输选项（VMess / VLESS over ws）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct WsOpts {
    pub path: Option<String>,
    #[serde(default, deserialize_with = "de_headers_single")]
    pub headers: HashMap<String, String>,
    #[serde(alias = "max-early-data")]
    pub max_early_data: Option<usize>,
    #[serde(alias = "early-data-header-name")]
    pub early_data_header_name: Option<String>,
    #[serde(alias = "v2ray-http-upgrade")]
    pub v2ray_http_upgrade: bool,
    #[serde(alias = "v2ray-http-upgrade-fast-open")]
    pub v2ray_http_upgrade_fast_open: bool,
}

impl WsOpts {
    pub fn to_meta(&self) -> meta_config::WsOptions {
        let mut opts = meta_config::WsOptions {
            v2ray_http_upgrade: self.v2ray_http_upgrade,
            v2ray_http_upgrade_fast_open: self.v2ray_http_upgrade_fast_open,
            ..Default::default()
        };
        if let Some(p) = &self.path {
            opts.path = p.clone();
        }
        // 按 key 排序并对大小写不敏感的同名头去重，精确 "Host" 优先，避免握手出现多个 Host
        let mut entries: Vec<(&String, &String)> = self.headers.iter().collect();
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
        opts.headers = entries
            .into_iter()
            .filter(|(k, _)| seen.insert(k.to_ascii_lowercase()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if let Some(n) = self.max_early_data {
            opts.max_early_data = n;
        }
        if let Some(h) = &self.early_data_header_name {
            opts.early_data_header_name = h.clone();
        }
        opts
    }
}

/// 逐个解析节点，遇到未知协议或字段不完整的节点不中断整份配置。
fn deserialize_proxies<'de, D>(deserializer: D) -> Result<Vec<Proxy>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items = Vec::<serde_yaml::Value>::deserialize(deserializer)?;
    Ok(items
        .into_iter()
        .map(|v| {
            let name = v
                .get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("未命名节点")
                .to_string();
            let kind = v
                .get("type")
                .and_then(|t| t.as_str())
                .unwrap_or("unknown")
                .to_string();
            if let Ok(p) = serde_yaml::from_value::<Proxy>(v.clone()) {
                return p;
            }
            tracing::warn!("unsupported proxy node: {name} ({kind})");
            push_config_warning(format!("节点「{name}」类型 {kind} 不支持或字段不完整，已跳过"));
            Proxy::Unsupported { name, kind }
        })
        .collect())
}

fn default_vmess_security() -> String {
    "auto".to_string()
}

impl Proxy {
    /// 节点服务器地址（relay 链式转发时前一跳的拨号目标）；DIRECT/DNS 无服务器。
    pub fn server_addr(&self) -> Option<(String, u16)> {
        match self {
            Proxy::Shadowsocks { server, port, .. }
            | Proxy::Socks5 { server, port, .. }
            | Proxy::Http { server, port, .. }
            | Proxy::Vmess { server, port, .. }
            | Proxy::Vless { server, port, .. }
            | Proxy::Trojan { server, port, .. }
            | Proxy::Hysteria2 { server, port, .. }
            | Proxy::Tuic { server, port, .. }
            | Proxy::Cns { server, port, .. }
            | Proxy::Anytls { server, port, .. }
            | Proxy::Shadowtls { server, port, .. }
            | Proxy::Snell { server, port, .. }
            | Proxy::Ssh { server, port, .. }
            | Proxy::Wireguard { server, port, .. } => Some((server.clone(), *port)),
            // mieru 可能只有 port-range、hysteria 可能只有 ports：取范围首端口
            // 作为 relay 前一跳拨号目标的近似（实际连接时再按范围选端口）。
            Proxy::Mieru {
                server,
                port,
                port_range,
                ..
            } => port
                .or_else(|| {
                    port_range
                        .as_deref()
                        .and_then(|r| r.split('-').next())
                        .and_then(|p| p.trim().parse().ok())
                })
                .map(|p| (server.clone(), p)),
            Proxy::Hysteria {
                server,
                port,
                ports,
                ..
            } => port
                .or_else(|| {
                    ports
                        .as_deref()
                        .and_then(|r| r.split([',', '-']).next())
                        .and_then(|p| p.trim().parse().ok())
                })
                .map(|p| (server.clone(), p)),
            Proxy::Direct { .. } | Proxy::Dns { .. } | Proxy::Unsupported { .. } => None,
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Proxy::Direct { name }
            | Proxy::Shadowsocks { name, .. }
            | Proxy::Socks5 { name, .. }
            | Proxy::Http { name, .. }
            | Proxy::Vmess { name, .. }
            | Proxy::Vless { name, .. }
            | Proxy::Trojan { name, .. }
            | Proxy::Dns { name }
            | Proxy::Hysteria2 { name, .. }
            | Proxy::Tuic { name, .. }
            | Proxy::Wireguard { name, .. }
            | Proxy::Cns { name, .. }
            | Proxy::Anytls { name, .. }
            | Proxy::Shadowtls { name, .. }
            | Proxy::Mieru { name, .. }
            | Proxy::Snell { name, .. }
            | Proxy::Ssh { name, .. }
            | Proxy::Hysteria { name, .. }
            | Proxy::Unsupported { name, .. } => name,
        }
    }

    /// 配置里的 type 名（小写，exclude-type 筛选与展示用）。
    pub fn type_name(&self) -> &str {
        match self {
            Proxy::Direct { .. } => "direct",
            Proxy::Shadowsocks { .. } => "ss",
            Proxy::Socks5 { .. } => "socks5",
            Proxy::Http { .. } => "http",
            Proxy::Vmess { .. } => "vmess",
            Proxy::Vless { .. } => "vless",
            Proxy::Trojan { .. } => "trojan",
            Proxy::Dns { .. } => "dns",
            Proxy::Hysteria2 { .. } => "hysteria2",
            Proxy::Tuic { .. } => "tuic",
            Proxy::Wireguard { .. } => "wireguard",
            Proxy::Cns { .. } => "cns",
            Proxy::Anytls { .. } => "anytls",
            Proxy::Shadowtls { .. } => "shadowtls",
            Proxy::Mieru { .. } => "mieru",
            Proxy::Snell { .. } => "snell",
            Proxy::Ssh { .. } => "ssh",
            Proxy::Hysteria { .. } => "hysteria",
            Proxy::Unsupported { kind, .. } => kind.as_str(),
        }
    }
}

/// 代理组。
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
#[allow(dead_code)] // url/interval 为后续测速预留
pub enum ProxyGroup {
    /// 手动选择。
    #[serde(rename = "select")]
    Select {
        name: String,
        #[serde(default)]
        proxies: Vec<String>,
        /// use: 引用的 proxy-providers 名列表。
        #[serde(default, rename = "use")]
        use_providers: Vec<String>,
        /// 按名字正则筛选 use/include-all 来源成员。
        #[serde(default)]
        filter: Option<String>,
        #[serde(default, alias = "exclude-filter")]
        exclude_filter: Option<String>,
        /// 按类型排除（兼容 `ss|vmess` 竖线字符串与列表）。
        #[serde(default, alias = "exclude-type", deserialize_with = "de_pipe_or_vec")]
        exclude_type: Vec<String>,
        #[serde(default)]
        icon: Option<String>,
        #[serde(default, alias = "include-all")]
        include_all: bool,
        #[serde(default, alias = "include-all-proxies")]
        include_all_proxies: bool,
        #[serde(default, alias = "include-all-providers")]
        include_all_providers: bool,
        #[serde(default)]
        hidden: bool,
    },
    /// 自动测速选择最快节点。
    #[serde(rename = "url-test", alias = "urltest")]
    UrlTest {
        name: String,
        #[serde(default)]
        proxies: Vec<String>,
        /// use: 引用的 proxy-providers 名列表。
        #[serde(default, rename = "use")]
        use_providers: Vec<String>,
        /// 按名字正则筛选 use/include-all 来源成员。
        #[serde(default)]
        filter: Option<String>,
        #[serde(default, alias = "exclude-filter")]
        exclude_filter: Option<String>,
        /// 按类型排除（兼容 `ss|vmess` 竖线字符串与列表）。
        #[serde(default, alias = "exclude-type", deserialize_with = "de_pipe_or_vec")]
        exclude_type: Vec<String>,
        #[serde(default)]
        icon: Option<String>,
        #[serde(default, alias = "include-all")]
        include_all: bool,
        #[serde(default, alias = "include-all-proxies")]
        include_all_proxies: bool,
        #[serde(default, alias = "include-all-providers")]
        include_all_providers: bool,
        #[serde(default)]
        hidden: bool,
        #[serde(default = "default_test_url")]
        url: String,
        #[serde(default = "default_interval")]
        interval: u64,
    },
    /// 主备切换（按健康检查结果取首个可用成员）。
    #[serde(rename = "fallback")]
    Fallback {
        name: String,
        #[serde(default)]
        proxies: Vec<String>,
        /// use: 引用的 proxy-providers 名列表。
        #[serde(default, rename = "use")]
        use_providers: Vec<String>,
        /// 按名字正则筛选 use/include-all 来源成员。
        #[serde(default)]
        filter: Option<String>,
        #[serde(default, alias = "exclude-filter")]
        exclude_filter: Option<String>,
        /// 按类型排除（兼容 `ss|vmess` 竖线字符串与列表）。
        #[serde(default, alias = "exclude-type", deserialize_with = "de_pipe_or_vec")]
        exclude_type: Vec<String>,
        #[serde(default)]
        icon: Option<String>,
        #[serde(default, alias = "include-all")]
        include_all: bool,
        #[serde(default, alias = "include-all-proxies")]
        include_all_proxies: bool,
        #[serde(default, alias = "include-all-providers")]
        include_all_providers: bool,
        #[serde(default)]
        hidden: bool,
        #[serde(default = "default_test_url")]
        url: String,
        #[serde(default = "default_interval")]
        interval: u64,
    },
    /// 负载均衡（consistent-hashing / round-robin）。
    #[serde(rename = "load-balance", alias = "loadbalance")]
    LoadBalance {
        name: String,
        #[serde(default)]
        proxies: Vec<String>,
        /// use: 引用的 proxy-providers 名列表。
        #[serde(default, rename = "use")]
        use_providers: Vec<String>,
        /// 按名字正则筛选 use/include-all 来源成员。
        #[serde(default)]
        filter: Option<String>,
        #[serde(default, alias = "exclude-filter")]
        exclude_filter: Option<String>,
        /// 按类型排除（兼容 `ss|vmess` 竖线字符串与列表）。
        #[serde(default, alias = "exclude-type", deserialize_with = "de_pipe_or_vec")]
        exclude_type: Vec<String>,
        #[serde(default)]
        icon: Option<String>,
        #[serde(default, alias = "include-all")]
        include_all: bool,
        #[serde(default, alias = "include-all-proxies")]
        include_all_proxies: bool,
        #[serde(default, alias = "include-all-providers")]
        include_all_providers: bool,
        #[serde(default)]
        hidden: bool,
        #[serde(default = "default_test_url")]
        url: String,
        #[serde(default = "default_interval")]
        interval: u64,
        /// consistent-hashing（默认，按目标域名哈希）/ round-robin（轮询）。
        #[serde(default = "default_lb_strategy")]
        strategy: String,
    },
    /// 轻量智能选点：延迟 + 抖动 + 失败退避 + 黏性，自动择优与故障切换。
    #[serde(rename = "smart", alias = "Smart")]
    Smart {
        name: String,
        #[serde(default)]
        proxies: Vec<String>,
        /// use: 引用的 proxy-providers 名列表。
        #[serde(default, rename = "use")]
        use_providers: Vec<String>,
        /// 按名字正则筛选 use/include-all 来源成员。
        #[serde(default)]
        filter: Option<String>,
        #[serde(default, alias = "exclude-filter")]
        exclude_filter: Option<String>,
        /// 按类型排除（兼容 `ss|vmess` 竖线字符串与列表）。
        #[serde(default, alias = "exclude-type", deserialize_with = "de_pipe_or_vec")]
        exclude_type: Vec<String>,
        #[serde(default)]
        icon: Option<String>,
        #[serde(default, alias = "include-all")]
        include_all: bool,
        #[serde(default, alias = "include-all-proxies")]
        include_all_proxies: bool,
        #[serde(default, alias = "include-all-providers")]
        include_all_providers: bool,
        #[serde(default)]
        hidden: bool,
        #[serde(default)]
        url: String,
        #[serde(default)]
        interval: u64,
    },
    /// 链式代理：依次经组内节点转发（前一跳连到后一跳的服务器）。
    #[serde(rename = "relay")]
    Relay {
        name: String,
        #[serde(default)]
        proxies: Vec<String>,
        /// use: 引用的 proxy-providers 名列表。
        #[serde(default, rename = "use")]
        use_providers: Vec<String>,
        /// 按名字正则筛选 use/include-all 来源成员。
        #[serde(default)]
        filter: Option<String>,
        #[serde(default, alias = "exclude-filter")]
        exclude_filter: Option<String>,
        /// 按类型排除（兼容 `ss|vmess` 竖线字符串与列表）。
        #[serde(default, alias = "exclude-type", deserialize_with = "de_pipe_or_vec")]
        exclude_type: Vec<String>,
        #[serde(default)]
        icon: Option<String>,
        #[serde(default, alias = "include-all")]
        include_all: bool,
        #[serde(default, alias = "include-all-proxies")]
        include_all_proxies: bool,
        #[serde(default, alias = "include-all-providers")]
        include_all_providers: bool,
        #[serde(default)]
        hidden: bool,
    },
}

fn default_lb_strategy() -> String {
    "consistent-hashing".to_string()
}

fn deserialize_proxy_groups<'de, D>(deserializer: D) -> Result<Vec<ProxyGroup>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let items = Vec::<serde_yaml::Value>::deserialize(deserializer)?;
    Ok(items
        .into_iter()
        .filter_map(|v| match serde_yaml::from_value::<ProxyGroup>(v.clone()) {
            Ok(g) => Some(g),
            Err(_) => {
                let name = v.get("name").and_then(|n| n.as_str()).unwrap_or("?");
                let kind = v.get("type").and_then(|t| t.as_str()).unwrap_or("?");
                tracing::warn!("unsupported proxy group: {name} ({kind})");
                push_config_warning(format!("代理组「{name}」类型 {kind} 不支持或字段不完整，已跳过"));
                None
            }
        })
        .collect())
}

fn default_test_url() -> String {
    "http://www.gstatic.com/generate_204".to_string()
}

fn default_interval() -> u64 {
    300
}

impl ProxyGroup {
    pub fn name(&self) -> &str {
        match self {
            ProxyGroup::Select { name, .. }
            | ProxyGroup::UrlTest { name, .. }
            | ProxyGroup::Fallback { name, .. }
            | ProxyGroup::LoadBalance { name, .. }
            | ProxyGroup::Smart { name, .. }
            | ProxyGroup::Relay { name, .. } => name,
        }
    }

    pub fn members(&self) -> &[String] {
        match self {
            ProxyGroup::Select { proxies, .. }
            | ProxyGroup::UrlTest { proxies, .. }
            | ProxyGroup::Fallback { proxies, .. }
            | ProxyGroup::LoadBalance { proxies, .. }
            | ProxyGroup::Smart { proxies, .. }
            | ProxyGroup::Relay { proxies, .. } => proxies,
        }
    }

    /// use 引用的 proxy-providers 名列表。
    pub fn use_providers(&self) -> &[String] {
        match self {
            ProxyGroup::Select { use_providers, .. }
            | ProxyGroup::UrlTest { use_providers, .. }
            | ProxyGroup::Fallback { use_providers, .. }
            | ProxyGroup::LoadBalance { use_providers, .. }
            | ProxyGroup::Smart { use_providers, .. }
            | ProxyGroup::Relay { use_providers, .. } => use_providers,
        }
    }

    pub fn filter(&self) -> Option<&str> {
        match self {
            ProxyGroup::Select { filter, .. }
            | ProxyGroup::UrlTest { filter, .. }
            | ProxyGroup::Fallback { filter, .. }
            | ProxyGroup::LoadBalance { filter, .. }
            | ProxyGroup::Smart { filter, .. }
            | ProxyGroup::Relay { filter, .. } => filter.as_deref(),
        }
    }

    pub fn exclude_filter(&self) -> Option<&str> {
        match self {
            ProxyGroup::Select { exclude_filter, .. }
            | ProxyGroup::UrlTest { exclude_filter, .. }
            | ProxyGroup::Fallback { exclude_filter, .. }
            | ProxyGroup::LoadBalance { exclude_filter, .. }
            | ProxyGroup::Smart { exclude_filter, .. }
            | ProxyGroup::Relay { exclude_filter, .. } => exclude_filter.as_deref(),
        }
    }

    pub fn exclude_type(&self) -> &[String] {
        match self {
            ProxyGroup::Select { exclude_type, .. }
            | ProxyGroup::UrlTest { exclude_type, .. }
            | ProxyGroup::Fallback { exclude_type, .. }
            | ProxyGroup::LoadBalance { exclude_type, .. }
            | ProxyGroup::Smart { exclude_type, .. }
            | ProxyGroup::Relay { exclude_type, .. } => exclude_type,
        }
    }

    pub fn icon(&self) -> Option<&str> {
        match self {
            ProxyGroup::Select { icon, .. }
            | ProxyGroup::UrlTest { icon, .. }
            | ProxyGroup::Fallback { icon, .. }
            | ProxyGroup::LoadBalance { icon, .. }
            | ProxyGroup::Smart { icon, .. }
            | ProxyGroup::Relay { icon, .. } => icon.as_deref(),
        }
    }

    pub fn hidden(&self) -> bool {
        match self {
            ProxyGroup::Select { hidden, .. }
            | ProxyGroup::UrlTest { hidden, .. }
            | ProxyGroup::Fallback { hidden, .. }
            | ProxyGroup::LoadBalance { hidden, .. }
            | ProxyGroup::Smart { hidden, .. }
            | ProxyGroup::Relay { hidden, .. } => *hidden,
        }
    }

    /// include-all（含全部节点与 provider 节点）。
    pub fn include_all(&self) -> bool {
        match self {
            ProxyGroup::Select { include_all, .. }
            | ProxyGroup::UrlTest { include_all, .. }
            | ProxyGroup::Fallback { include_all, .. }
            | ProxyGroup::LoadBalance { include_all, .. }
            | ProxyGroup::Smart { include_all, .. }
            | ProxyGroup::Relay { include_all, .. } => *include_all,
        }
    }

    /// include-all-proxies（仅配置内节点）；include-all 时也为真。
    pub fn include_all_proxies(&self) -> bool {
        self.include_all()
            || match self {
                ProxyGroup::Select { include_all_proxies, .. }
                | ProxyGroup::UrlTest { include_all_proxies, .. }
                | ProxyGroup::Fallback { include_all_proxies, .. }
                | ProxyGroup::LoadBalance { include_all_proxies, .. }
                | ProxyGroup::Smart { include_all_proxies, .. }
                | ProxyGroup::Relay { include_all_proxies, .. } => *include_all_proxies,
            }
    }

    /// include-all-providers（仅 provider 节点）；include-all 时也为真。
    pub fn include_all_providers(&self) -> bool {
        self.include_all()
            || match self {
                ProxyGroup::Select { include_all_providers, .. }
                | ProxyGroup::UrlTest { include_all_providers, .. }
                | ProxyGroup::Fallback { include_all_providers, .. }
                | ProxyGroup::LoadBalance { include_all_providers, .. }
                | ProxyGroup::Smart { include_all_providers, .. }
                | ProxyGroup::Relay { include_all_providers, .. } => *include_all_providers,
            }
    }
}

/// 规则集来源定义（rule-providers）。
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RuleProviderConfig {
    /// http / file / inline。
    #[serde(rename = "type")]
    pub kind: String,
    /// domain / ipcidr / classical。
    pub behavior: String,
    /// yaml / text / mrs。
    pub format: String,
    pub url: Option<String>,
    pub path: Option<String>,
    pub interval: Option<u64>,
    pub proxy: Option<String>,
    /// inline 类型直接内嵌的规则条目。
    pub payload: Vec<String>,
}

impl Default for RuleProviderConfig {
    fn default() -> Self {
        Self {
            kind: "file".to_string(),
            behavior: "domain".to_string(),
            format: "yaml".to_string(),
            url: None,
            path: None,
            interval: None,
            proxy: None,
            payload: Vec::new(),
        }
    }
}

/// 代理节点订阅来源定义（proxy-providers）。
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ProxyProviderConfig {
    /// http / file / inline。
    #[serde(rename = "type")]
    pub kind: String,
    pub url: Option<String>,
    /// 本地缓存/文件路径（http 时作缓存，file 时为来源）。
    pub path: Option<String>,
    /// 自动刷新间隔秒，0 表示不刷新。
    pub interval: u64,
    /// 下载订阅时经此组/节点出口（mihomo proxy 字段）。
    pub proxy: Option<String>,
    #[serde(alias = "health-check", default)]
    pub health_check: Option<HealthCheckConfig>,
    /// 节点改写（additional-prefix / override-expr / dialer-proxy）。
    #[serde(rename = "override", default)]
    pub override_: Option<ProviderOverride>,
    /// 按名字正则筛选 provider 节点。
    pub filter: Option<String>,
    #[serde(alias = "exclude-filter", default)]
    pub exclude_filter: Option<String>,
    #[serde(alias = "exclude-type", default, deserialize_with = "de_pipe_or_vec")]
    pub exclude_type: Vec<String>,
    /// http 下载附加请求头（mihomo header 段，多值兼容）。
    #[serde(default, deserialize_with = "de_headers_multi")]
    pub header: HashMap<String, Vec<String>>,
    /// inline 类型直接内嵌的节点列表。
    #[serde(default)]
    pub payload: Vec<serde_yaml::Value>,
}

impl Default for ProxyProviderConfig {
    fn default() -> Self {
        Self {
            kind: "http".to_string(),
            url: None,
            path: None,
            interval: 0,
            proxy: None,
            health_check: None,
            override_: None,
            filter: None,
            exclude_filter: None,
            exclude_type: Vec::new(),
            header: HashMap::new(),
            payload: Vec::new(),
        }
    }
}

/// provider 健康检查配置。
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct HealthCheckConfig {
    pub enable: bool,
    pub url: Option<String>,
    /// 探测间隔秒。
    pub interval: u64,
    /// 单次探测超时毫秒（mihomo 语义；0 用默认 5000）。
    pub timeout: u64,
    pub lazy: bool,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            enable: false,
            url: None,
            interval: 300,
            timeout: 0,
            lazy: false,
        }
    }
}

/// provider 节点改写配置（override 段）。
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ProviderOverride {
    #[serde(alias = "additional-prefix")]
    pub additional_prefix: Option<String>,
    #[serde(alias = "additional-suffix")]
    pub additional_suffix: Option<String>,
    /// override-expr 表达式列表（作用于节点 YAML 后再反序列化）。
    #[serde(alias = "override-expr", default, deserialize_with = "de_string_or_vec")]
    pub override_expr: Vec<String>,
    /// 给 provider 全部节点设置前置代理（dialer-proxy）。
    #[serde(alias = "dialer-proxy")]
    pub dialer_proxy: Option<String>,
}

/// 规则类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleKind {
    Domain,
    DomainSuffix,
    DomainKeyword,
    DomainRegex,
    IpCidr,
    GeoIp,
    GeoSite,
    DstPort,
    /// 入站端口（IN-PORT）。
    InPort,
    /// 源端口（SRC-PORT）。
    SrcPort,
    SrcIpCidr,
    /// 网络类型（NETWORK,TCP/UDP）。
    Network,
    /// 进程名（PROCESS-NAME，连接元数据带 process 时才命中）。
    ProcessName,
    /// 进程路径（PROCESS-PATH）。
    ProcessPath,
    /// 进程名正则（PROCESS-NAME-REGEX，对 basename 匹配）。
    ProcessNameRegex,
    /// 进程路径正则（PROCESS-PATH-REGEX，对完整路径匹配）。
    ProcessPathRegex,
    /// 逻辑与：AND,((规则1),(规则2)),TARGET。
    And,
    /// 逻辑或：OR,((规则1),(规则2)),TARGET。
    Or,
    /// 逻辑非：NOT,((规则)),TARGET。
    Not,
    /// RULE-SET,<provider>,<target>。
    RuleSet,
    Match,
    /// 无法识别的规则类型（加载时跳过）。
    Unknown,
}

/// 单条路由规则，对应 Clash 的 `TYPE,PAYLOAD,TARGET[,no-resolve]` 字符串。
#[derive(Debug, Clone)]
pub struct Rule {
    pub kind: RuleKind,
    pub payload: String,
    pub target: String,
    /// 解析好的 IP-CIDR 网段（IpCidr 规则使用）。
    pub cidr: Option<Cidr>,
    /// 目标端口（DstPort 规则使用；单端口时与 ports 同步，兼容旧字段）。
    pub port: Option<u16>,
    /// 端口区间列表（DstPort/InPort/SrcPort 使用）：payload 支持
    /// 斜杠多端口 `443/3478/5349`、连字符区间 `8000-9000` 及两者混合。
    pub ports: Vec<(u16, u16)>,
    /// 源 IP 网段（SrcIpCidr 规则使用）。
    pub src_cidr: Option<Cidr>,
    /// 逻辑规则（AND/OR/NOT）的子规则。
    pub sub_rules: Vec<Rule>,
}

impl Rule {
    pub fn new(kind: RuleKind, payload: String, target: String) -> Self {
        let cidr = match kind {
            RuleKind::IpCidr => payload.parse::<Cidr>().ok(),
            _ => None,
        };
        let ports = match kind {
            RuleKind::DstPort | RuleKind::InPort | RuleKind::SrcPort => {
                parse_port_ranges(&payload)
            }
            _ => Vec::new(),
        };
        // 旧 port 字段兼容：仅单端口时填充，多端口/区间时为 None（以 ports 为准）。
        let port = match ports.as_slice() {
            [(lo, hi)] if lo == hi => Some(*lo),
            _ => None,
        };
        let sub_rules = match kind {
            RuleKind::And | RuleKind::Or | RuleKind::Not => parse_sub_rules(&payload),
            _ => Vec::new(),
        };
        let src_cidr = match kind {
            RuleKind::SrcIpCidr => payload.parse::<Cidr>().ok(),
            _ => None,
        };
        Self {
            kind,
            payload,
            target,
            cidr,
            port,
            ports,
            src_cidr,
            sub_rules,
        }
    }

    /// 端口是否命中本规则的端口区间（ports 为空时回退旧 port 字段，
    /// 兼容手工构造的 Rule）。
    pub fn port_matches(&self, port: u16) -> bool {
        if self.ports.is_empty() {
            return self.port == Some(port);
        }
        self.ports.iter().any(|(lo, hi)| *lo <= port && port <= *hi)
    }
}

/// 解析端口 payload 为区间列表：`443`、`443/3478/5349`、`8000-9000`、
/// `443/8000-9000` 均可。逗号在逻辑规则里已被切分，故只认斜杠与连字符。
/// 无法解析的片段跳过；区间写反（9000-8000）自动纠正。
fn parse_port_ranges(payload: &str) -> Vec<(u16, u16)> {
    payload
        .split('/')
        .filter_map(|part| {
            let part = part.trim();
            if part.is_empty() {
                return None;
            }
            match part.split_once('-') {
                Some((lo, hi)) => {
                    let lo: u16 = lo.trim().parse().ok()?;
                    let hi: u16 = hi.trim().parse().ok()?;
                    Some((lo.min(hi), lo.max(hi)))
                }
                None => {
                    let p: u16 = part.parse().ok()?;
                    Some((p, p))
                }
            }
        })
        .collect()
}

/// 按顶层逗号切分（括号内的逗号不切），供逻辑规则解析使用。
pub fn split_top_level(s: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut cur = String::new();
    for ch in s.chars() {
        match ch {
            '(' => {
                depth += 1;
                cur.push(ch);
            }
            ')' => {
                depth -= 1;
                cur.push(ch);
            }
            ',' if depth == 0 => {
                parts.push(cur.trim().to_string());
                cur = String::new();
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() || !parts.is_empty() {
        parts.push(cur.trim().to_string());
    }
    parts
}

/// 解析逻辑规则 payload：`((DOMAIN,x),(DST-PORT,443))` -> 子规则列表（可嵌套）。
fn parse_sub_rules(payload: &str) -> Vec<Rule> {
    let inner = payload
        .trim()
        .strip_prefix('(')
        .and_then(|p| p.strip_suffix(')'))
        .unwrap_or(payload);
    split_top_level(inner)
        .iter()
        .filter_map(|part| {
            let part = part
                .trim()
                .strip_prefix('(')
                .and_then(|p| p.strip_suffix(')'))
                .unwrap_or(part.trim());
            part.parse::<Rule>().ok()
        })
        .collect()
}

impl FromStr for Rule {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let parts = split_top_level(s);
        let kind_str = parts
            .first()
            .map(|p| p.to_ascii_uppercase())
            .unwrap_or_default();
        let second = parts.get(1).cloned().unwrap_or_default();
        let third = parts.get(2).cloned().unwrap_or_default();
        // 忽略 no-resolve 等附加标志。

        let kind = match kind_str.as_str() {
            "DOMAIN" => RuleKind::Domain,
            "DOMAIN-SUFFIX" => RuleKind::DomainSuffix,
            "DOMAIN-KEYWORD" => RuleKind::DomainKeyword,
            "DOMAIN-REGEX" => RuleKind::DomainRegex,
            "IP-CIDR" | "IP-CIDR6" => RuleKind::IpCidr,
            "GEOIP" => RuleKind::GeoIp,
            "GEOSITE" => RuleKind::GeoSite,
            "DST-PORT" => RuleKind::DstPort,
            "IN-PORT" => RuleKind::InPort,
            "SRC-PORT" => RuleKind::SrcPort,
            "SRC-IP-CIDR" => RuleKind::SrcIpCidr,
            "NETWORK" => RuleKind::Network,
            "PROCESS-NAME" => RuleKind::ProcessName,
            "PROCESS-PATH" => RuleKind::ProcessPath,
            "PROCESS-NAME-REGEX" => RuleKind::ProcessNameRegex,
            "PROCESS-PATH-REGEX" => RuleKind::ProcessPathRegex,
            "AND" => RuleKind::And,
            "OR" => RuleKind::Or,
            "NOT" => RuleKind::Not,
            "RULE-SET" => RuleKind::RuleSet,
            "MATCH" => RuleKind::Match,
            _ => {
                if !kind_str.is_empty() {
                    push_config_warning(format!("规则类型 {kind_str} 不支持，已跳过"));
                }
                RuleKind::Unknown
            }
        };

        // MATCH 规则为两字段（MATCH,TARGET）；其余为三字段（TYPE,PAYLOAD,TARGET）。
        let (payload, target) = if kind == RuleKind::Match {
            (String::new(), second)
        } else {
            let target = if third.is_empty() {
                "DIRECT".to_string()
            } else {
                third
            };
            (second, target)
        };

        Ok(Rule::new(kind, payload, target))
    }
}

impl<'de> Deserialize<'de> for Rule {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        s.parse::<Rule>().map_err(|_| serde::de::Error::custom("invalid rule"))
    }
}

/// 极简 CIDR 网段（支持 IPv4 与 IPv6）。
#[derive(Debug, Clone, Copy)]
pub struct Cidr {
    pub ip: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    pub fn contains(&self, other: IpAddr) -> bool {
        match (self.ip, other) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let bits = self.prefix.min(32);
                if bits == 0 {
                    return true;
                }
                let mask = if bits == 32 {
                    u32::MAX
                } else {
                    u32::MAX << (32 - bits)
                };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let bits = self.prefix.min(128);
                if bits == 0 {
                    return true;
                }
                let mask = if bits == 128 {
                    u128::MAX
                } else {
                    u128::MAX << (128 - bits)
                };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

impl FromStr for Cidr {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ip_str, prefix_str) = s
            .split_once('/')
            .ok_or_else(|| anyhow::anyhow!("missing '/' in cidr"))?;
        let ip: IpAddr = ip_str
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid ip: {ip_str}"))?;
        let prefix: u8 = prefix_str
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid prefix: {prefix_str}"))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            anyhow::bail!("prefix out of range: {prefix}");
        }
        Ok(Cidr { ip, prefix })
    }
}

/// 将域名解析为 IP 地址（优先 IPv4）。
pub async fn resolve_host(host: &str) -> anyhow::Result<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    // proxy-server-nameserver：节点域名优先经配置的上游（可带 #组名）解析。
    if let Some(ip) = Box::pin(crate::dns::resolve_via_proxy_ns(host)).await {
        return Ok(ip);
    }
    let addrs = tokio::net::lookup_host((host, 0))
        .await
        .map_err(|e| anyhow::anyhow!("resolve {host}: {e}"))?;
    let mut v4: Option<Ipv4Addr> = None;
    let mut v6: Option<Ipv6Addr> = None;
    for a in addrs {
        match a.ip() {
            IpAddr::V4(v) if v4.is_none() => v4 = Some(v),
            IpAddr::V6(v) if v6.is_none() => v6 = Some(v),
            _ => {}
        }
    }
    if let Some(v) = v4 {
        Ok(IpAddr::V4(v))
    } else if let Some(v) = v6 {
        Ok(IpAddr::V6(v))
    } else {
        anyhow::bail!("no address resolved for {host}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffer_ports_support_ranges_and_forms() {
        let text = r#"
sniffer:
  enable: true
  sniff:
    HTTP:
      ports: [80, "8080-8880"]
      override-destination: true
    TLS:
      ports: [9443]
    QUIC: [444]
    SSH: 22
"#;
        let cfg = Config::from_str(text).unwrap();
        assert!(cfg.sniffer.enable);
        assert_eq!(cfg.sniffer.protocol_for(80), Some("HTTP"));
        assert_eq!(cfg.sniffer.protocol_for(8080), Some("HTTP"));
        assert_eq!(cfg.sniffer.protocol_for(8880), Some("HTTP"));
        assert_eq!(cfg.sniffer.protocol_for(8881), None);
        assert_eq!(cfg.sniffer.protocol_for(8443), Some("HTTP"));
        assert_eq!(cfg.sniffer.protocol_for(9443), Some("TLS"));
        assert!(cfg.sniffer.sniff.get("QUIC").unwrap().contains(444));
        assert!(cfg.sniffer.sniff.get("SSH").unwrap().contains(22));
        assert!(!cfg.sniffer.sniff.get("SSH").unwrap().contains(23));
    }

    #[test]
    fn sniffer_handles_empty_and_string_ports() {
        let text = r#"
sniffer:
  enable: true
  sniff:
    TLS:
      ports: "443"
    HTTP: []
    QUIC:
"#;
        let cfg = Config::from_str(text).unwrap();
        assert_eq!(cfg.sniffer.protocol_for(443), Some("TLS"));
        assert!(cfg.sniffer.sniff.get("HTTP").unwrap().contains(80) == false);
        assert!(!cfg.sniffer.sniff.get("QUIC").unwrap().contains(443));
    }

    #[test]
    fn sniffer_protocol_priority_tls_over_http_quic_no_shadow() {
        // HTTP 范围含 8443 与 TLS 8443 重叠；QUIC 先写且覆盖 443/8443/8080。
        let text = r#"
sniffer:
  enable: true
  sniff:
    QUIC: [443, 8443, 8080]
    HTTP:
      ports: [80, "8080-8880"]
    TLS:
      ports: [443, 8443]
"#;
        let cfg = Config::from_str(text).unwrap();
        assert_eq!(cfg.sniffer.protocol_for(8443), Some("TLS"));
        assert_eq!(cfg.sniffer.protocol_for(443), Some("TLS"));
        assert_eq!(cfg.sniffer.protocol_for(8080), Some("HTTP"));
        assert_eq!(cfg.sniffer.protocol_for(80), Some("HTTP"));
        // 只有 QUIC 的端口不嗅探。
        let text = "sniffer:\n  enable: true\n  sniff:\n    QUIC: [443]\n";
        let cfg = Config::from_str(text).unwrap();
        assert_eq!(cfg.sniffer.protocol_for(443), None);
    }

    #[test]
    fn vless_reality_vision_parsed() {
        let text = r#"
proxies:
  - name: US-RN西雅图-联通
    type: vless
    server: 192.3.250.5
    port: 34619
    uuid: 2d30816d-c036-4786-a4f4-165a03c47b6b
    flow: xtls-rprx-vision
    tls: true
    reality-opts:
      public-key: O6VbeRov7gsEKNtkvj6RXKNXx08lGlVMXzjGsKJrXgE
      short-id: 7d3419a36740
    servername: www.nvidia.com
  - name: plain-vless
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 2d30816d-c036-4786-a4f4-165a03c47b6b
    tls: true
"#;
        let cfg = Config::from_str(text).unwrap();
        assert_eq!(cfg.proxies.len(), 2);
        match &cfg.proxies[0] {
            Proxy::Vless {
                name,
                flow,
                servername,
                reality_opts,
                ..
            } => {
                assert_eq!(name, "US-RN西雅图-联通");
                assert_eq!(flow.as_deref(), Some("xtls-rprx-vision"));
                assert_eq!(servername.as_deref(), Some("www.nvidia.com"));
                let ro = reality_opts.as_ref().expect("reality opts");
                assert_eq!(ro.public_key, "O6VbeRov7gsEKNtkvj6RXKNXx08lGlVMXzjGsKJrXgE");
                assert_eq!(ro.short_id.as_deref(), Some("7d3419a36740"));
            }
            other => panic!("expected Vless, got {other:?}"),
        }
        assert!(matches!(cfg.proxies[1], Proxy::Vless { .. }));
    }

    #[test]
    fn reality_null_short_id_and_vmess_ws_parsed() {
        let text = r#"
proxies:
  - { name: HK-三网优化, type: vless, server: 82.158.224.107, port: 65329,
      uuid: 2d30816d-c036-4786-a4f4-165a03c47b6b, flow: xtls-rprx-vision, tls: true,
      encryption: none, alterId: 0, cipher: auto, client-fingerprint: chrome, network: tcp,
      servername: www.nvidia.com,
      reality-opts: { public-key: uM4dwApkQ6auIDjSxo_gpUL9kmgqx24QqziclLBKYHM, "short-id": null } }
  - { name: 免流阿里成都, type: vmess, server: 47.108.163.9, port: 56003,
      uuid: 2d30816d-c036-4786-a4f4-165a03c47b6b, alterId: 0, cipher: auto, udp: true,
      network: ws, "ws-opts": { path: /d6BFSCmexz } }
  - { name: SS2022-multi, type: ss, server: 2403:18c0:5:8f:c81a:bbff:fed1:c138, port: 10690,
      cipher: 2022-blake3-aes-128-gcm, password: "ZjRiMWY4NmY1ZTIyNTc3Zg==:MmQzMDgxNmQtYzAzNi00Nw==" }
"#;
        let cfg = Config::from_str(text).unwrap();
        assert_eq!(cfg.proxies.len(), 3);
        match &cfg.proxies[0] {
            Proxy::Vless { reality_opts, .. } => {
                assert!(reality_opts.as_ref().unwrap().short_id.is_none());
            }
            other => panic!("expected Vless, got {other:?}"),
        }
        match &cfg.proxies[1] {
            Proxy::Vmess { network, ws_opts, .. } => {
                assert_eq!(network.as_deref(), Some("ws"));
                assert_eq!(ws_opts.as_ref().and_then(|o| o.path.as_deref()), Some("/d6BFSCmexz"));
            }
            other => panic!("expected Vmess, got {other:?}"),
        }
        assert!(matches!(cfg.proxies[2], Proxy::Shadowsocks { .. }));
    }

    #[test]
    fn group_include_all_and_pipe_exclude_type_parsed() {
        // 成员展开在 Core 侧做（需含 provider 节点），配置层只解析字段。
        let text = r#"
proxies:
  - { name: NodeA, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: p }
proxy-groups:
  - { name: 国外代理, type: select, "include-all": true, "exclude-type": "dns|direct", icon: "https://example.com/i.png", use: [sub1], filter: "Node", "exclude-filter": "B" }
proxy-providers:
  sub1:
    type: http
    url: https://example.com/sub.yaml
    interval: 3600
    proxy: 国外代理
    health-check: { enable: true, url: http://www.gstatic.com/generate_204, interval: 300 }
    override:
      additional-prefix: "[sub] "
      dialer-proxy: NodeA
      override-expr:
        - '.udp = true'
profile:
  store-selected: true
  store-fake-ip: true
hosts:
  example.com: 1.2.3.4
  multi.example.com: [5.6.7.8, 9.10.11.12]
tun:
  enable: true
  mtu: 9000
  device: dance0
  dns-hijack: [any:53]
  auto-route: true
  strict-route: true
tproxy-port: 7893
find-process-mode: strict
unified-delay: true
external-ui: ui
geo-auto-update: true
geox-url:
  geoip: https://example.com/geoip.dat
listeners:
  - { name: in1, type: socks, port: 7891 }
"#;
        let cfg = Config::from_str(text).unwrap();
        let g = &cfg.proxy_groups[0];
        assert!(g.include_all());
        assert!(g.include_all_proxies() && g.include_all_providers());
        assert_eq!(g.exclude_type(), ["dns", "direct"]);
        assert_eq!(g.icon(), Some("https://example.com/i.png"));
        assert_eq!(g.use_providers(), ["sub1"]);
        assert_eq!(g.filter(), Some("Node"));
        assert_eq!(g.exclude_filter(), Some("B"));
        let pp = cfg.proxy_providers.get("sub1").unwrap();
        assert_eq!(pp.kind, "http");
        assert_eq!(pp.interval, 3600);
        assert_eq!(pp.proxy.as_deref(), Some("国外代理"));
        assert!(pp.health_check.as_ref().unwrap().enable);
        let ov = pp.override_.as_ref().unwrap();
        assert_eq!(ov.additional_prefix.as_deref(), Some("[sub] "));
        assert_eq!(ov.dialer_proxy.as_deref(), Some("NodeA"));
        assert_eq!(ov.override_expr, [".udp = true"]);
        assert!(cfg.profile.store_selected && cfg.profile.store_fake_ip);
        assert_eq!(cfg.hosts.get("example.com").unwrap(), &vec!["1.2.3.4".to_string()]);
        assert_eq!(cfg.hosts.get("multi.example.com").unwrap().len(), 2);
        let tun = cfg.tun.as_ref().unwrap();
        assert_eq!(tun.mtu, Some(9000));
        assert_eq!(tun.device.as_deref(), Some("dance0"));
        assert_eq!(tun.dns_hijack, ["any:53"]);
        assert!(tun.auto_route && tun.strict_route);
        assert_eq!(cfg.tproxy_port, 7893);
        assert_eq!(cfg.find_process_mode.as_deref(), Some("strict"));
        assert!(cfg.unified_delay && cfg.geo_auto_update);
        assert_eq!(cfg.listeners.len(), 1);
    }

    #[test]
    fn cns_and_dialer_proxy_parsed() {
        let text = r#"
proxies:
  - { name: front, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: p }
  - name: cns1
    type: cns
    server: 5.6.7.8
    port: 443
    password: pw
    udp: true
    servername: front.example.com
    headers:
      Host: front.example.com
    dialer-proxy: front
"#;
        let cfg = Config::from_str(text).unwrap();
        match &cfg.proxies[1] {
            Proxy::Cns { key, flag, headers, servername, .. } => {
                assert_eq!(key, "Meng");
                assert_eq!(flag, "httpUDP");
                assert_eq!(headers.get("Host").map(|s| s.as_str()), Some("front.example.com"));
                assert_eq!(servername.as_deref(), Some("front.example.com"));
            }
            other => panic!("expected Cns, got {other:?}"),
        }
        assert_eq!(cfg.proxies[1].type_name(), "cns");
        assert_eq!(cfg.dialer_proxies.get("cns1").map(|s| s.as_str()), Some("front"));
    }

    #[test]
    fn http_proxy_numeric_header_parsed() {
        // 百度直连订阅里 X-T5-Auth 是未加引号的 YAML 数字，不能因此降级成 Unsupported。
        let yaml = r#"
proxies:
  - name: 保定联通①
    server: 110.242.70.68
    type: http
    port: 443
    headers:
      Host: 153.3.236.22:443
      X-T5-Auth: 683556433
    udp: false
"#;
        let cfg = Config::from_str(yaml).unwrap();
        match &cfg.proxies[0] {
            Proxy::Http { server, headers, .. } => {
                assert_eq!(server, "110.242.70.68");
                assert_eq!(headers.get("Host").map(|s| s.as_str()), Some("153.3.236.22:443"));
                assert_eq!(headers.get("X-T5-Auth").map(|s| s.as_str()), Some("683556433"));
            }
            other => panic!("expected Http, got {other:?}"),
        }
        assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);
    }

    #[test]
    fn collects_config_warnings() {
        let yaml = r#"
proxies:
  - {name: "好节点", type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: "p"}
  - {name: "未知节点", type: naive, server: 1.2.3.5, port: 443}
proxy-groups:
  - {name: "选点", type: select, proxies: ["好节点"]}
  - {name: "怪组", type: weird, proxies: ["好节点"]}
rules:
  - "DOMAIN-SUFFIX,example.com,好节点"
  - "URL-REGEX,^https://x,REJECT"
  - "MATCH,DIRECT"
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert!(cfg.warnings.iter().any(|w| w.contains("未知节点")), "{:?}", cfg.warnings);
        assert!(cfg.warnings.iter().any(|w| w.contains("怪组")), "{:?}", cfg.warnings);
        assert!(cfg.warnings.iter().any(|w| w.contains("URL-REGEX")), "{:?}", cfg.warnings);
    }

    #[test]
    fn parse_rules() {
        let r: Rule = "DOMAIN-SUFFIX,google.com,PROXY".parse().unwrap();
        assert_eq!(r.kind, RuleKind::DomainSuffix);
        assert_eq!(r.payload, "google.com");
        assert_eq!(r.target, "PROXY");

        let r: Rule = "GEOIP,CN,DIRECT".parse().unwrap();
        assert_eq!(r.kind, RuleKind::GeoIp);
        assert_eq!(r.payload, "CN");
        assert_eq!(r.target, "DIRECT");

        // MATCH 规则为两字段：MATCH,TARGET。
        let r: Rule = "MATCH,PROXY".parse().unwrap();
        assert_eq!(r.kind, RuleKind::Match);
        assert_eq!(r.target, "PROXY");

        // IP-CIDR 带 no-resolve 标志。
        let r: Rule = "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".parse().unwrap();
        assert_eq!(r.kind, RuleKind::IpCidr);
        assert_eq!(r.target, "DIRECT");
        assert!(r.cidr.is_some());
    }

    #[test]
    fn parse_rule_set_and_dns_outbound() {
        let text = r#"
proxies:
  - { name: DNS_Hijack, type: dns }
rules:
  - "DST-PORT,53,DNS_Hijack"
  - "RULE-SET,广告域名,广告出口"
  - "RULE-SET,cn_ip,国内直连,no-resolve"
  - "MATCH,漏网之鱼"
rule-providers:
  广告域名:
    type: http
    behavior: domain
    format: mrs
    path: ./rule_provider/ads.mrs
    url: https://example.com/ads.mrs
"#;
        let cfg = Config::from_str(text).unwrap();
        assert!(matches!(cfg.proxies[0], Proxy::Dns { .. }));
        assert_eq!(cfg.rules[1].kind, RuleKind::RuleSet);
        assert_eq!(cfg.rules[1].payload, "广告域名");
        assert_eq!(cfg.rules[1].target, "广告出口");
        assert_eq!(cfg.rules[2].kind, RuleKind::RuleSet);
        let provider = cfg.rule_providers.get("广告域名").unwrap();
        assert_eq!(provider.format, "mrs");
        assert_eq!(provider.behavior, "domain");
    }
}

#[cfg(test)]
mod host_compat_tests {
    use super::*;

    #[test]
    fn vmess_http_opts_accepts_strings_and_lists() {
        let text = r#"
proxies:
  - name: vm-http-str
    type: vmess
    server: 203.0.113.10
    port: 80
    uuid: 2d30816d-c036-4786-a4f4-165a03c47b6b
    network: http
    servername: front.example.com
    http-opts:
      path: /abc
      headers:
        Host: old.example.com
  - name: vm-http-partial
    type: vmess
    server: 203.0.113.11
    port: 80
    uuid: 2d30816d-c036-4786-a4f4-165a03c47b6b
    network: tcp
    http-opts:
      headers:
        host: [old2.example.com]
  - name: vm-ws-list-host
    type: vmess
    server: 203.0.113.12
    port: 443
    uuid: 2d30816d-c036-4786-a4f4-165a03c47b6b
    tls: true
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: [cdn.example.com]
"#;
        let cfg = Config::from_str(text).unwrap();
        assert_eq!(cfg.proxies.len(), 3);
        assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);
        match &cfg.proxies[0] {
            Proxy::Vmess { servername, network, http_opts, .. } => {
                assert_eq!(servername.as_deref(), Some("front.example.com"));
                assert_eq!(network.as_deref(), Some("http"));
                let h = http_opts.as_ref().unwrap();
                assert_eq!(h.path, vec!["/abc"]);
                assert_eq!(h.headers.get("Host").unwrap(), &vec!["old.example.com".to_string()]);
            }
            other => panic!("expected Vmess, got {other:?}"),
        }
        match &cfg.proxies[1] {
            Proxy::Vmess { http_opts, .. } => {
                let h = http_opts.as_ref().unwrap();
                assert!(h.path.is_empty());
                assert_eq!(h.headers.get("host").unwrap(), &vec!["old2.example.com".to_string()]);
            }
            other => panic!("expected Vmess, got {other:?}"),
        }
        match &cfg.proxies[2] {
            Proxy::Vmess { ws_opts, .. } => {
                assert_eq!(ws_opts.as_ref().unwrap().headers.get("Host").map(String::as_str), Some("cdn.example.com"));
            }
            other => panic!("expected Vmess, got {other:?}"),
        }
    }

    #[test]
    fn ss_plugin_opts_parse() {
        let yaml = r#"
proxies:
  - name: cf-ss
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: aes-128-gcm
    password: pw
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      host: example.com
      path: /ss
      tls: true
      mux: false
"#;
        let cfg: Config = serde_yaml::from_str(yaml).unwrap();
        match &cfg.proxies[0] {
            Proxy::Shadowsocks { plugin, plugin_opts, .. } => {
                assert_eq!(plugin.as_deref(), Some("v2ray-plugin"));
                let o = plugin_opts.as_ref().unwrap();
                assert_eq!(o.mode.as_deref(), Some("websocket"));
                assert_eq!(o.host.as_deref(), Some("example.com"));
                assert_eq!(o.path.as_deref(), Some("/ss"));
                assert!(o.tls && !o.mux);
            }
            other => panic!("expected Shadowsocks, got {other:?}"),
        }
    }
    #[test]
    fn anytls_shadowtls_xhttp_parse() {
        let yaml = r#"
proxies:
  - name: at
    type: anytls
    server: example.com
    port: 443
    password: pw1
    sni: sni.example.com
    skip-cert-verify: true
    udp: true
    alpn: [h2, http/1.1]
    idle-session-check-interval: 45
    idle-session-timeout: 90
    min-idle-session: 2
    disable-reuse: false
  - name: st
    type: shadowtls
    server: 1.2.3.4
    port: 443
    password: pw2
    version: 3
    sni: www.example.com
    strict-mode: true
    cipher: aes-128-gcm
    ss-password: pw3
  - name: ss-st
    type: ss
    server: 1.2.3.4
    port: 443
    cipher: 2022-blake3-aes-128-gcm
    password: abc=
    plugin: shadow-tls
    plugin-opts:
      host: www.example.com
      password: pw4
      version: 2
      alpn: [h2]
  - name: vl-xhttp
    type: vless
    server: example.com
    port: 443
    uuid: b831381d-6324-4d53-ad4f-8cda48b30811
    tls: true
    network: xhttp
    xhttp-opts:
      path: /api/
      host: cdn.example.com
      mode: packet-up
      headers:
        X-Test: "1"
      x-padding-bytes: "50-200"
      sc-max-each-post-bytes: 65536
      reuse-settings:
        max-concurrency: "16-32"
        max-connections: 4
  - name: tr-shadow
    type: trojan
    server: example.com
    port: 443
    password: pw5
    sni: www.example.com
    shadow-tls-opts:
      password: pw6
      version: 3
"#;
        let cfg: Config = serde_yaml::from_str(yaml).unwrap();
        assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);
        match &cfg.proxies[0] {
            Proxy::Anytls { password, sni, idle_session_check_interval, min_idle_session, .. } => {
                assert_eq!(password, "pw1");
                assert_eq!(sni.as_deref(), Some("sni.example.com"));
                assert_eq!(*idle_session_check_interval, Some(45));
                assert_eq!(*min_idle_session, Some(2));
            }
            other => panic!("expected Anytls, got {other:?}"),
        }
        match &cfg.proxies[1] {
            Proxy::Shadowtls { version, strict_mode, cipher, ss_password, .. } => {
                assert_eq!(*version, Some(3));
                assert!(*strict_mode);
                assert_eq!(cipher.as_deref(), Some("aes-128-gcm"));
                assert_eq!(ss_password.as_deref(), Some("pw3"));
            }
            other => panic!("expected Shadowtls, got {other:?}"),
        }
        match &cfg.proxies[2] {
            Proxy::Shadowsocks { plugin, plugin_opts, .. } => {
                assert_eq!(plugin.as_deref(), Some("shadow-tls"));
                let o = plugin_opts.as_ref().unwrap();
                assert_eq!(o.version, Some(2));
                assert_eq!(o.password.as_deref(), Some("pw4"));
                assert_eq!(o.alpn.as_deref(), Some(&["h2".to_string()][..]));
            }
            other => panic!("expected Shadowsocks, got {other:?}"),
        }
        match &cfg.proxies[3] {
            Proxy::Vless { network, xhttp_opts, .. } => {
                assert_eq!(network.as_deref(), Some("xhttp"));
                let o = xhttp_opts.as_ref().unwrap();
                assert_eq!(o.path.as_deref(), Some("/api/"));
                assert_eq!(o.mode.as_deref(), Some("packet-up"));
                assert_eq!(o.padding_range(), (50, 200));
                assert_eq!(o.sc_max_each_post_bytes, Some(65536));
                let reuse = o.reuse_settings.as_ref().unwrap();
                assert_eq!(reuse.max_concurrency(), 16);
                assert_eq!(reuse.max_connections(), 4);
            }
            other => panic!("expected Vless, got {other:?}"),
        }
        match &cfg.proxies[4] {
            Proxy::Trojan { shadow_tls_opts, .. } => {
                let o = shadow_tls_opts.as_ref().unwrap();
                assert!(o.enabled());
                assert_eq!(o.version, Some(3));
            }
            other => panic!("expected Trojan, got {other:?}"),
        }
        assert_eq!(cfg.proxies[0].type_name(), "anytls");
        assert_eq!(cfg.proxies[1].type_name(), "shadowtls");
    }

    #[test]
    fn mieru_snell_ssh_hysteria_parse() {
        let text = r#"
proxies:
  - name: mieru-node
    type: mieru
    server: example.com
    port-range: 8000-9000
    transport: UDP
    udp: true
    username: user1
    password: pass1
    multiplexing: MULTIPLEXING_HIGH
    handshake-mode: HANDSHAKE_NO_WAIT
    traffic-pattern: "CAE="
  - name: snell-node
    type: snell
    server: example.com
    port: 8388
    psk: secret
    version: 5
    reuse: true
    udp: true
    obfs-opts:
      mode: tls
      host: bing.com
  - name: ssh-node
    type: ssh
    server: example.com
    username: root
    private-key: /tmp/id_ed25519
    private-key-passphrase: phrase
    host-key: "SHA256:abc"
    host-key-algorithms: [ssh-ed25519, rsa-sha2-512]
  - name: hy-node
    type: hysteria
    server: example.com
    ports: 443,8443-8445
    hop-interval: 15
    protocol: wechat-video
    up: 100 Mbps
    down-speed: 200
    auth-str: hello
    obfs: obfspw
    sni: example.com
    alpn: [hysteria]
    skip-cert-verify: true
    recv-window: 33554432
    recv-window-conn: 8388608
    fast-open: true
"#;
        let cfg = Config::from_str(text).unwrap();
        assert_eq!(cfg.proxies.len(), 4);
        match &cfg.proxies[0] {
            Proxy::Mieru {
                port,
                port_range,
                transport,
                multiplexing,
                handshake_mode,
                traffic_pattern,
                ..
            } => {
                assert_eq!(*port, None);
                assert_eq!(port_range.as_deref(), Some("8000-9000"));
                assert_eq!(transport.as_deref(), Some("UDP"));
                assert_eq!(multiplexing.as_deref(), Some("MULTIPLEXING_HIGH"));
                assert_eq!(handshake_mode.as_deref(), Some("HANDSHAKE_NO_WAIT"));
                assert_eq!(traffic_pattern.as_deref(), Some("CAE="));
            }
            other => panic!("expected Mieru, got {other:?}"),
        }
        match &cfg.proxies[1] {
            Proxy::Snell {
                version,
                reuse,
                obfs_opts,
                ..
            } => {
                assert_eq!(*version, Some(5));
                assert!(*reuse);
                let o = obfs_opts.as_ref().unwrap();
                assert_eq!(o.mode.as_deref(), Some("tls"));
                assert_eq!(o.host.as_deref(), Some("bing.com"));
            }
            other => panic!("expected Snell, got {other:?}"),
        }
        match &cfg.proxies[2] {
            Proxy::Ssh {
                port,
                private_key,
                host_key,
                host_key_algorithms,
                ..
            } => {
                assert_eq!(*port, 22);
                assert_eq!(private_key.as_deref(), Some("/tmp/id_ed25519"));
                assert_eq!(host_key, &vec!["SHA256:abc".to_string()]);
                assert_eq!(host_key_algorithms.len(), 2);
            }
            other => panic!("expected Ssh, got {other:?}"),
        }
        match &cfg.proxies[3] {
            Proxy::Hysteria {
                ports,
                hop_interval,
                protocol,
                down_speed,
                auth_str,
                recv_window,
                fast_open,
                ..
            } => {
                assert_eq!(ports.as_deref(), Some("443,8443-8445"));
                assert_eq!(*hop_interval, Some(15));
                assert_eq!(protocol.as_deref(), Some("wechat-video"));
                assert_eq!(*down_speed, Some(200));
                assert_eq!(auth_str.as_deref(), Some("hello"));
                assert_eq!(*recv_window, Some(33554432));
                assert!(*fast_open);
            }
            other => panic!("expected Hysteria, got {other:?}"),
        }
        assert_eq!(cfg.proxies[0].type_name(), "mieru");
        assert_eq!(cfg.proxies[1].type_name(), "snell");
        assert_eq!(cfg.proxies[2].type_name(), "ssh");
        assert_eq!(cfg.proxies[3].type_name(), "hysteria");
    }
    #[test]
    fn transport_opts_parse_h2_grpc_httpupgrade() {
        let yaml = r#"
proxies:
  - name: vl-h2
    type: vless
    server: 1.2.3.4
    port: 443
    uuid: 2d30816d-c036-4786-a4f4-165a03c47b6b
    tls: true
    network: h2
    h2-opts:
      host: [front.example.com, backup.example.com]
      path: /h2
  - name: vm-grpc
    type: vmess
    server: 1.2.3.4
    port: 443
    uuid: 2d30816d-c036-4786-a4f4-165a03c47b6b
    tls: true
    network: grpc
    grpc-opts:
      grpc-service-name: mysvc
      ping-interval: 15
      max-connections: 2
      min-streams: 1
      max-streams: 4
  - name: tr-upgrade
    type: trojan
    server: 1.2.3.4
    port: 443
    password: secret
    network: httpupgrade
    http-upgrade-opts:
      host: front.example.com
      path: /up
      headers:
        X-Test: "1"
  - name: wg1
    type: wireguard
    server: 1.2.3.4
    port: 51820
    ip: 172.16.0.2/32
    ipv6: fd00::2/128
    private-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    persistent-keepalive: 25
    peers:
      - server: 5.6.7.8
        port: 51821
        public-key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        allowed-ips: ["0.0.0.0/0", "::/0"]
  - name: tuic1
    type: tuic
    server: 1.2.3.4
    port: 443
    token: tok
    udp-relay-mode: quic
    congestion-controller: bbr
    max-udp-relay-packet-size: 1400
    heartbeat-interval: 5000
"#;
        let cfg = Config::from_str(yaml).unwrap();
        assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);
        match &cfg.proxies[0] {
            Proxy::Vless { h2_opts, .. } => {
                let o = h2_opts.as_ref().unwrap();
                assert_eq!(o.host, vec!["front.example.com", "backup.example.com"]);
                assert_eq!(o.path.as_deref(), Some("/h2"));
            }
            other => panic!("expected Vless, got {other:?}"),
        }
        match &cfg.proxies[1] {
            Proxy::Vmess { grpc_opts, .. } => {
                let o = grpc_opts.as_ref().unwrap();
                assert_eq!(o.service_name(), "mysvc");
                assert_eq!(o.path(), "/mysvc/Tun");
                assert_eq!(o.ping_interval, Some(15));
                assert_eq!(o.max_connections, Some(2));
            }
            other => panic!("expected Vmess, got {other:?}"),
        }
        match &cfg.proxies[2] {
            Proxy::Trojan { http_upgrade_opts, .. } => {
                let o = http_upgrade_opts.as_ref().unwrap();
                assert_eq!(o.host.as_deref(), Some("front.example.com"));
                assert_eq!(o.path.as_deref(), Some("/up"));
                assert_eq!(o.headers.get("X-Test").map(String::as_str), Some("1"));
            }
            other => panic!("expected Trojan, got {other:?}"),
        }
        match &cfg.proxies[3] {
            Proxy::Wireguard { ipv6, persistent_keepalive, peers, .. } => {
                assert_eq!(ipv6.as_deref(), Some("fd00::2/128"));
                assert_eq!(*persistent_keepalive, Some(25));
                assert_eq!(peers.len(), 1);
                assert_eq!(peers[0].server.as_deref(), Some("5.6.7.8"));
                assert_eq!(peers[0].allowed_ips.len(), 2);
            }
            other => panic!("expected Wireguard, got {other:?}"),
        }
        match &cfg.proxies[4] {
            Proxy::Tuic { udp_relay_mode, congestion_control, max_udp_relay_packet_size, heartbeat_interval, .. } => {
                assert_eq!(udp_relay_mode.as_deref(), Some("quic"));
                assert_eq!(congestion_control.as_deref(), Some("bbr"));
                assert_eq!(*max_udp_relay_packet_size, Some(1400));
                assert_eq!(*heartbeat_interval, Some(5000));
            }
            other => panic!("expected Tuic, got {other:?}"),
        }
    }

}
