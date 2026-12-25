//! Clash 配置数据模型。

use std::collections::{HashMap, HashSet};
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
    /// 配置解析期间收集的可读警告（不支持的节点/组/规则），不参与反序列化。
    #[serde(skip)]
    pub warnings: Vec<String>,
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
        for (proto, ports) in &self.sniff {
            if ports.contains(port) {
                return match proto.to_ascii_uppercase().as_str() {
                    "TLS" => Some("TLS"),
                    "HTTP" => Some("HTTP"),
                    _ => None,
                };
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
            dns: Default::default(),
            external_controller: None,
            secret: None,
            tun: None,
            sniffer: SnifferConfig::default(),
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
        let mut value: serde_yaml::Value = serde_yaml::from_str(text)?;
        expand_include_all(&mut value);
        let mut cfg: Config = serde_yaml::from_value(value)?;
        cfg.warnings = CONFIG_WARNINGS.with(|w| w.borrow().clone());
        Ok(cfg)
    }
}

/// 展开 mihomo 代理组的 `include-all` / `exclude-type` 写法。
fn expand_include_all(value: &mut serde_yaml::Value) {
    let Some(doc) = value.as_mapping_mut() else {
        return;
    };
    let Some(proxies) = doc
        .get("proxies")
        .and_then(|p| p.as_sequence())
        .cloned()
    else {
        return;
    };
    let mut types = HashMap::new();
    for p in proxies {
        if let Some(m) = p.as_mapping() {
            if let (Some(name), Some(kind)) = (
                m.get("name").and_then(|n| n.as_str()),
                m.get("type").and_then(|t| t.as_str()),
            ) {
                types.insert(name.to_string(), kind.to_string());
            }
        }
    }
    let Some(groups) = doc
        .get_mut("proxy-groups")
        .and_then(|g| g.as_sequence_mut())
    else {
        return;
    };
    for group in groups {
        let Some(m) = group.as_mapping_mut() else {
            continue;
        };
        if !m
            .get("include-all")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            continue;
        }
        let exclude: Vec<String> = m
            .get("exclude-type")
            .and_then(|v| v.as_sequence())
            .map(|seq| {
                seq.iter()
                    .filter_map(|x| x.as_str().map(str::to_ascii_lowercase))
                    .collect()
            })
            .unwrap_or_default();
        let mut members = m
            .get("proxies")
            .and_then(|v| v.as_sequence())
            .cloned()
            .unwrap_or_default();
        let mut seen: HashSet<String> = members
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect();
        for (name, kind) in &types {
            if exclude.iter().any(|e| e == kind) || seen.contains(name) {
                continue;
            }
            seen.insert(name.clone());
            members.push(serde_yaml::Value::String(name.clone()));
        }
        m.insert("proxies".into(), serde_yaml::Value::Sequence(members));
    }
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
        #[serde(default)]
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
        /// 传输方式（tcp / ws / grpc）。
        #[serde(default)]
        network: Option<String>,
        #[serde(alias = "ws-opts", default)]
        ws_opts: Option<WsOpts>,
    },
    /// Trojan（必须 TLS）。
    #[serde(rename = "trojan")]
    Trojan {
        name: String,
        server: String,
        port: u16,
        password: String,
        #[serde(default)]
        sni: Option<String>,
        #[serde(alias = "skip-cert-verify", default)]
        skip_cert_verify: bool,
        #[serde(default)]
        udp: bool,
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
        #[serde(alias = "congestion-control", default)]
        congestion_control: Option<String>,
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
    },
    /// 暂不支持的协议类型：保留名称以便界面展示，选中时给出明确错误。
    Unsupported { name: String, kind: String },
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
            | Proxy::Wireguard { server, port, .. } => Some((server.clone(), *port)),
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
            | Proxy::Unsupported { name, .. } => name,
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
    },
    /// 自动测速选择最快节点。
    #[serde(rename = "url-test", alias = "urltest")]
    UrlTest {
        name: String,
        #[serde(default)]
        proxies: Vec<String>,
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
    SrcIpCidr,
    /// 进程名（PROCESS-NAME，连接元数据带 process 时才命中）。
    ProcessName,
    /// 进程路径（PROCESS-PATH）。
    ProcessPath,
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
    /// 目标端口（DstPort 规则使用）。
    pub port: Option<u16>,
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
        let port = match kind {
            RuleKind::DstPort | RuleKind::InPort => payload.parse::<u16>().ok(),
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
            src_cidr,
            sub_rules,
        }
    }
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
            "SRC-IP-CIDR" => RuleKind::SrcIpCidr,
            "PROCESS-NAME" => RuleKind::ProcessName,
            "PROCESS-PATH" => RuleKind::ProcessPath,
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
    fn include_all_expands_proxies() {
        let text = r#"
proxies:
  - { name: NodeA, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: NodeB, type: vmess, server: 1.2.3.4, port: 443, uuid: 2d30816d-c036-4786-a4f4-165a03c47b6b }
  - { name: DNS_Hijack, type: dns }
proxy-groups:
  - { name: 国外代理, type: select, "include-all": true, "exclude-type": [dns] }
"#;
        let cfg = Config::from_str(text).unwrap();
        match &cfg.proxy_groups[0] {
            ProxyGroup::Select { proxies, .. } => {
                assert!(proxies.contains(&"NodeA".to_string()));
                assert!(proxies.contains(&"NodeB".to_string()));
                assert!(!proxies.contains(&"DNS_Hijack".to_string()));
            }
            other => panic!("expected Select, got {other:?}"),
        }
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
}
