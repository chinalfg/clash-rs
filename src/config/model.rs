//! Clash 配置数据模型。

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
    /// 是否允许局域网访问。
    #[serde(alias = "allow-lan")]
    pub allow_lan: bool,
    /// 运行模式（rule / global / direct），第一版按 rule 处理。
    pub mode: String,
    /// 出站代理节点。
    pub proxies: Vec<Proxy>,
    /// 代理组。
    #[serde(alias = "proxy-groups")]
    pub proxy_groups: Vec<ProxyGroup>,
    /// 路由规则。
    pub rules: Vec<Rule>,
    /// 内置 DNS 配置。
    #[serde(default)]
    pub dns: crate::dns::DnsConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mixed_port: 7890,
            allow_lan: false,
            mode: "rule".to_string(),
            proxies: Vec::new(),
            proxy_groups: Vec::new(),
            rules: Vec::new(),
            dns: Default::default(),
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
        let cfg: Config = serde_yaml::from_str(text)?;
        Ok(cfg)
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
    /// HTTP 上游代理。
    #[serde(rename = "http")]
    Http {
        name: String,
        server: String,
        port: u16,
        #[serde(default)]
        username: Option<String>,
        #[serde(default)]
        password: Option<String>,
    },
    /// VMess（AEAD）。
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
    },
    /// VLESS（无 flow，可叠加 TLS）。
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
}

fn default_vmess_security() -> String {
    "auto".to_string()
}

impl Proxy {
    pub fn name(&self) -> &str {
        match self {
            Proxy::Direct { name }
            | Proxy::Shadowsocks { name, .. }
            | Proxy::Socks5 { name, .. }
            | Proxy::Http { name, .. }
            | Proxy::Vmess { name, .. }
            | Proxy::Vless { name, .. }
            | Proxy::Trojan { name, .. } => name,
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
    /// 主备切换。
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
            | ProxyGroup::Fallback { name, .. } => name,
        }
    }

    pub fn members(&self) -> &[String] {
        match self {
            ProxyGroup::Select { proxies, .. }
            | ProxyGroup::UrlTest { proxies, .. }
            | ProxyGroup::Fallback { proxies, .. } => proxies,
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
    SrcIpCidr,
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
}

impl Rule {
    pub fn new(kind: RuleKind, payload: String, target: String) -> Self {
        let cidr = match kind {
            RuleKind::IpCidr => payload.parse::<Cidr>().ok(),
            _ => None,
        };
        let port = match kind {
            RuleKind::DstPort => payload.parse::<u16>().ok(),
            _ => None,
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
        }
    }
}

impl FromStr for Rule {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let mut parts = s.split(',').map(str::trim);
        let kind_str = parts.next().unwrap_or("").to_ascii_uppercase();
        let second = parts.next().unwrap_or("").to_string();
        let third = parts.next().unwrap_or("").to_string();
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
            "SRC-IP-CIDR" => RuleKind::SrcIpCidr,
            "MATCH" => RuleKind::Match,
            _ => RuleKind::Unknown,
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
}
