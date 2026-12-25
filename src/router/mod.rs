//! 规则路由引擎。

pub mod geoip;
pub mod geosite;
pub mod rule_provider;

use std::net::IpAddr;
use std::sync::Arc;

use regex::Regex;

use crate::config::{resolve_host, Rule, RuleKind};

/// 一次路由决策的上下文。
#[derive(Debug, Clone)]
pub struct RouteContext<'a> {
    pub host: &'a str,
    pub port: u16,
    pub src_ip: Option<IpAddr>,
    /// 入站端口（IN-PORT 规则使用；TUN 等无入站端口时为 None）。
    pub in_port: Option<u16>,
    /// 发起连接的进程名/路径（PROCESS-NAME/PATH 使用；拿不到时为 None，不命中）。
    pub process: Option<&'a str>,
    /// 网络类型（NETWORK 规则使用）："tcp" / "udp"，默认 "tcp"。
    pub network: &'static str,
    /// 源端口（SRC-PORT 规则使用；拿不到时为 None，不命中）。
    pub src_port: Option<u16>,
}

impl Default for RouteContext<'_> {
    fn default() -> Self {
        Self {
            host: "",
            port: 0,
            src_ip: None,
            in_port: None,
            process: None,
            network: "tcp",
            src_port: None,
        }
    }
}

impl<'a> RouteContext<'a> {
    pub fn new(host: &'a str, port: u16) -> Self {
        Self {
            host,
            port,
            ..Default::default()
        }
    }

    /// 设置网络类型（"tcp" / "udp"，匹配时大小写不敏感）。
    pub fn with_network(mut self, network: &'static str) -> Self {
        self.network = network;
        self
    }

    /// 设置源端口（SRC-PORT 规则使用）。
    pub fn with_src_port(mut self, src_port: Option<u16>) -> Self {
        self.src_port = src_port;
        self
    }
}

/// 一次路由命中的规则信息（连接列表展示用）。
#[derive(Debug, Clone)]
pub struct RuleHit {
    pub kind: &'static str,
    pub payload: String,
    pub target: String,
}

/// 规则类型的 mihomo 风格名称。
pub fn rule_kind_str(kind: RuleKind) -> &'static str {
    match kind {
        RuleKind::Domain => "Domain",
        RuleKind::DomainSuffix => "DomainSuffix",
        RuleKind::DomainKeyword => "DomainKeyword",
        RuleKind::DomainRegex => "DomainRegex",
        RuleKind::IpCidr => "IPCIDR",
        RuleKind::GeoIp => "GeoIP",
        RuleKind::GeoSite => "GeoSite",
        RuleKind::DstPort => "DstPort",
        RuleKind::InPort => "InPort",
        RuleKind::SrcPort => "SrcPort",
        RuleKind::SrcIpCidr => "SrcIPCIDR",
        RuleKind::Network => "Network",
        RuleKind::ProcessName => "ProcessName",
        RuleKind::ProcessPath => "ProcessPath",
        RuleKind::ProcessNameRegex => "ProcessNameRegex",
        RuleKind::ProcessPathRegex => "ProcessPathRegex",
        RuleKind::And => "AND",
        RuleKind::Or => "OR",
        RuleKind::Not => "NOT",
        RuleKind::RuleSet => "RuleSet",
        RuleKind::Match => "Match",
        RuleKind::Unknown => "Unknown",
    }
}

pub struct Router {
    rules: Vec<Rule>,
    /// 未命中任何规则时的兜底目标（默认 DIRECT）。
    default_target: String,
    /// RULE-SET 规则集仓库。
    providers: Arc<rule_provider::RuleProviderStore>,
}

impl Router {
    pub fn new(rules: Vec<Rule>) -> Self {
        Self::with_providers(rules, Arc::new(rule_provider::RuleProviderStore::new()))
    }

    pub fn with_providers(
        rules: Vec<Rule>,
        providers: Arc<rule_provider::RuleProviderStore>,
    ) -> Self {
        let default_target = rules
            .last()
            .filter(|r| r.kind == RuleKind::Match)
            .map(|r| r.target.clone())
            .unwrap_or_else(|| "DIRECT".to_string());
        Self {
            rules,
            default_target,
            providers,
        }
    }

    pub fn providers(&self) -> &Arc<rule_provider::RuleProviderStore> {
        &self.providers
    }

    /// 返回全部规则（供 external-controller 的 /rules 使用）。
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// 返回命中的出站/组名（"REJECT" 表示拒绝连接）。
    pub async fn route(&self, ctx: &RouteContext<'_>) -> String {
        self.route_with_rule(ctx).await.target
    }

    /// 返回命中的规则与目标（供活跃连接的 rule / rulePayload 展示）。
    pub async fn route_with_rule(&self, ctx: &RouteContext<'_>) -> RuleHit {
        let host_lower = ctx.host.to_ascii_lowercase();
        for rule in &self.rules {
            if rule_matches(rule, &host_lower, ctx, &self.providers).await {
                // PASS 语义（mihomo）：命中但跳过，继续匹配后续规则。
                if rule.target.eq_ignore_ascii_case("PASS") {
                    continue;
                }
                return RuleHit {
                    kind: rule_kind_str(rule.kind),
                    payload: rule.payload.clone(),
                    target: rule.target.clone(),
                };
            }
        }
        RuleHit {
            kind: "Match",
            payload: String::new(),
            // MATCH,PASS 兜底时 PASS 不是出站目标，回退 DIRECT。
            target: if self.default_target.eq_ignore_ascii_case("PASS") {
                "DIRECT".to_string()
            } else {
                self.default_target.clone()
            },
        }
    }
}

fn rule_matches<'a>(
    rule: &'a Rule,
    host: &'a str,
    ctx: &'a RouteContext<'a>,
    providers: &'a Arc<rule_provider::RuleProviderStore>,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
    Box::pin(rule_matches_inner(rule, host, ctx, providers))
}

async fn rule_matches_inner(
    rule: &Rule,
    host: &str,
    ctx: &RouteContext<'_>,
    providers: &Arc<rule_provider::RuleProviderStore>,
) -> bool {
    match rule.kind {
        RuleKind::Domain => host == rule.payload.to_ascii_lowercase(),
        RuleKind::DomainSuffix => {
            let p = rule.payload.to_ascii_lowercase();
            host == p || host.ends_with(&format!(".{p}"))
        }
        RuleKind::DomainKeyword => host.contains(&rule.payload.to_ascii_lowercase()),
        RuleKind::DomainRegex => Regex::new(&rule.payload)
            .map(|re| re.is_match(host))
            .unwrap_or(false),
        RuleKind::IpCidr => {
            if let Some(cidr) = &rule.cidr {
                match resolve_host(host).await {
                    Ok(ip) => cidr.contains(ip),
                    Err(_) => false,
                }
            } else {
                false
            }
        }
        RuleKind::GeoIp => match resolve_host(host).await {
            Ok(ip) => {
                let code = geoip::country(ip);
                tracing::debug!("geoip {host} -> {ip}, country={code:?}");
                let want = rule.payload.trim();
                let (want, negate) = match want.strip_prefix('!') {
                    Some(rest) => (rest, true),
                    None => (want, false),
                };
                let hit = code
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(want));
                if negate { !hit } else { hit }
            }
            Err(e) => {
                tracing::debug!("geoip resolve {host} failed: {e}");
                false
            }
        },
        RuleKind::GeoSite => geosite::matches(&rule.payload, host),
        RuleKind::DstPort => rule.port_matches(ctx.port),
        RuleKind::InPort => ctx.in_port.is_some_and(|p| rule.port_matches(p)),
        RuleKind::SrcPort => ctx.src_port.is_some_and(|p| rule.port_matches(p)),
        RuleKind::Network => rule.payload.trim().eq_ignore_ascii_case(ctx.network),
        RuleKind::ProcessName => match ctx.process {
            Some(proc) => {
                let base = proc.rsplit(['/', '\\']).next().unwrap_or(proc);
                base.eq_ignore_ascii_case(&rule.payload)
            }
            None => false,
        },
        RuleKind::ProcessPath => match ctx.process {
            Some(proc) => proc.eq_ignore_ascii_case(&rule.payload),
            None => false,
        },
        RuleKind::ProcessNameRegex => match ctx.process {
            Some(proc) => {
                let base = proc.rsplit(['/', '\\']).next().unwrap_or(proc);
                Regex::new(&rule.payload)
                    .map(|re| re.is_match(base))
                    .unwrap_or(false)
            }
            None => false,
        },
        RuleKind::ProcessPathRegex => match ctx.process {
            Some(proc) => Regex::new(&rule.payload)
                .map(|re| re.is_match(proc))
                .unwrap_or(false),
            None => false,
        },
        RuleKind::And => {
            if rule.sub_rules.is_empty() {
                return false;
            }
            for sub in &rule.sub_rules {
                if !rule_matches(sub, host, ctx, providers).await {
                    return false;
                }
            }
            true
        }
        RuleKind::Or => {
            for sub in &rule.sub_rules {
                if rule_matches(sub, host, ctx, providers).await {
                    return true;
                }
            }
            false
        }
        RuleKind::Not => match rule.sub_rules.first() {
            Some(sub) => !rule_matches(sub, host, ctx, providers).await,
            None => false,
        },
        RuleKind::SrcIpCidr => match (ctx.src_ip, &rule.src_cidr) {
            (Some(ip), Some(cidr)) => cidr.contains(ip),
            _ => false,
        },
        RuleKind::RuleSet => providers.matches(&rule.payload, ctx, host).await,
        RuleKind::Match => true,
        RuleKind::Unknown => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn logic_and_process_rules() {
        let rules: Vec<Rule> = vec![
            "AND,((DOMAIN-SUFFIX,example.com),(DST-PORT,443)),PROXY".parse().unwrap(),
            "OR,((DOMAIN,a.com),(DOMAIN,b.com)),PROXY".parse().unwrap(),
            "NOT,((DOMAIN-SUFFIX,cn)),PROXY".parse().unwrap(),
            "PROCESS-NAME,chrome.exe,PROXY".parse().unwrap(),
            "IN-PORT,7890,PROXY".parse().unwrap(),
            "MATCH,DIRECT".parse().unwrap(),
        ];
        assert_eq!(rules[0].kind, RuleKind::And);
        assert_eq!(rules[0].sub_rules.len(), 2);
        let router = Router::new(rules);

        let mut ctx = RouteContext::new("www.example.com", 443);
        assert_eq!(router.route(&ctx).await, "PROXY");
        ctx.port = 80;
        // AND 不命中、OR 不命中、NOT 命中（非 cn 后缀）。
        assert_eq!(router.route(&ctx).await, "PROXY");

        let ctx = RouteContext::new("x.cn", 443);
        assert_eq!(router.route(&ctx).await, "DIRECT");

        let mut ctx = RouteContext::new("x.cn", 80);
        ctx.process = Some("/usr/bin/chrome.exe");
        assert_eq!(router.route(&ctx).await, "PROXY");

        let mut ctx = RouteContext::new("x.cn", 80);
        ctx.in_port = Some(7890);
        assert_eq!(router.route(&ctx).await, "PROXY");
        ctx.in_port = Some(1080);
        assert_eq!(router.route(&ctx).await, "DIRECT");
    }

    #[tokio::test]
    async fn network_rule_tcp_udp() {
        let router = Router::new(vec![
            "NETWORK,UDP,PROXY".parse().unwrap(),
            "NETWORK,tcp,DIRECT".parse().unwrap(),
            "MATCH,REJECT".parse().unwrap(),
        ]);
        // 默认 tcp。
        let ctx = RouteContext::new("example.com", 443);
        assert_eq!(ctx.network, "tcp");
        assert_eq!(router.route(&ctx).await, "DIRECT");
        let ctx = RouteContext::new("example.com", 443).with_network("udp");
        assert_eq!(router.route(&ctx).await, "PROXY");
        // ctx.network 大小写不敏感。
        let ctx = RouteContext::new("example.com", 443).with_network("UDP");
        assert_eq!(router.route(&ctx).await, "PROXY");
    }

    #[tokio::test]
    async fn and_network_multi_dst_port() {
        let rule: Rule = "AND,((NETWORK,UDP),(DST-PORT,443/3478)),PROXY"
            .parse()
            .unwrap();
        assert_eq!(rule.sub_rules.len(), 2);
        assert_eq!(rule.sub_rules[1].ports, vec![(443, 443), (3478, 3478)]);
        let router = Router::new(vec![rule, "MATCH,DIRECT".parse().unwrap()]);

        let ctx = RouteContext::new("example.com", 3478).with_network("udp");
        assert_eq!(router.route(&ctx).await, "PROXY");
        let ctx = RouteContext::new("example.com", 443).with_network("udp");
        assert_eq!(router.route(&ctx).await, "PROXY");
        // UDP 但端口不在列表。
        let ctx = RouteContext::new("example.com", 53).with_network("udp");
        assert_eq!(router.route(&ctx).await, "DIRECT");
        // 端口命中但 TCP。
        let ctx = RouteContext::new("example.com", 443);
        assert_eq!(router.route(&ctx).await, "DIRECT");
    }

    #[tokio::test]
    async fn pass_skips_to_next_rule() {
        let router = Router::new(vec![
            "DOMAIN,pass.example.com,PASS".parse().unwrap(),
            "DOMAIN-SUFFIX,example.com,PROXY".parse().unwrap(),
            "MATCH,DIRECT".parse().unwrap(),
        ]);
        let ctx = RouteContext::new("pass.example.com", 443);
        assert_eq!(router.route(&ctx).await, "PROXY");
        let ctx = RouteContext::new("www.example.com", 443);
        assert_eq!(router.route(&ctx).await, "PROXY");

        // PASS 后只剩 MATCH：落到 MATCH；target 小写 pass 同样跳过。
        let router = Router::new(vec![
            "DOMAIN-SUFFIX,example.com,pass".parse().unwrap(),
            "MATCH,DIRECT".parse().unwrap(),
        ]);
        let ctx = RouteContext::new("www.example.com", 443);
        assert_eq!(router.route(&ctx).await, "DIRECT");
    }

    #[tokio::test]
    async fn process_name_regex_rule() {
        let router = Router::new(vec![
            r"PROCESS-NAME-REGEX,^chrome.*\.exe$,PROXY".parse().unwrap(),
            r"PROCESS-PATH-REGEX,^/opt/.*$,PROXY2".parse().unwrap(),
            "MATCH,DIRECT".parse().unwrap(),
        ]);
        // 无进程信息不命中。
        let ctx = RouteContext::new("example.com", 443);
        assert_eq!(router.route(&ctx).await, "DIRECT");
        // basename 命中。
        let mut ctx = RouteContext::new("example.com", 443);
        ctx.process = Some("/usr/bin/chrome.exe");
        assert_eq!(router.route(&ctx).await, "PROXY");
        // basename 不命中、路径正则命中。
        let mut ctx = RouteContext::new("example.com", 443);
        ctx.process = Some("/opt/firefox/firefox");
        assert_eq!(router.route(&ctx).await, "PROXY2");
        // 都不命中。
        let mut ctx = RouteContext::new("example.com", 443);
        ctx.process = Some("/usr/bin/firefox");
        assert_eq!(router.route(&ctx).await, "DIRECT");
    }

    #[tokio::test]
    async fn dst_port_ranges_and_mixed() {
        let rule: Rule = "DST-PORT,443/8000-9000,PROXY".parse().unwrap();
        assert_eq!(rule.ports, vec![(443, 443), (8000, 9000)]);
        assert_eq!(rule.port, None);
        let single: Rule = "DST-PORT,443,PROXY".parse().unwrap();
        assert_eq!(single.ports, vec![(443, 443)]);
        assert_eq!(single.port, Some(443));

        let router = Router::new(vec![rule, "MATCH,DIRECT".parse().unwrap()]);
        for (port, want) in [
            (443, "PROXY"),
            (8000, "PROXY"),
            (8500, "PROXY"),
            (9000, "PROXY"),
            (7999, "DIRECT"),
            (9001, "DIRECT"),
            (80, "DIRECT"),
        ] {
            let ctx = RouteContext::new("example.com", port);
            assert_eq!(router.route(&ctx).await, want, "port {port}");
        }
    }

    #[tokio::test]
    async fn src_in_port_multi_and_reject_drop() {
        let router = Router::new(vec![
            "SRC-PORT,1000-2000/53,PROXY".parse().unwrap(),
            "IN-PORT,7890/7891,PROXY2".parse().unwrap(),
            "DOMAIN,drop.example.com,REJECT-DROP".parse().unwrap(),
            "MATCH,DIRECT".parse().unwrap(),
        ]);
        let ctx = RouteContext::new("example.com", 443).with_src_port(Some(1500));
        assert_eq!(router.route(&ctx).await, "PROXY");
        let ctx = RouteContext::new("example.com", 443).with_src_port(Some(53));
        assert_eq!(router.route(&ctx).await, "PROXY");
        // src_port 为 None 不命中 SRC-PORT。
        let ctx = RouteContext::new("example.com", 443);
        assert_eq!(router.route(&ctx).await, "DIRECT");

        let mut ctx = RouteContext::new("example.com", 443);
        ctx.in_port = Some(7891);
        assert_eq!(router.route(&ctx).await, "PROXY2");

        // REJECT-DROP 原样返回，core 侧处理。
        let ctx = RouteContext::new("drop.example.com", 443);
        assert_eq!(router.route(&ctx).await, "REJECT-DROP");
    }
}
