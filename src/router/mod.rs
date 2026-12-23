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
}

impl<'a> RouteContext<'a> {
    pub fn new(host: &'a str, port: u16) -> Self {
        Self {
            host,
            port,
            src_ip: None,
            in_port: None,
            process: None,
        }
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
        RuleKind::SrcIpCidr => "SrcIPCIDR",
        RuleKind::ProcessName => "ProcessName",
        RuleKind::ProcessPath => "ProcessPath",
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
            target: self.default_target.clone(),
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
        RuleKind::DstPort => rule.port == Some(ctx.port),
        RuleKind::InPort => rule.port.is_some() && rule.port == ctx.in_port,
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
}
