//! 规则路由引擎。

pub mod geoip;
pub mod geosite;

use std::net::IpAddr;

use regex::Regex;

use crate::config::{resolve_host, Rule, RuleKind};

/// 一次路由决策的上下文。
#[derive(Debug, Clone)]
pub struct RouteContext<'a> {
    pub host: &'a str,
    pub port: u16,
    pub src_ip: Option<IpAddr>,
}

pub struct Router {
    rules: Vec<Rule>,
    /// 未命中任何规则时的兜底目标（默认 DIRECT）。
    default_target: String,
}

impl Router {
    pub fn new(rules: Vec<Rule>) -> Self {
        let default_target = rules
            .last()
            .filter(|r| r.kind == RuleKind::Match)
            .map(|r| r.target.clone())
            .unwrap_or_else(|| "DIRECT".to_string());
        Self {
            rules,
            default_target,
        }
    }

    /// 返回全部规则（供 external-controller 的 /rules 使用）。
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// 返回命中的出站/组名（"REJECT" 表示拒绝连接）。
    pub async fn route(&self, ctx: &RouteContext<'_>) -> String {
        let host_lower = ctx.host.to_ascii_lowercase();
        for rule in &self.rules {
            if rule_matches(rule, &host_lower, ctx).await {
                return rule.target.clone();
            }
        }
        self.default_target.clone()
    }
}

async fn rule_matches(rule: &Rule, host: &str, ctx: &RouteContext<'_>) -> bool {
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
                let cn = geoip::is_cn(ip);
                tracing::debug!("geoip {host} -> {ip}, is_cn={cn}");
                if rule.payload.eq_ignore_ascii_case("CN") {
                    cn
                } else {
                    false
                }
            }
            Err(e) => {
                tracing::debug!("geoip resolve {host} failed: {e}");
                false
            }
        },
        RuleKind::GeoSite => geosite::matches(&rule.payload, host),
        RuleKind::DstPort => rule.port == Some(ctx.port),
        RuleKind::SrcIpCidr => match (ctx.src_ip, &rule.src_cidr) {
            (Some(ip), Some(cidr)) => cidr.contains(ip),
            _ => false,
        },
        RuleKind::Match => true,
        RuleKind::Unknown => false,
    }
}
