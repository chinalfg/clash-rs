//! 规则路由引擎。

pub mod geoip;

use crate::config::{resolve_host, Rule, RuleKind};

pub struct Router {
    rules: Vec<Rule>,
    /// 未命中任何规则时的兜底目标（默认 DIRECT）。
    default_target: String,
}

impl Router {
    pub fn new(rules: Vec<Rule>) -> Self {
        // 若最后一条是 MATCH 规则，以其 target 作为兜底。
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

    /// 返回命中的出站/组名。
    pub async fn route(&self, host: &str) -> String {
        let host_lower = host.to_ascii_lowercase();
        for rule in &self.rules {
            if rule_matches(rule, &host_lower).await {
                return rule.target.clone();
            }
        }
        self.default_target.clone()
    }
}

async fn rule_matches(rule: &Rule, host: &str) -> bool {
    match rule.kind {
        RuleKind::Domain => host == rule.payload.to_ascii_lowercase(),
        RuleKind::DomainSuffix => {
            let p = rule.payload.to_ascii_lowercase();
            host == p || host.ends_with(&format!(".{p}"))
        }
        RuleKind::DomainKeyword => host.contains(&rule.payload.to_ascii_lowercase()),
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
        RuleKind::Match => true,
        RuleKind::Unknown => false,
    }
}
