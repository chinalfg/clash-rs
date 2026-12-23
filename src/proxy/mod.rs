//! 代理组解析与健康状态。
//!
//! - select：用户选中项（无则首成员）
//! - url-test：健康检查延迟最小的可用成员
//! - fallback：按顺序首个健康检查可用的成员
//! - load-balance：consistent-hashing（按目标域名哈希）/ round-robin（轮询）
//! - relay：链式出站，返回整条链由调用方依次连接

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::config::{Proxy, ProxyGroup};

/// 节点健康状态：最近一次测速延迟（毫秒）；未记录表示未测，0 表示不可用。
#[derive(Default)]
pub struct HealthStore {
    delays: Mutex<HashMap<String, u64>>,
    /// load-balance round-robin 的组内计数器。
    counters: Mutex<HashMap<String, Arc<AtomicUsize>>>,
}

impl HealthStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, node: &str, delay_ms: u64) {
        if let Ok(mut map) = self.delays.lock() {
            map.insert(node.to_string(), delay_ms);
        }
    }

    /// 已知延迟；未测过返回 None。
    pub fn delay(&self, node: &str) -> Option<u64> {
        self.delays.lock().ok().and_then(|m| m.get(node).copied())
    }

    /// 已知可用（测过且延迟 > 0）。
    pub fn alive(&self, node: &str) -> bool {
        matches!(self.delay(node), Some(d) if d > 0)
    }

    fn counter(&self, group: &str) -> Arc<AtomicUsize> {
        let mut map = match self.counters.lock() {
            Ok(m) => m,
            Err(poisoned) => poisoned.into_inner(),
        };
        map.entry(group.to_string())
            .or_insert_with(|| Arc::new(AtomicUsize::new(0)))
            .clone()
    }
}

/// 组解析结果：单个节点，或 relay 的整条链。
#[derive(Debug, Clone)]
pub enum Resolved {
    Single(Proxy),
    Relay(Vec<Proxy>),
}

impl Resolved {
    /// 代表节点（UDP 等只支持单节点的路径使用；relay 取最后一跳）。
    pub fn representative(&self) -> Option<&Proxy> {
        match self {
            Resolved::Single(p) => Some(p),
            Resolved::Relay(chain) => chain.last(),
        }
    }
}

/// 选节点上下文：目标域名（consistent-hashing 用）与健康状态。
pub struct PickContext<'a> {
    pub host: &'a str,
    pub health: Option<&'a HealthStore>,
}

/// 把「节点名或组名」递归解析为最终节点（无健康信息时取每组第一个成员）。
pub fn resolve_groups(
    name: &str,
    proxies: &HashMap<String, Proxy>,
    groups: &HashMap<String, ProxyGroup>,
) -> anyhow::Result<Proxy> {
    resolve_groups_with_selected(name, proxies, groups, &HashMap::new())
}

/// 按用户在代理组里选择的节点解析。
pub fn resolve_groups_with_selected(
    name: &str,
    proxies: &HashMap<String, Proxy>,
    groups: &HashMap<String, ProxyGroup>,
    selected: &HashMap<String, String>,
) -> anyhow::Result<Proxy> {
    let ctx = PickContext {
        host: "",
        health: None,
    };
    match resolve(name, proxies, groups, selected, &ctx)? {
        Resolved::Single(p) => Ok(p),
        Resolved::Relay(chain) => chain
            .into_iter()
            .last()
            .ok_or_else(|| anyhow::anyhow!("relay group {name} has no members")),
    }
}

/// 完整解析：支持 relay 返回链、load-balance/fallback/url-test 按健康状态选节点。
pub fn resolve(
    name: &str,
    proxies: &HashMap<String, Proxy>,
    groups: &HashMap<String, ProxyGroup>,
    selected: &HashMap<String, String>,
    ctx: &PickContext<'_>,
) -> anyhow::Result<Resolved> {
    let mut visited = HashSet::new();
    resolve_inner(name, proxies, groups, selected, ctx, &mut visited)
}

fn resolve_inner(
    name: &str,
    proxies: &HashMap<String, Proxy>,
    groups: &HashMap<String, ProxyGroup>,
    selected: &HashMap<String, String>,
    ctx: &PickContext<'_>,
    visited: &mut HashSet<String>,
) -> anyhow::Result<Resolved> {
    if let Some(group) = groups.get(name) {
        if !visited.insert(name.to_string()) {
            anyhow::bail!("proxy group loop detected at {name}");
        }
        let result = resolve_group(name, group, proxies, groups, selected, ctx, visited);
        visited.remove(name);
        return result;
    }
    proxies
        .get(name)
        .cloned()
        .map(Resolved::Single)
        .ok_or_else(|| anyhow::anyhow!("proxy not found: {name}"))
}

fn resolve_group(
    name: &str,
    group: &ProxyGroup,
    proxies: &HashMap<String, Proxy>,
    groups: &HashMap<String, ProxyGroup>,
    selected: &HashMap<String, String>,
    ctx: &PickContext<'_>,
    visited: &mut HashSet<String>,
) -> anyhow::Result<Resolved> {
    let members = group.members();
    if members.is_empty() {
        anyhow::bail!("group {name} has no members");
    }
    match group {
        ProxyGroup::Relay { .. } => {
            let mut chain = Vec::with_capacity(members.len());
            for member in members {
                match resolve_inner(member, proxies, groups, selected, ctx, visited)? {
                    Resolved::Single(p) => chain.push(p),
                    // 嵌套 relay 组展开并入链。
                    Resolved::Relay(inner) => chain.extend(inner),
                }
            }
            // DIRECT 跳没有服务器地址，链中出现时等价于透传，直接滤掉；
            // 全是 DIRECT 时保留一个。
            let filtered: Vec<Proxy> = chain
                .iter()
                .filter(|p| !matches!(p, Proxy::Direct { .. }))
                .cloned()
                .collect();
            if filtered.is_empty() {
                return chain
                    .into_iter()
                    .next()
                    .map(Resolved::Single)
                    .ok_or_else(|| anyhow::anyhow!("relay group {name} has no members"));
            }
            if filtered.len() == 1 {
                return Ok(Resolved::Single(
                    filtered.into_iter().next().expect("len checked"),
                ));
            }
            Ok(Resolved::Relay(filtered))
        }
        ProxyGroup::Select { .. } => {
            let pick = selected
                .get(name)
                .filter(|s| members.contains(s))
                .cloned()
                .unwrap_or_else(|| members[0].clone());
            resolve_inner(&pick, proxies, groups, selected, ctx, visited)
        }
        ProxyGroup::UrlTest { .. } => {
            let pick = pick_fastest(members, ctx.health).unwrap_or_else(|| members[0].clone());
            resolve_inner(&pick, proxies, groups, selected, ctx, visited)
        }
        ProxyGroup::Fallback { .. } => {
            // 首个健康检查可用的成员；全部未知/不可用时取首成员尝试连接。
            let pick = members
                .iter()
                .find(|m| ctx.health.map(|h| h.alive(m)).unwrap_or(false))
                .cloned()
                .unwrap_or_else(|| members[0].clone());
            resolve_inner(&pick, proxies, groups, selected, ctx, visited)
        }
        ProxyGroup::LoadBalance { strategy, .. } => {
            // 有已知可用成员时只在可用成员间均衡，否则全部成员参与。
            let alive: Vec<&String> = members
                .iter()
                .filter(|m| ctx.health.map(|h| h.alive(m)).unwrap_or(false))
                .collect();
            let pool: Vec<&String> = if alive.is_empty() {
                members.iter().collect()
            } else {
                alive
            };
            let idx = if strategy.eq_ignore_ascii_case("round-robin") {
                match ctx.health {
                    Some(h) => h.counter(name).fetch_add(1, Ordering::Relaxed) % pool.len(),
                    None => 0,
                }
            } else {
                // consistent-hashing：同一目标域名稳定落到同一成员。
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                ctx.host.to_ascii_lowercase().hash(&mut hasher);
                (hasher.finish() % pool.len() as u64) as usize
            };
            resolve_inner(pool[idx], proxies, groups, selected, ctx, visited)
        }
    }
}

/// url-test：已知可用成员中延迟最小者。
fn pick_fastest(members: &[String], health: Option<&HealthStore>) -> Option<String> {
    let health = health?;
    members
        .iter()
        .filter_map(|m| health.delay(m).filter(|d| *d > 0).map(|d| (d, m)))
        .min_by_key(|(d, _)| *d)
        .map(|(_, m)| m.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixtures() -> (HashMap<String, Proxy>, HashMap<String, ProxyGroup>) {
        let cfg = crate::config::Config::from_str(
            r#"
proxies:
  - { name: A, type: ss, server: 1.1.1.1, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: B, type: ss, server: 2.2.2.2, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: C, type: ss, server: 3.3.3.3, port: 8388, cipher: aes-256-gcm, password: p }
proxy-groups:
  - { name: LB-HASH, type: load-balance, strategy: consistent-hashing, proxies: [A, B, C] }
  - { name: LB-RR, type: load-balance, strategy: round-robin, proxies: [A, B, C] }
  - { name: FB, type: fallback, proxies: [A, B, C] }
  - { name: UT, type: url-test, proxies: [A, B, C] }
  - { name: CHAIN, type: relay, proxies: [A, B] }
"#,
        )
        .unwrap();
        let proxies = cfg
            .proxies
            .into_iter()
            .map(|p| (p.name().to_string(), p))
            .collect();
        let groups = cfg
            .proxy_groups
            .into_iter()
            .map(|g| (g.name().to_string(), g))
            .collect();
        (proxies, groups)
    }

    fn pick_name(
        group: &str,
        host: &str,
        proxies: &HashMap<String, Proxy>,
        groups: &HashMap<String, ProxyGroup>,
        health: &HealthStore,
    ) -> String {
        let ctx = PickContext {
            host,
            health: Some(health),
        };
        match resolve(group, proxies, groups, &HashMap::new(), &ctx).unwrap() {
            Resolved::Single(p) => p.name().to_string(),
            Resolved::Relay(chain) => chain
                .iter()
                .map(|p| p.name().to_string())
                .collect::<Vec<_>>()
                .join("->"),
        }
    }

    #[test]
    fn load_balance_strategies() {
        let (proxies, groups) = fixtures();
        let health = HealthStore::new();
        // consistent-hashing：同域名稳定。
        let first = pick_name("LB-HASH", "example.com", &proxies, &groups, &health);
        for _ in 0..5 {
            assert_eq!(
                pick_name("LB-HASH", "example.com", &proxies, &groups, &health),
                first
            );
        }
        // round-robin：依次轮换。
        let seq: Vec<String> = (0..4)
            .map(|_| pick_name("LB-RR", "example.com", &proxies, &groups, &health))
            .collect();
        assert_eq!(seq, vec!["A", "B", "C", "A"]);
    }

    #[test]
    fn fallback_and_url_test_use_health() {
        let (proxies, groups) = fixtures();
        let health = HealthStore::new();
        health.record("A", 0); // 不可用
        health.record("B", 300);
        health.record("C", 100);
        assert_eq!(pick_name("FB", "x.com", &proxies, &groups, &health), "B");
        assert_eq!(pick_name("UT", "x.com", &proxies, &groups, &health), "C");
        // load-balance 只在可用成员间选。
        for _ in 0..6 {
            let n = pick_name("LB-RR", "x.com", &proxies, &groups, &health);
            assert!(n == "B" || n == "C", "got {n}");
        }
    }

    #[test]
    fn relay_chain_resolves() {
        let (proxies, groups) = fixtures();
        let health = HealthStore::new();
        assert_eq!(pick_name("CHAIN", "x.com", &proxies, &groups, &health), "A->B");
    }
}
