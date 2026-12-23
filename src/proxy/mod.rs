//! 代理组解析与健康状态。
//!
//! - select：用户选中项（无则首成员）
//! - url-test：健康检查延迟最小的可用成员
//! - fallback：按顺序首个健康检查可用的成员
//! - load-balance：consistent-hashing（按目标域名哈希）/ round-robin（轮询）
//! - relay：链式出站，返回整条链由调用方依次连接
//! - smart：轻量智能选点（延迟平滑值 + 抖动 + 连续失败退避 + 黏性），并接收连接级成败反馈

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{Proxy, ProxyGroup};

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// 单个节点的轻量质量画像（无外部依赖、常驻内存）。
#[derive(Debug, Clone)]
struct NodeStats {
    /// 最近一次测速延迟（毫秒）；0 表示超时/不可用。
    delay_ms: u64,
    /// 指数加权平均延迟，平滑单次抖动。
    ewma_ms: f64,
    /// 延迟波动（抖动）的平滑值。
    jitter_ms: f64,
    /// 连续探测/连接失败次数。
    failures: u32,
    /// 连续成功次数。
    successes: u32,
    /// 最近一次状态更新时间（毫秒）。
    last_update_ms: i64,
    /// 失败退避截止时间戳（毫秒），期间不参与 smart 优选。
    penalty_until_ms: i64,
}

impl Default for NodeStats {
    fn default() -> Self {
        Self {
            delay_ms: 0,
            ewma_ms: 0.0,
            jitter_ms: 0.0,
            failures: 0,
            successes: 0,
            last_update_ms: 0,
            penalty_until_ms: 0,
        }
    }
}

/// 节点健康状态 + 轻量 smart 评分引擎。
#[derive(Default)]
pub struct HealthStore {
    delays: Mutex<HashMap<String, NodeStats>>,
    /// load-balance round-robin 的组内计数器。
    counters: Mutex<HashMap<String, Arc<AtomicUsize>>>,
    /// smart 组上次选中的节点，用于连接黏性（避免频繁跳节点）。
    last_pick: Mutex<HashMap<String, String>>,
}

impl HealthStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// 记录一次测速结果；0 表示超时/不可用。
    pub fn record(&self, node: &str, delay_ms: u64) {
        let now = now_ms();
        if let Ok(mut map) = self.delays.lock() {
            let st = map.entry(node.to_string()).or_default();
            st.delay_ms = delay_ms;
            st.last_update_ms = now;
            if delay_ms == 0 {
                st.failures = st.failures.saturating_add(1);
                st.successes = 0;
                st.penalty_until_ms = now + backoff_ms(st.failures);
            } else {
                st.successes = st.successes.saturating_add(1);
                st.failures = 0;
                st.penalty_until_ms = 0;
                update_ewma(st, delay_ms as f64, 0.4);
            }
        }
    }

    /// 真实连接建立成功后的反馈：逐步收敛延迟估计、解除失败退避。
    pub fn note_success(&self, node: &str, elapsed_ms: u64) {
        if node.eq_ignore_ascii_case("DIRECT") || node.eq_ignore_ascii_case("REJECT") {
            return;
        }
        let now = now_ms();
        if let Ok(mut map) = self.delays.lock() {
            let st = map.entry(node.to_string()).or_default();
            st.successes = st.successes.saturating_add(1);
            st.failures = 0;
            st.penalty_until_ms = 0;
            if elapsed_ms > 0 {
                if st.delay_ms == 0 {
                    st.delay_ms = elapsed_ms;
                    st.ewma_ms = elapsed_ms as f64;
                } else {
                    update_ewma(st, elapsed_ms as f64, 0.2);
                }
            }
            st.last_update_ms = now;
        }
    }

    /// 真实连接失败后的反馈：指数退避，让 smart 自动换节点。
    pub fn note_failure(&self, node: &str) {
        if node.eq_ignore_ascii_case("DIRECT") || node.eq_ignore_ascii_case("REJECT") {
            return;
        }
        let now = now_ms();
        if let Ok(mut map) = self.delays.lock() {
            let st = map.entry(node.to_string()).or_default();
            st.failures = st.failures.saturating_add(1);
            st.successes = 0;
            st.delay_ms = 0;
            st.penalty_until_ms = now + backoff_ms(st.failures);
            st.last_update_ms = now;
        }
    }

    /// 已知延迟；未测过返回 None。
    pub fn delay(&self, node: &str) -> Option<u64> {
        self.delays
            .lock()
            .ok()
            .and_then(|m| m.get(node).map(|st| st.delay_ms))
    }

    /// 已知可用（测过且延迟 > 0）。
    pub fn alive(&self, node: &str) -> bool {
        matches!(self.delay(node), Some(d) if d > 0)
    }

    /// 轻量质量分：延迟越低、抖动越小、连续成功越多得分越高；失败退避为负分。
    fn score(&self, node: &str, now: i64) -> f64 {
        let Ok(map) = self.delays.lock() else {
            return UNKNOWN_SCORE;
        };
        let Some(st) = map.get(node) else {
            return UNKNOWN_SCORE;
        };
        if st.penalty_until_ms > now {
            return -1000.0 - st.failures as f64 * 10.0;
        }
        if st.delay_ms == 0 {
            return -100.0;
        }
        let mut s = 100.0 / (1.0 + st.ewma_ms / 300.0);
        s -= (st.jitter_ms / 25.0).min(30.0);
        s += (st.successes.min(10) as f64) * 0.5;
        let age_s = (now - st.last_update_ms).max(0) / 1000;
        if age_s > 600 {
            s -= ((age_s - 600) / 600).min(20) as f64;
        }
        s
    }

    /// 轻量 smart 选点：在优质候选中保持黏性，并按目标域名稳定分散。
    pub fn pick_smart(
        &self,
        group: &str,
        members: &[String],
        host: &str,
        exclude: &[String],
    ) -> Option<String> {
        let candidates: Vec<&String> = members
            .iter()
            .filter(|m| !exclude.contains(m))
            .collect();
        if candidates.is_empty() {
            return None;
        }
        let now = now_ms();
        let mut ranked: Vec<(&String, f64)> = candidates
            .iter()
            .map(|m| (*m, self.score(m, now)))
            .collect();
        ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
        let best = ranked[0].1;
        // 取最高分 85% 以内（最多 6 个）作为优质候选池。
        let pool: Vec<&String> = ranked
            .iter()
            .filter(|(_, s)| *s >= best * 0.85)
            .take(6)
            .map(|(m, _)| *m)
            .collect();
        let pool = if pool.is_empty() {
            vec![ranked[0].0]
        } else {
            pool
        };
        // 黏性：上次选中的节点仍在优质池里就继续用，减少连接抖动。
        if let Ok(last) = self.last_pick.lock() {
            if let Some(prev) = last.get(group) {
                if let Some(hit) = pool.iter().find(|m| m.as_str() == prev.as_str()) {
                    let score = self.score(prev, now);
                    if best <= 0.0 || score >= best * 0.75 {
                        return Some((*hit).clone());
                    }
                }
            }
        }
        // 同域名稳定落到同一优质节点，避免所有新连接挤在一个节点上。
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        group.to_ascii_lowercase().hash(&mut hasher);
        host.to_ascii_lowercase().hash(&mut hasher);
        let idx = (hasher.finish() % pool.len() as u64) as usize;
        let chosen = pool[idx].clone();
        if let Ok(mut last) = self.last_pick.lock() {
            last.insert(group.to_string(), chosen.clone());
        }
        Some(chosen)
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

const UNKNOWN_SCORE: f64 = 60.0;

/// 连续失败指数退避：5s / 10s / 20s / 40s，上限 60s。
fn backoff_ms(failures: u32) -> i64 {
    let shift = failures.saturating_sub(1).min(3);
    (5_000_i64) << shift
}

fn update_ewma(st: &mut NodeStats, sample: f64, alpha: f64) {
    if st.ewma_ms <= 0.0 {
        st.ewma_ms = sample;
        st.jitter_ms = 0.0;
    } else {
        let diff = (sample - st.ewma_ms).abs();
        st.jitter_ms = st.jitter_ms * 0.7 + diff * 0.3;
        st.ewma_ms = st.ewma_ms * (1.0 - alpha) + sample * alpha;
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
    /// smart 失败重试时排除已尝试过的节点。
    pub exclude: &'a [String],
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
        exclude: &[],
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
        ProxyGroup::Smart { .. } => {
            let pick = ctx
                .health
                .and_then(|h| h.pick_smart(name, &members, ctx.host, ctx.exclude))
                .unwrap_or_else(|| {
                    members
                        .iter()
                        .find(|m| !ctx.exclude.contains(m))
                        .cloned()
                        .unwrap_or_else(|| members[0].clone())
                });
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
  - { name: SMART, type: smart, proxies: [A, B, C] }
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
            exclude: &[],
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


#[cfg(test)]
mod smart_tests {
    use super::*;

    #[test]
    fn smart_prefers_low_latency_stable_node() {
        let health = HealthStore::new();
        health.record("slow", 900);
        for _ in 0..5 {
            health.record("fast", 80);
        }
        health.record("flaky", 100);
        assert_eq!(
            health.pick_smart("g", &["slow".into(), "fast".into(), "flaky".into()], "a.com", &[]),
            Some("fast".to_string())
        );
        // 同域名多次选择保持稳定（黏性）。
        for _ in 0..5 {
            assert_eq!(
                health.pick_smart("g", &["slow".into(), "fast".into(), "flaky".into()], "a.com", &[]),
                Some("fast".to_string())
            );
        }
    }

    #[test]
    fn smart_switches_away_from_failed_node() {
        let health = HealthStore::new();
        health.record("A", 90);
        health.note_failure("A");
        health.note_success("B", 150);
        assert_eq!(
            health.pick_smart("g", &["A".into(), "B".into()], "x.com", &[]),
            Some("B".to_string())
        );
        // 退避期间即使 A 历史延迟更低也不会被选中；重试时排除 B 则回落到 A（全退避时）。
        assert_eq!(
            health.pick_smart("g", &["A".into(), "B".into()], "x.com", &["B".into()]),
            Some("A".to_string())
        );
    }

    #[test]
    fn smart_score_recovers_after_success() {
        let health = HealthStore::new();
        health.record("A", 100);
        health.note_failure("A");
        assert!(health.score("A", now_ms()) < 0.0);
        health.note_success("A", 110);
        assert!(health.score("A", now_ms()) > 0.0);
    }
}
