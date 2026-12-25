//! RULE-SET / rule-providers 支持：MRS 二进制规则集、YAML / TEXT 规则集。
//!
//! MRS 格式（MetaCubeX/mihomo）：
//! `zstd( [4B] "MRS\x01" [1B] behavior [8B BE] count [8B BE] extra_len [extra] [payload] )`
//! - behavior=0 (domain)：payload 为 DomainSet 二进制（succinct trie）
//! - behavior=1 (ipcidr)：payload 为 IpCidrSet 二进制（IP 区间表）

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use crate::config::{resolve_host, Rule, RuleKind};
use crate::router::RouteContext;

const MRS_MAGIC: &[u8; 4] = b"MRS\x01";
const COMPLEX_WILDCARD: u8 = b'+';
const WILDCARD: u8 = b'*';
const DOMAIN_STEP: u8 = b'.';

/// 已加载的规则集数据。
#[derive(Debug, Clone)]
pub enum RuleSetData {
    Domain(DomainSet),
    IpCidr(Vec<(IpAddr, IpAddr)>),
    Classical(Vec<Rule>),
}

impl RuleSetData {
    /// 同步域名匹配（DNS fake-ip-filter / nameserver-policy 的 `rule-set:` 引用用）。
    /// domain behavior（mrs/text/yaml）与 classical 的域名类规则可查；
    /// ipcidr 类不适用，返回 false（不做 DNS 解析）。
    pub fn matches_domain(&self, domain: &str) -> bool {
        let host_lower = domain.trim_end_matches('.').to_ascii_lowercase();
        match self {
            RuleSetData::Domain(ds) => ds.has(&host_lower),
            RuleSetData::IpCidr(_) => false,
            RuleSetData::Classical(rules) => rules.iter().any(|r| match r.kind {
                RuleKind::Domain => host_lower == r.payload.to_ascii_lowercase(),
                RuleKind::DomainSuffix => {
                    let p = r.payload.to_ascii_lowercase();
                    host_lower == p || host_lower.ends_with(&format!(".{p}"))
                }
                RuleKind::DomainKeyword => {
                    host_lower.contains(&r.payload.to_ascii_lowercase())
                }
                _ => false,
            }),
        }
    }

    pub async fn matches(&self, ctx: &RouteContext<'_>, host_lower: &str) -> bool {
        match self {
            RuleSetData::Domain(ds) => ds.has(host_lower),
            RuleSetData::IpCidr(ranges) => {
                let ip = if let Ok(ip) = ctx.host.parse::<IpAddr>() {
                    ip
                } else {
                    match resolve_host(ctx.host).await {
                        Ok(ip) => ip,
                        Err(_) => return false,
                    }
                };
                ranges.iter().any(|(from, to)| ip >= *from && ip <= *to)
            }
            RuleSetData::Classical(rules) => {
                for r in rules {
                    match r.kind {
                        RuleKind::Domain => {
                            if host_lower == r.payload.to_ascii_lowercase() {
                                return true;
                            }
                        }
                        RuleKind::DomainSuffix => {
                            let p = r.payload.to_ascii_lowercase();
                            if host_lower == p || host_lower.ends_with(&format!(".{p}")) {
                                return true;
                            }
                        }
                        RuleKind::DomainKeyword => {
                            if host_lower.contains(&r.payload.to_ascii_lowercase()) {
                                return true;
                            }
                        }
                        RuleKind::DstPort => {
                            if r.port_matches(ctx.port) {
                                return true;
                            }
                        }
                        RuleKind::Network => {
                            if r.payload.eq_ignore_ascii_case(ctx.network) {
                                return true;
                            }
                        }
                        _ => {}
                    }
                }
                false
            }
        }
    }
}

/// 域名集合：MRS 为 succinct trie，YAML/TEXT 为简单后缀列表。
#[derive(Debug, Clone, Default)]
pub enum DomainSet {
    #[default]
    Empty,
    /// MRS 的 succinct domain trie（移植自 mihomo component/trie/domain_set.go）。
    Succinct {
        leaves: Vec<u64>,
        label_bitmap: Vec<u64>,
        labels: Vec<u8>,
    },
    /// YAML/TEXT 的普通域名列表。
    Simple(Vec<String>),
}

fn get_bit(bm: &[u64], i: usize) -> u64 {
    bm.get(i >> 6)
        .map(|w| w & (1u64 << (i & 63)))
        .unwrap_or(0)
}

/// 前 i 位（不含第 i 位）中 0 的个数。
fn count_zeros(bm: &[u64], i: usize) -> usize {
    let mut ones = 0usize;
    for (idx, w) in bm.iter().enumerate() {
        let start = idx * 64;
        if start >= i {
            break;
        }
        let end = (start + 64).min(i);
        let bits = end - start;
        if bits == 64 {
            ones += w.count_ones() as usize;
        } else {
            ones += (w & ((1u64 << bits) - 1)).count_ones() as usize;
        }
    }
    i - ones
}

/// 第 i 个 1（0-based）的位下标，越界返回 bm.len() * 64。
fn select_ith_one(bm: &[u64], i: usize) -> usize {
    let mut seen = 0usize;
    for (idx, w) in bm.iter().enumerate() {
        let ones = w.count_ones() as usize;
        if seen + ones > i {
            let mut rem = i - seen;
            for b in 0..64 {
                if (w >> b) & 1 != 0 {
                    if rem == 0 {
                        return idx * 64 + b;
                    }
                    rem -= 1;
                }
            }
        }
        seen += ones;
    }
    bm.len() * 64
}

fn rev_lower_at(key: &[u8], i: usize) -> u8 {
    let c = key[key.len() - 1 - i];
    c.to_ascii_lowercase()
}

impl DomainSet {
    pub fn has(&self, key: &str) -> bool {
        match self {
            DomainSet::Empty => false,
            DomainSet::Simple(keys) => {
                let key = key.to_ascii_lowercase();
                keys.iter().any(|p| key == *p || key.ends_with(&format!(".{p}")))
            }
            DomainSet::Succinct {
                leaves,
                label_bitmap,
                labels,
            } => self.has_succinct(leaves, label_bitmap, labels, key),
        }
    }

    fn has_succinct(
        &self,
        leaves: &[u64],
        label_bitmap: &[u64],
        labels: &[u8],
        key: &str,
    ) -> bool {
        if leaves.is_empty() || labels.is_empty() {
            return false;
        }
        let key = key.as_bytes();
        let mut node_id = 0usize;
        let mut bm_idx = 0usize;
        let mut stack: Vec<(usize, usize)> = Vec::new();
        let mut i = 0usize;

        'restart: loop {
            if i >= key.len() {
                return get_bit(leaves, node_id) != 0;
            }
            let c = rev_lower_at(key, i);
            loop {
                if bm_idx >= label_bitmap.len() * 64 {
                    return false;
                }
                if get_bit(label_bitmap, bm_idx) != 0 {
                    while let Some((cursor_bm, cursor_idx)) = stack.pop() {
                        let next_node_id = count_zeros(label_bitmap, cursor_bm + 1);
                        let mut j = cursor_idx;
                        while j < key.len() && rev_lower_at(key, j) != DOMAIN_STEP {
                            j += 1;
                        }
                        if j == key.len() {
                            if get_bit(leaves, next_node_id) != 0 {
                                return true;
                            }
                            continue;
                        }
                        if next_node_id == 0 {
                            continue;
                        }
                        let mut next_bm_idx = select_ith_one(label_bitmap, next_node_id - 1) + 1;
                        loop {
                            if next_bm_idx >= label_bitmap.len() * 64 {
                                break;
                            }
                            if get_bit(label_bitmap, next_bm_idx) != 0 {
                                break;
                            }
                            let label_offset = next_bm_idx.saturating_sub(next_node_id);
                            if labels.get(label_offset) == Some(&DOMAIN_STEP) {
                                bm_idx = next_bm_idx;
                                node_id = next_node_id;
                                i = j;
                                continue 'restart;
                            }
                            next_bm_idx += 1;
                        }
                    }
                    return false;
                }
                let label_offset = bm_idx.saturating_sub(node_id);
                let Some(&label) = labels.get(label_offset) else {
                    return false;
                };
                if label == COMPLEX_WILDCARD {
                    return true;
                } else if label == WILDCARD {
                    stack.push((bm_idx, i));
                } else if label == c {
                    break;
                }
                bm_idx += 1;
            }
            node_id = bm_idx - node_id + 1;
            if i + 1 == key.len() {
                if get_bit(leaves, node_id) != 0 {
                    return true;
                }
                if stack.is_empty() {
                    return false;
                }
                bm_idx = select_ith_one(label_bitmap, node_id);
                continue 'restart;
            }
            bm_idx = if node_id == 0 {
                0
            } else {
                select_ith_one(label_bitmap, node_id - 1) + 1
            };
            i += 1;
        }
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> anyhow::Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| anyhow::anyhow!("mrs: length overflow"))?;
        let slice = self
            .buf
            .get(self.pos..end)
            .ok_or_else(|| anyhow::anyhow!("mrs: unexpected EOF at {} (need {})", self.pos, n))?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> anyhow::Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u64(&mut self) -> anyhow::Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes(b.try_into().unwrap()))
    }

    fn u64_vec(&mut self, count: usize) -> anyhow::Result<Vec<u64>> {
        let mut out = Vec::with_capacity(count.min(1_000_000));
        for _ in 0..count {
            out.push(self.u64()?);
        }
        Ok(out)
    }
}

/// 解析 MRS 二进制规则集。
pub fn parse_mrs(data: &[u8], behavior: &str) -> anyhow::Result<RuleSetData> {
    let decoded = zstd::decode_all(data)?;
    let mut r = Reader::new(&decoded);
    if r.take(4)? != MRS_MAGIC {
        anyhow::bail!("mrs: invalid magic");
    }
    let b = r.u8()?;
    let expected = match behavior.to_ascii_lowercase().as_str() {
        "domain" => 0,
        "ipcidr" => 1,
        "classical" => 2,
        other => anyhow::bail!("mrs: unknown behavior {other}"),
    };
    if b != expected {
        anyhow::bail!("mrs: behavior mismatch (file={b}, config={expected})");
    }
    let _count = r.u64()?;
    let extra_len = r.u64()?;
    if extra_len > 0 {
        r.take(extra_len as usize)?;
    }
    match expected {
        0 => {
            let version = r.u8()?;
            if version != 1 {
                anyhow::bail!("mrs: unsupported domain set version {version}");
            }
            let leaves_len = r.u64()? as usize;
            let leaves = r.u64_vec(leaves_len)?;
            let bitmap_len = r.u64()? as usize;
            let label_bitmap = r.u64_vec(bitmap_len)?;
            let labels_len = r.u64()? as usize;
            let labels = r.take(labels_len)?.to_vec();
            Ok(RuleSetData::Domain(DomainSet::Succinct {
                leaves,
                label_bitmap,
                labels,
            }))
        }
        1 => {
            let version = r.u8()?;
            if version != 1 {
                anyhow::bail!("mrs: unsupported ipcidr set version {version}");
            }
            let n = r.u64()? as usize;
            let mut ranges = Vec::with_capacity(n.min(1_000_000));
            for _ in 0..n {
                let from = read_ip(&mut r)?;
                let to = read_ip(&mut r)?;
                ranges.push((from, to));
            }
            Ok(RuleSetData::IpCidr(ranges))
        }
        _ => anyhow::bail!("mrs: classical behavior not supported in binary format"),
    }
}

fn read_ip(r: &mut Reader<'_>) -> anyhow::Result<IpAddr> {
    let b = r.take(16)?;
    let mut a16 = [0u8; 16];
    a16.copy_from_slice(b);
    let v4 = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a16[12], a16[13], a16[14], a16[15]];
    Ok(if a16 == v4 {
        IpAddr::from([a16[12], a16[13], a16[14], a16[15]])
    } else {
        IpAddr::from(a16)
    })
}

/// 解析 YAML / TEXT 规则集。
pub fn parse_text_ruleset(data: &[u8], behavior: &str, format: &str) -> anyhow::Result<RuleSetData> {
    let text = std::str::from_utf8(data)?;
    let behavior = behavior.to_ascii_lowercase();
    let mut entries: Vec<String> = Vec::new();
    if format.eq_ignore_ascii_case("yaml") {
        let doc: serde_yaml::Value = serde_yaml::from_str(text)?;
        if let Some(payload) = doc.get("payload").and_then(|p| p.as_sequence()) {
            for item in payload {
                if let Some(s) = item.as_str() {
                    entries.push(s.trim().to_string());
                }
            }
        }
    } else {
        for line in text.lines() {
            let line = line.trim();
            if !line.is_empty() && !line.starts_with('#') {
                entries.push(line.to_string());
            }
        }
    }

    match behavior.as_str() {
        "domain" => {
            let mut keys = Vec::new();
            for e in entries {
                let k = e.trim_start_matches(['+', '.', '*']).to_ascii_lowercase();
                if !k.is_empty() {
                    keys.push(k);
                }
            }
            // 以简洁的 DomainSet 结构承载：将域名反向写入 labels 以便 has() 复用。
            Ok(RuleSetData::Domain(build_simple_domain_set(&keys)))
        }
        "ipcidr" => {
            let mut ranges = Vec::new();
            for e in entries {
                if let Ok(cidr) = e.parse::<crate::config::Cidr>() {
                    let start = first_ip(cidr.ip, cidr.prefix);
                    let end = last_ip(cidr.ip, cidr.prefix);
                    ranges.push((start, end));
                }
            }
            Ok(RuleSetData::IpCidr(ranges))
        }
        "classical" => {
            let mut rules = Vec::new();
            for e in entries {
                let r = e.parse::<Rule>().unwrap();
                if r.kind != RuleKind::Unknown {
                    rules.push(r);
                }
            }
            Ok(RuleSetData::Classical(rules))
        }
        other => anyhow::bail!("unknown rule-provider behavior: {other}"),
    }
}

fn first_ip(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v) => {
            let bits = v.octets();
            let mask = if prefix >= 32 { u32::MAX } else { u32::MAX << (32 - prefix) };
            let n = u32::from_be_bytes(bits) & mask;
            IpAddr::from(n.to_be_bytes())
        }
        IpAddr::V6(v) => {
            let bits = v.octets();
            let n = u128::from_be_bytes(bits);
            let mask = if prefix >= 128 {
                u128::MAX
            } else {
                u128::MAX << (128 - prefix)
            };
            IpAddr::from((n & mask).to_be_bytes())
        }
    }
}

fn last_ip(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v) => {
            let mask = if prefix >= 32 { 0 } else { u32::MAX >> prefix };
            let n = u32::from_be_bytes(v.octets()) | mask;
            IpAddr::from(n.to_be_bytes())
        }
        IpAddr::V6(v) => {
            let mask = if prefix >= 128 { 0 } else { u128::MAX >> prefix };
            let n = u128::from_be_bytes(v.octets()) | mask;
            IpAddr::from(n.to_be_bytes())
        }
    }
}

/// 为 text/yaml domain 规则构造简单后缀集合。
fn build_simple_domain_set(keys: &[String]) -> DomainSet {
    DomainSet::Simple(keys.to_vec())
}

/// 按 format 解析规则集字节。
pub fn parse_provider_bytes(
    data: &[u8],
    format: &str,
    behavior: &str,
) -> anyhow::Result<RuleSetData> {
    if format.eq_ignore_ascii_case("mrs") {
        parse_mrs(data, behavior)
    } else {
        parse_text_ruleset(data, behavior, format)
    }
}

/// 规则集仓库：供 Router 查询 RULE-SET。
#[derive(Default)]
pub struct RuleProviderStore {
    sets: RwLock<HashMap<String, RuleSetData>>,
}

impl RuleProviderStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, name: &str, data: RuleSetData) {
        self.sets.write().unwrap().insert(name.to_string(), data);
    }

    pub fn len(&self) -> usize {
        self.sets.read().unwrap().len()
    }

    pub async fn matches(&self, name: &str, ctx: &RouteContext<'_>, host_lower: &str) -> bool {
        let data = self.sets.read().unwrap().get(name).cloned();
        match data {
            Some(set) => set.matches(ctx, host_lower).await,
            None => false,
        }
    }

    /// 同步域名匹配（DNS 侧 `rule-set:名字` 引用用）；provider 不存在或为 ipcidr 类返回 false。
    pub fn matches_domain(&self, provider: &str, domain: &str) -> bool {
        self.sets
            .read()
            .unwrap()
            .get(provider)
            .map(|set| set.matches_domain(domain))
            .unwrap_or(false)
    }
}

/// 经代理下载 rule-provider 的回调：参数 (url, proxy 字段的组/节点名)，返回响应字节。
/// 由整合方注入（内部经 Core 选节点发 HTTP GET）；返回 None 表示下载失败，保留旧数据。
pub type ProviderFetcher = Arc<dyn Fn(&str, &str) -> Option<Vec<u8>> + Send + Sync>;

/// 加载所有 rule-providers：优先本地缓存，缺失时后台下载远程规则集。
/// 等价于 `load_providers_with_fetcher(.., None)`（proxy 字段忽略、直连下载）。
pub fn load_providers(
    configs: &HashMap<String, crate::config::RuleProviderConfig>,
    store: &Arc<RuleProviderStore>,
    home_dir: &std::path::Path,
) {
    load_providers_with_fetcher(configs, store, home_dir, None);
}

/// 同 `load_providers`，另支持：
/// - `interval`（秒）：后台线程周期重下（http）/ 重读（file）并更新 store，
///   下载或解析失败保留旧数据；
/// - `proxy` 字段：经 `fetcher` 回调下载（整合方注入）；无 fetcher 时忽略并 warn、直连下载；
/// - http provider 有 `path` 时先读缓存文件立即可用，下载成功（且解析通过）后写回缓存。
pub fn load_providers_with_fetcher(
    configs: &HashMap<String, crate::config::RuleProviderConfig>,
    store: &Arc<RuleProviderStore>,
    home_dir: &std::path::Path,
    fetcher: Option<ProviderFetcher>,
) {
    let pending = load_providers_local(configs, store, home_dir);
    spawn_rule_downloads(pending, store, home_dir, fetcher);
}

/// 待后台下载的 http rule-provider（本地阶段收集，下载阶段启动）。
pub struct PendingRuleDownload {
    name: String,
    cfg: crate::config::RuleProviderConfig,
    path: Option<std::path::PathBuf>,
    loaded: bool,
    interval: Option<u64>,
}

/// rule-providers 本地阶段（不做网络请求）：inline/file/path 缓存同步载入，
/// http 待下载项收集返回，由 `spawn_rule_downloads` 后台启动。启动路径用
/// 本函数保证 Core 构造不被规则集下载阻塞，且 proxy: 下载可等 proxy 组填充。
pub fn load_providers_local(
    configs: &HashMap<String, crate::config::RuleProviderConfig>,
    store: &Arc<RuleProviderStore>,
    home_dir: &std::path::Path,
) -> Vec<PendingRuleDownload> {
    let mut pending = Vec::new();
    for (name, cfg) in configs {
        if cfg.kind.eq_ignore_ascii_case("inline") {
            let text = cfg.payload.join("\n");
            if let Ok(data) = parse_text_ruleset(text.as_bytes(), &cfg.behavior, "text") {
                store.insert(name, data);
            }
            continue;
        }
        let path = cfg.path.as_deref().map(|p| home_dir.join(p));
        // 先读缓存（http 的 path 缓存 / file 的源文件），立即可用。
        let mut loaded = false;
        if let Some(p) = &path {
            if let Ok(bytes) = std::fs::read(p) {
                match parse_provider_bytes(&bytes, &cfg.format, &cfg.behavior) {
                    Ok(data) => {
                        store.insert(name, data);
                        loaded = true;
                        tracing::debug!("rule-provider {name} loaded from {}", p.display());
                    }
                    Err(e) => tracing::warn!("rule-provider {name} parse failed: {e:#}"),
                }
            }
        }
        let interval = cfg.interval.filter(|&i| i > 0);
        let is_http = cfg.url.is_some() && !cfg.kind.eq_ignore_ascii_case("file");
        if is_http {
            // 缓存已命中且未设 interval：不下载（保持旧行为）；否则待后台下载。
            if loaded && interval.is_none() {
                continue;
            }
            pending.push(PendingRuleDownload {
                name: name.clone(),
                cfg: cfg.clone(),
                path: path.clone(),
                loaded,
                interval,
            });
        } else if let (Some(secs), Some(p)) = (interval, path.clone()) {
            // file 类型 + interval：周期重读文件，失败保留旧数据。
            let (name, cfg, store) = (name.clone(), cfg.clone(), store.clone());
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(secs));
                match std::fs::read(&p) {
                    Ok(bytes) => match parse_provider_bytes(&bytes, &cfg.format, &cfg.behavior) {
                        Ok(data) => {
                            tracing::debug!("rule-provider {name} reloaded from {}", p.display());
                            store.insert(&name, data);
                        }
                        Err(e) => {
                            tracing::warn!("rule-provider {name} reload parse failed: {e:#}")
                        }
                    },
                    Err(e) => tracing::warn!("rule-provider {name} reload read failed: {e}"),
                }
            });
        }
    }
    pending
}

/// 启动待下载 rule-provider 的后台线程（首轮无缓存立即下载，有缓存等 interval）。
pub fn spawn_rule_downloads(
    pending: Vec<PendingRuleDownload>,
    store: &Arc<RuleProviderStore>,
    _home_dir: &std::path::Path,
    fetcher: Option<ProviderFetcher>,
) {
    for item in pending {
        let PendingRuleDownload {
            name,
            cfg,
            path,
            loaded,
            interval,
        } = item;
        let store = store.clone();
        let fetcher = fetcher.clone();
        std::thread::spawn(move || {
            let mut first = true;
            loop {
                // 首轮：缓存未命中立即下载；缓存已命中则等一个 interval 再刷新。
                if first && loaded {
                    // fallthrough to sleep
                } else {
                    refresh_http_provider(&name, &cfg, &store, path.as_deref(), fetcher.as_ref());
                }
                first = false;
                match interval {
                    Some(secs) => std::thread::sleep(std::time::Duration::from_secs(secs)),
                    None => break,
                }
            }
        });
    }
}

/// 下载一次 http provider 并更新 store；任何失败都保留旧数据。
fn refresh_http_provider(
    name: &str,
    cfg: &crate::config::RuleProviderConfig,
    store: &Arc<RuleProviderStore>,
    path: Option<&std::path::Path>,
    fetcher: Option<&ProviderFetcher>,
) {
    let Some(url) = cfg.url.as_deref() else {
        return;
    };
    let bytes = match cfg.proxy.as_deref().filter(|p| !p.is_empty()) {
        Some(proxy) => match fetcher {
            Some(f) => match f(url, proxy) {
                Some(b) => b,
                None => {
                    tracing::warn!("rule-provider {name} download via proxy {proxy} failed");
                    return;
                }
            },
            None => {
                tracing::warn!(
                    "rule-provider {name} proxy={proxy} set but no fetcher injected; downloading directly"
                );
                match download_direct(url) {
                    Some(b) => b,
                    None => return,
                }
            }
        },
        None => match download_direct(url) {
            Some(b) => b,
            None => return,
        },
    };
    match parse_provider_bytes(&bytes, &cfg.format, &cfg.behavior) {
        Ok(data) => {
            if let Some(p) = path {
                if let Some(parent) = p.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::write(p, &bytes);
            }
            tracing::info!("rule-provider {name} downloaded ({} bytes)", bytes.len());
            store.insert(name, data);
        }
        Err(e) => tracing::warn!("rule-provider {name} parse failed: {e:#}"),
    }
}

fn download_direct(url: &str) -> Option<Vec<u8>> {
    let client = match reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!("rule-provider http client: {e:#}");
            return None;
        }
    };
    let resp = match client.get(url).send().and_then(|r| r.error_for_status()) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("rule-provider download failed: {e:#}");
            return None;
        }
    };
    match resp.bytes() {
        Ok(b) => Some(b.to_vec()),
        Err(e) => {
            tracing::warn!("rule-provider read failed: {e:#}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_mrs(behavior: u8, payload: &[u8]) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(MRS_MAGIC);
        raw.push(behavior);
        raw.extend_from_slice(&1u64.to_be_bytes()); // count
        raw.extend_from_slice(&0u64.to_be_bytes()); // extra_len
        raw.extend_from_slice(payload);
        zstd::encode_all(raw.as_slice(), 0).unwrap()
    }

    #[test]
    fn parse_mrs_ipcidr() {
        let mut payload = vec![1u8]; // version
        payload.extend_from_slice(&1u64.to_be_bytes()); // 1 range
        // 1.0.1.0/24 -> ::ffff:1.0.1.0 .. ::ffff:1.0.1.255
        let mut from = [0u8; 16];
        from[10] = 0xff;
        from[11] = 0xff;
        from[12] = 1;
        from[13] = 0;
        from[14] = 1;
        from[15] = 0;
        let mut to = from;
        to[15] = 255;
        payload.extend_from_slice(&from);
        payload.extend_from_slice(&to);
        let mrs = build_mrs(1, &payload);
        let data = parse_mrs(&mrs, "ipcidr").unwrap();
        let ctx = RouteContext {
            host: "1.0.1.8",
            port: 443,
            src_ip: None,
            in_port: None,
            process: None,
            ..Default::default()
        };
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        assert!(rt.block_on(data.matches(&ctx, "1.0.1.8")));
        let ctx2 = RouteContext {
            host: "1.0.2.8",
            port: 443,
            src_ip: None,
            in_port: None,
            process: None,
            ..Default::default()
        };
        assert!(!rt.block_on(data.matches(&ctx2, "1.0.2.8")));
    }

    #[test]
    fn parse_text_domain_and_yaml_ipcidr() {
        let data = parse_text_ruleset(b"google.com\nyoutube.com\n", "domain", "text").unwrap();
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        assert!(rt.block_on(data.matches(
            &RouteContext {
                host: "www.google.com",
                port: 443,
                src_ip: None,
                in_port: None,
                process: None,
                ..Default::default()
            },
            "www.google.com"
        )));
        let yaml = b"payload:\n  - 10.0.0.0/8\n";
        let data = parse_text_ruleset(yaml, "ipcidr", "yaml").unwrap();
        assert!(matches!(data, RuleSetData::IpCidr(ref r) if r.len() == 1));
    }

    #[test]
    fn matches_domain_sync() {
        let store = RuleProviderStore::new();
        store.insert(
            "cn",
            parse_text_ruleset(b"+.example.cn\nads.example.com\n", "domain", "text").unwrap(),
        );
        store.insert(
            "ips",
            parse_text_ruleset(b"10.0.0.0/8\n", "ipcidr", "text").unwrap(),
        );
        store.insert(
            "cls",
            parse_text_ruleset(
                b"DOMAIN-SUFFIX,google.com\nDOMAIN-KEYWORD,tube\nIP-CIDR,10.0.0.0/8\n",
                "classical",
                "text",
            )
            .unwrap(),
        );
        assert!(store.matches_domain("cn", "www.example.cn"));
        assert!(store.matches_domain("cn", "example.cn"));
        assert!(store.matches_domain("cn", "x.ads.example.com"));
        assert!(!store.matches_domain("cn", "example.com"));
        // ipcidr 类不适用域名匹配；不存在的 provider 返回 false。
        assert!(!store.matches_domain("ips", "www.example.cn"));
        assert!(!store.matches_domain("nope", "www.example.cn"));
        assert!(store.matches_domain("cls", "www.google.com"));
        assert!(store.matches_domain("cls", "m.youtube.com"));
        assert!(!store.matches_domain("cls", "example.org"));
    }

    #[test]
    fn fetcher_download_writes_cache_and_failure_keeps_old() {
        let dir = std::env::temp_dir().join(format!("dance-rp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut configs = HashMap::new();
        configs.insert(
            "cn".to_string(),
            crate::config::RuleProviderConfig {
                kind: "http".to_string(),
                behavior: "domain".to_string(),
                format: "text".to_string(),
                url: Some("https://example.invalid/cn.txt".to_string()),
                path: Some("cn.txt".to_string()),
                interval: None,
                proxy: Some("PROXY".to_string()),
                payload: Vec::new(),
            },
        );
        // fetcher 收到 (url, proxy 名) 并返回规则字节。
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        let fetcher: ProviderFetcher = Arc::new(move |url, proxy| {
            seen2.lock().unwrap().push((url.to_string(), proxy.to_string()));
            Some(b"example.cn\n".to_vec())
        });
        let store = Arc::new(RuleProviderStore::new());
        load_providers_with_fetcher(&configs, &store, &dir, Some(fetcher));
        // 后台线程下载，轮询等待生效。
        for _ in 0..100 {
            if store.matches_domain("cn", "www.example.cn") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(store.matches_domain("cn", "www.example.cn"));
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            [("https://example.invalid/cn.txt".to_string(), "PROXY".to_string())]
        );
        // 下载成功写回 path 缓存。
        assert_eq!(std::fs::read(dir.join("cn.txt")).unwrap(), b"example.cn\n");

        // 再次加载：缓存先读立即可用；fetcher 失败（interval 触发刷新）保留旧数据。
        let mut configs2 = configs.clone();
        configs2.get_mut("cn").unwrap().interval = Some(1);
        let failing: ProviderFetcher = Arc::new(|_, _| None);
        let store2 = Arc::new(RuleProviderStore::new());
        load_providers_with_fetcher(&configs2, &store2, &dir, Some(failing));
        assert!(store2.matches_domain("cn", "www.example.cn"), "cache loaded first");
        std::thread::sleep(std::time::Duration::from_millis(1200));
        assert!(store2.matches_domain("cn", "www.example.cn"), "failure keeps old data");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn interval_refresh_updates_store() {
        let dir = std::env::temp_dir().join(format!("dance-rp-interval-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut configs = HashMap::new();
        configs.insert(
            "p".to_string(),
            crate::config::RuleProviderConfig {
                kind: "http".to_string(),
                behavior: "domain".to_string(),
                format: "text".to_string(),
                url: Some("https://example.invalid/p.txt".to_string()),
                path: None,
                interval: Some(1),
                proxy: Some("PROXY".to_string()),
                payload: Vec::new(),
            },
        );
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls2 = calls.clone();
        let fetcher: ProviderFetcher = Arc::new(move |_, _| {
            let n = calls2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Some(if n == 0 {
                b"one.example\n".to_vec()
            } else {
                b"two.example\n".to_vec()
            })
        });
        let store = Arc::new(RuleProviderStore::new());
        load_providers_with_fetcher(&configs, &store, &dir, Some(fetcher));
        for _ in 0..100 {
            if store.matches_domain("p", "one.example") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(store.matches_domain("p", "one.example"));
        // interval=1s 后刷新为新数据。
        for _ in 0..150 {
            if store.matches_domain("p", "two.example") {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(store.matches_domain("p", "two.example"));
        assert!(!store.matches_domain("p", "one.example"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rank_select_helpers() {
        let bm = [0b0000_1001u64, 0b0000_0010u64];
        assert_eq!(count_zeros(&bm, 4), 2); // 前 4 位 1001 -> 2 个 0
        assert_eq!(select_ith_one(&bm, 0), 0);
        assert_eq!(select_ith_one(&bm, 1), 3);
        assert_eq!(select_ith_one(&bm, 2), 65);
    }
}
