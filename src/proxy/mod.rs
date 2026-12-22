//! 代理组解析。

use std::collections::{HashMap, HashSet};

use crate::config::{Proxy, ProxyGroup};

/// 把「节点名或组名」递归解析为最终节点。
///
/// MVP 简化：select/url-test/fallback 组均取第一个成员（不做真实测速）。
pub fn resolve_groups(
    name: &str,
    proxies: &HashMap<String, Proxy>,
    groups: &HashMap<String, ProxyGroup>,
) -> anyhow::Result<Proxy> {
    let mut visited = HashSet::new();
    resolve_inner(name, proxies, groups, &mut visited)
}

fn resolve_inner(
    name: &str,
    proxies: &HashMap<String, Proxy>,
    groups: &HashMap<String, ProxyGroup>,
    visited: &mut HashSet<String>,
) -> anyhow::Result<Proxy> {
    if let Some(group) = groups.get(name) {
        if !visited.insert(name.to_string()) {
            anyhow::bail!("proxy group loop detected at {name}");
        }
        let members = group.members();
        let first = members
            .first()
            .ok_or_else(|| anyhow::anyhow!("group {name} has no members"))?;
        let result = resolve_inner(first, proxies, groups, visited);
        visited.remove(name);
        return result;
    }
    proxies
        .get(name)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("proxy not found: {name}"))
}
