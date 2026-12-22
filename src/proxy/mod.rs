//! 代理组解析。

use std::collections::{HashMap, HashSet};

use crate::config::{Proxy, ProxyGroup};

/// 把「节点名或组名」递归解析为最终节点（默认取每组第一个成员）。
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
    let mut visited = HashSet::new();
    resolve_inner(name, proxies, groups, selected, &mut visited)
}

fn resolve_inner(
    name: &str,
    proxies: &HashMap<String, Proxy>,
    groups: &HashMap<String, ProxyGroup>,
    selected: &HashMap<String, String>,
    visited: &mut HashSet<String>,
) -> anyhow::Result<Proxy> {
    if let Some(group) = groups.get(name) {
        if !visited.insert(name.to_string()) {
            anyhow::bail!("proxy group loop detected at {name}");
        }
        let pick = selected
            .get(name)
            .cloned()
            .or_else(|| group.members().first().cloned())
            .ok_or_else(|| anyhow::anyhow!("group {name} has no members"))?;
        let result = resolve_inner(&pick, proxies, groups, selected, visited);
        visited.remove(name);
        return result;
    }
    proxies
        .get(name)
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("proxy not found: {name}"))
}
