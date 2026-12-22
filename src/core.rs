//! 核心调度：连接进来后，路由 → 选节点 → 出站 → 转发。

use std::collections::HashMap;

use tokio::net::TcpStream;

use crate::config::{Config, Proxy, ProxyGroup};
use crate::outbound::{connect_outbound, Target};
use crate::proxy::resolve_groups;
use crate::router::Router;

pub struct Core {
    router: Router,
    proxies: HashMap<String, Proxy>,
    groups: HashMap<String, ProxyGroup>,
}

impl Core {
    pub fn new(cfg: Config) -> Self {
        let mut proxies: HashMap<String, Proxy> = cfg
            .proxies
            .into_iter()
            .map(|p| (p.name().to_string(), p))
            .collect();
        // 内置 DIRECT 出站：规则可直接引用 "DIRECT" 而无需在 proxies 里定义。
        proxies
            .entry("DIRECT".to_string())
            .or_insert_with(|| Proxy::Direct {
                name: "DIRECT".to_string(),
            });
        let groups = cfg
            .proxy_groups
            .into_iter()
            .map(|g| (g.name().to_string(), g))
            .collect();
        let router = Router::new(cfg.rules);
        Self {
            router,
            proxies,
            groups,
        }
    }

    /// 处理一个已建立入站握手的客户端连接。
    pub async fn handle(&self, target: Target, client: TcpStream) -> anyhow::Result<()> {
        let host = target.host.clone();
        let selected = self.router.route(&host).await;
        let proxy = resolve_groups(&selected, &self.proxies, &self.groups)?;

        tracing::debug!("{host} -> {selected}");
        let conn = connect_outbound(&proxy, &target).await?;
        conn.relay(client).await
    }
}
