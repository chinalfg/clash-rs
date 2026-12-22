//! 核心调度：连接进来后，路由 → 选节点 → 出站 → 转发。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use tokio::net::TcpStream;

use crate::config::{Config, Proxy, ProxyGroup};
use crate::dns::DnsState;
use crate::outbound::{connect_outbound, OutboundConn, Target};
use crate::proxy::resolve_groups;
use crate::udp::UdpSessions;
use crate::router::{RouteContext, Router};

pub struct Core {
    router: Router,
    proxies: HashMap<String, Proxy>,
    groups: HashMap<String, ProxyGroup>,
    /// DNS 共享状态（fake-ip 映射还原）。
    pub dns_state: Option<Arc<DnsState>>,
    /// UDP 会话表（SOCKS5 UDP ASSOCIATE / TUN 共用）。
    pub udp_sessions: Arc<UdpSessions>,
}

impl Core {
    pub fn new(cfg: Config, dns_state: Option<Arc<DnsState>>) -> Self {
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
            dns_state,
            udp_sessions: Arc::new(UdpSessions::new()),
        }
    }

    /// 按路由规则建立到目标出站连接（REJECT 返回错误）。
    pub async fn connect_target(
        &self,
        target: &Target,
        src_ip: Option<IpAddr>,
    ) -> anyhow::Result<OutboundConn> {
        let ctx = RouteContext {
            host: &target.host,
            port: target.port,
            src_ip,
        };
        let selected = self.router.route(&ctx).await;
        if selected.eq_ignore_ascii_case("REJECT") {
            anyhow::bail!("rejected by rule: {}:{}", target.host, target.port);
        }
        let proxy = resolve_groups(&selected, &self.proxies, &self.groups)?;
        tracing::debug!("{}:{} -> {selected}", target.host, target.port);
        connect_outbound(&proxy, target).await
    }

    /// 处理一个已建立入站握手的客户端连接。
    pub async fn handle(&self, target: Target, client: TcpStream) -> anyhow::Result<()> {
        let src_ip = client.peer_addr().ok().map(|a| a.ip());
        let conn = self.connect_target(&target, src_ip).await?;
        conn.relay(client).await
    }
}
