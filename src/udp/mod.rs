//! UDP 转发引擎：供 SOCKS5 UDP ASSOCIATE 与 TUN 入站复用，按路由规则走代理出站。

pub mod proxy;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, Mutex};

use crate::config::{resolve_host, Proxy};
use crate::core::Core;
use crate::outbound::Target;

/// 回包投递器：SOCKS5 发回客户端 UDP socket，TUN 写回原始 fd。
pub type UdpSink = Arc<dyn Fn(Vec<u8>) + Send + Sync + 'static>;
pub type WrapResponse = Arc<dyn Fn(&[u8], &Target) -> Vec<u8> + Send + Sync + 'static>;

enum Upstream {
    Direct {
        upstream: Arc<UdpSocket>,
        dest: SocketAddr,
    },
    Proxied {
        tx: mpsc::UnboundedSender<Vec<u8>>,
    },
}

/// 空闲 UDP 会话超时；超时后释放上游 socket / 中继任务。
const SESSION_IDLE: Duration = Duration::from_secs(60);

/// 每个客户端五元组对应的上游 UDP 会话。
struct Session {
    target: (String, u16),
    upstream: Upstream,
    last_used: Instant,
}

/// UDP 会话表：按客户端地址隔离上游 socket，保证回包准确投递。
#[derive(Default)]
pub struct UdpSessions {
    map: Mutex<HashMap<SocketAddr, Session>>,
}

impl UdpSessions {
    pub fn new() -> Self {
        Self::default()
    }

    /// 发送一个 UDP 数据报，并按需启动回包任务。
    ///
    /// `wrap_response` 把上游回包封装成客户端期望的格式；
    /// `sink` 负责把封装后的数据投递给客户端。
    pub async fn send<F>(
        &self,
        core: &Arc<Core>,
        key: SocketAddr,
        sink: UdpSink,
        target: &Target,
        payload: &[u8],
        wrap_response: F,
    ) -> anyhow::Result<()>
    where
        F: Fn(&[u8], &Target) -> Vec<u8> + Send + Sync + 'static,
    {
        let tkey = (target.host.clone(), target.port);
        {
            let mut map = self.map.lock().await;
            map.retain(|_, s| s.last_used.elapsed() < SESSION_IDLE);
            if let Some(s) = map.get_mut(&key) {
                if s.target == tkey {
                    s.last_used = Instant::now();
                    return match &s.upstream {
                        Upstream::Direct { upstream, dest } => {
                            upstream.send_to(payload, *dest).await?;
                            Ok(())
                        }
                        Upstream::Proxied { tx } => {
                            tx.send(payload.to_vec()).ok();
                            Ok(())
                        }
                    };
                }
            }
        }

        let proxy = core.select_proxy_for(target, None).await?;
        let wrap: WrapResponse = Arc::new(wrap_response);
        let upstream = match &proxy {
            Proxy::Direct { .. } | Proxy::Dns { .. } => {
                let ip = resolve_host(&target.host).await?;
                let dest = SocketAddr::new(ip, target.port);
                let upstream = Arc::new(crate::net::bind_udp_for(dest).await?);
                let up = upstream.clone();
                let t = target.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65535];
                    loop {
                        let (n, _) = match up.recv_from(&mut buf).await {
                            Ok(v) => v,
                            Err(_) => break,
                        };
                        sink(wrap(&buf[..n], &t));
                    }
                });
                Upstream::Direct { upstream, dest }
            }
            other => match proxy::spawn_proxy_session(
                other.clone(),
                target.clone(),
                sink.clone(),
                wrap.clone(),
            )
            .await
            {
                Ok(tx) => Upstream::Proxied { tx },
                Err(e) => {
                    // 代理节点不支持 UDP 中继时直接丢弃，不能回退直连：
                    // 直连既会泄漏流量，又会触发系统 DNS 查询阻塞在 TUN 循环里。
                    tracing::debug!("udp over {} unavailable: {}", other.name(), e);
                    anyhow::bail!("udp over {} unavailable: {e}", other.name());
                }
            },
        };

        let (direct, proxied) = {
            let mut map = self.map.lock().await;
            map.insert(
                key,
                Session {
                    target: tkey,
                    upstream,
                    last_used: Instant::now(),
                },
            );
            match map.get(&key).map(|s| &s.upstream) {
                Some(Upstream::Direct { upstream, dest }) => {
                    (Some((upstream.clone(), *dest)), None)
                }
                Some(Upstream::Proxied { tx }) => (None, Some(tx.clone())),
                None => (None, None),
            }
        };
        if let Some((upstream, dest)) = direct {
            upstream.send_to(payload, dest).await?;
        } else if let Some(tx) = proxied {
            tx.send(payload.to_vec()).ok();
        }
        Ok(())
    }

    pub async fn clear(&self) {
        self.map.lock().await.clear();
    }
}
