//! UDP 转发引擎：供 SOCKS5 UDP ASSOCIATE 与 TUN 入站复用。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::Mutex;

use crate::config::resolve_host;
use crate::outbound::Target;

/// 回包投递器：SOCKS5 发回客户端 UDP socket，TUN 写回原始 fd。
pub type UdpSink = Arc<dyn Fn(Vec<u8>) + Send + Sync + 'static>;

/// 每个客户端五元组对应的上游 UDP 会话。
struct Session {
    upstream: Arc<UdpSocket>,
    target: SocketAddr,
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
        key: SocketAddr,
        sink: UdpSink,
        target: &Target,
        payload: &[u8],
        wrap_response: F,
    ) -> anyhow::Result<()>
    where
        F: Fn(&[u8], &Target) -> Vec<u8> + Send + Sync + 'static,
    {
        let dest = resolve_target(target).await?;
        let mut map = self.map.lock().await;
        let needs_new = match map.get(&key) {
            Some(s) => s.target != dest,
            None => true,
        };
        if needs_new {
            let upstream = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
            map.insert(
                key,
                Session {
                    upstream: upstream.clone(),
                    target: dest,
                },
            );
            let up = upstream.clone();
            let t = target.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65535];
                loop {
                    let (n, _) = match up.recv_from(&mut buf).await {
                        Ok(v) => v,
                        Err(_) => break,
                    };
                    sink(wrap_response(&buf[..n], &t));
                }
            });
        }
        let session = map.get(&key).unwrap();
        session.upstream.send_to(payload, dest).await?;
        Ok(())
    }

    pub async fn clear(&self) {
        self.map.lock().await.clear();
    }
}

async fn resolve_target(target: &Target) -> anyhow::Result<SocketAddr> {
    let ip = resolve_host(&target.host).await?;
    Ok(SocketAddr::new(ip, target.port))
}
