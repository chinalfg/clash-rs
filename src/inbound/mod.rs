//! 入站监听：mixed 端口，自动识别 SOCKS5 与 HTTP。

pub mod http;
pub mod socks5;

use std::sync::Arc;

use tokio::net::{TcpListener, TcpStream};

use crate::core::Core;

/// 启动 mixed 入站监听循环。
pub async fn serve(listener: TcpListener, core: Arc<Core>) -> anyhow::Result<()> {
    loop {
        let (stream, addr) = listener.accept().await?;
        let core = core.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_connection(stream, core).await {
                // 客户端正常关闭（RST/EOF/断管）不算错误，降级为 debug。
                let msg = e.to_string();
                if msg.contains("reset by peer") || msg.contains("broken pipe") {
                    tracing::debug!(%addr, "connection closed: {msg}");
                } else {
                    tracing::warn!(%addr, "inbound error: {e:#}");
                }
            }
        });
    }
}

/// 根据首字节区分协议：0x05 为 SOCKS5，其余按 HTTP 处理。
async fn handle_connection(stream: TcpStream, core: Arc<Core>) -> anyhow::Result<()> {
    let mut first = [0u8; 1];
    let n = stream.peek(&mut first).await?;
    if n == 0 {
        return Ok(());
    }
    if first[0] == 0x05 {
        socks5::handle(stream, core).await
    } else {
        http::handle(stream, core).await
    }
}
