//! clash-rs：一个 Clash 兼容的 Rust 代理内核（教育用途 MVP）。

mod config;
mod core;
mod inbound;
mod outbound;
mod proxy;
mod router;

use std::sync::Arc;

use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let path = std::env::args().nth(1).unwrap_or_else(|| "config.yaml".to_string());
    let cfg = config::Config::load(&path)?;

    let bind_host = if cfg.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let port = cfg.mixed_port;
    let listener = TcpListener::bind((bind_host, port)).await?;
    tracing::info!("clash-rs listening on {bind_host}:{port} (mode={})", cfg.mode);

    let core = Arc::new(core::Core::new(cfg));
    inbound::serve(listener, core).await
}
