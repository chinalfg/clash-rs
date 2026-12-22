//! clash-rs CLI：一个 Clash 兼容的 Rust 代理内核（教育用途 MVP）。

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let path = std::env::args().nth(1).unwrap_or_else(|| "config.yaml".to_string());
    clash_rs::start_file_blocking(&path)
}
