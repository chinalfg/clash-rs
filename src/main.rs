//! clash-rs CLI：兼容 App 外部内核契约 `-d <dir> -f <yaml>` 与 `-v`。

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "-v" || a == "--version") {
        println!("clash-rs {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let mut config_file: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--directory" => {
                i += 2; // 配置目录由 App 注入，当前内核不依赖相对路径
            }
            "-f" | "--config-file" => {
                if let Some(v) = args.get(i + 1) {
                    config_file = Some(v.clone());
                }
                i += 2;
            }
            other if !other.starts_with('-') => {
                config_file = Some(other.to_string());
                i += 1;
            }
            _ => i += 1,
        }
    }
    let path = config_file.unwrap_or_else(|| "config.yaml".to_string());
    let text = std::fs::read_to_string(&path)?;
    clash_rs::run_standalone(&text)
}
