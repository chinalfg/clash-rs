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

    let mut config_file: Option<std::path::PathBuf> = None;
    let mut home_dir: Option<std::path::PathBuf> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-d" | "--directory" => {
                if let Some(v) = args.get(i + 1) {
                    home_dir = Some(std::path::PathBuf::from(v));
                }
                i += 2;
            }
            "-f" | "--config-file" => {
                if let Some(v) = args.get(i + 1) {
                    config_file = Some(std::path::PathBuf::from(v));
                }
                i += 2;
            }
            other if !other.starts_with('-') => {
                config_file = Some(std::path::PathBuf::from(other));
                i += 1;
            }
            _ => i += 1,
        }
    }
    let path = config_file.unwrap_or_else(|| std::path::PathBuf::from("config.yaml"));
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()?.join(path)
    };
    if let Some(dir) = home_dir {
        let _ = std::fs::create_dir_all(&dir);
        if let Err(e) = std::env::set_current_dir(&dir) {
            tracing::warn!("set working directory to {} failed: {e}", dir.display());
        }
    }
    let text = std::fs::read_to_string(&path)?;
    clash_rs::run_standalone(&text)
}
