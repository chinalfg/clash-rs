//! 内核日志环形缓冲 + 广播，供 external-controller 的 /logs 流式接口使用。
//!
//! tracing 的 fmt 输出经自定义 MakeWriter 同时写 stderr 与本缓冲，
//! 这样 CLI/Android 两种形态都能拿到日志。

use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

use tokio::sync::broadcast;

const MAX_LINES: usize = 512;

#[derive(Debug, Clone)]
pub struct LogLine {
    /// debug / info / warning / error（mihomo /logs 的 type 字段取值）。
    pub level: String,
    pub payload: String,
}

struct LogHub {
    ring: Mutex<VecDeque<LogLine>>,
    tx: broadcast::Sender<LogLine>,
}

fn hub() -> &'static LogHub {
    static HUB: OnceLock<LogHub> = OnceLock::new();
    HUB.get_or_init(|| LogHub {
        ring: Mutex::new(VecDeque::with_capacity(MAX_LINES)),
        tx: broadcast::channel(256).0,
    })
}

/// 写入一条日志（level 用 mihomo 风格：debug/info/warning/error）。
pub fn push(level: &str, payload: String) {
    let line = LogLine {
        level: level.to_string(),
        payload,
    };
    if let Ok(mut ring) = hub().ring.lock() {
        if ring.len() >= MAX_LINES {
            ring.pop_front();
        }
        ring.push_back(line.clone());
    }
    let _ = hub().tx.send(line);
}

/// 最近的日志快照（按 level 过滤，level 为最低级别）。
pub fn recent(min_level: &str) -> Vec<LogLine> {
    let min = level_rank(min_level);
    match hub().ring.lock() {
        Ok(ring) => ring
            .iter()
            .filter(|l| level_rank(&l.level) >= min)
            .cloned()
            .collect(),
        Err(_) => Vec::new(),
    }
}

pub fn subscribe() -> broadcast::Receiver<LogLine> {
    hub().tx.subscribe()
}

pub fn level_rank(level: &str) -> u8 {
    match level.to_ascii_lowercase().as_str() {
        "debug" => 0,
        "info" => 1,
        "warning" | "warn" => 2,
        "error" => 3,
        _ => 1,
    }
}

/// tracing fmt 的 MakeWriter：每行同时写 stderr 与日志缓冲。
#[derive(Clone, Copy)]
pub struct LogMakeWriter;

pub struct LogWriter {
    buf: Vec<u8>,
}

impl Write for LogWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let _ = std::io::stderr().write_all(data);
        self.buf.extend_from_slice(data);
        while let Some(pos) = self.buf.iter().position(|b| *b == b'\n') {
            let raw: Vec<u8> = self.buf.drain(..=pos).collect();
            let text = strip_ansi(&String::from_utf8_lossy(&raw))
                .trim()
                .to_string();
            if !text.is_empty() {
                push(detect_level(&text), text);
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        std::io::stderr().flush()
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogMakeWriter {
    type Writer = LogWriter;

    fn make_writer(&'a self) -> Self::Writer {
        LogWriter { buf: Vec::new() }
    }
}

/// 去掉 ANSI 颜色转义，/logs payload 保持纯文本。
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // CSI 序列：ESC [ ... 字母
            let mut it = chars.by_ref();
            if it.next() == Some('[') {
                for c2 in it {
                    if c2.is_ascii_alphabetic() {
                        break;
                    }
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn detect_level(line: &str) -> &'static str {
    // tracing fmt 默认格式含大写级别词，如 `2026-.. INFO dance_rs::core: ...`。
    for (needle, level) in [
        (" ERROR ", "error"),
        (" WARN ", "warning"),
        (" INFO ", "info"),
        (" DEBUG ", "debug"),
        (" TRACE ", "debug"),
    ] {
        if line.contains(needle) {
            return level;
        }
    }
    "info"
}

/// 当前日志级别（mihomo 语义）：0 silent / 1 error / 2 warning / 3 info / 4 debug。
static LOG_LEVEL: AtomicUsize = AtomicUsize::new(3);

fn parse_level(level: &str) -> Option<usize> {
    match level.trim().to_ascii_lowercase().as_str() {
        "silent" | "off" => Some(0),
        "error" => Some(1),
        "warning" | "warn" => Some(2),
        "info" => Some(3),
        "debug" | "trace" => Some(4),
        _ => None,
    }
}

/// 设置日志级别（配置 log-level 与 PATCH /configs 共用），非法值忽略。
/// 返回是否生效。
pub fn set_log_level(level: &str) -> bool {
    match parse_level(level) {
        Some(v) => {
            LOG_LEVEL.store(v, Ordering::Relaxed);
            true
        }
        None => false,
    }
}

/// 当前日志级别名（mihomo 写法，供 /configs 返回）。
pub fn current_log_level() -> &'static str {
    match LOG_LEVEL.load(Ordering::Relaxed) {
        0 => "silent",
        1 => "error",
        2 => "warning",
        4 => "debug",
        _ => "info",
    }
}

/// 动态级别过滤层：每次事件按 LOG_LEVEL 判断，PATCH 改级别立即生效。
struct DynamicLevel;

impl<S: tracing::Subscriber> tracing_subscriber::layer::Filter<S> for DynamicLevel {
    fn enabled(
        &self,
        metadata: &tracing::Metadata<'_>,
        _ctx: &tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        let rank = match *metadata.level() {
            tracing::Level::ERROR => 1,
            tracing::Level::WARN => 2,
            tracing::Level::INFO => 3,
            tracing::Level::DEBUG | tracing::Level::TRACE => 4,
        };
        rank <= LOG_LEVEL.load(Ordering::Relaxed)
    }
}

/// 初始化 tracing：fmt 输出进日志缓冲，级别由配置 log-level 动态控制。
/// 重复调用安全（try_init）。RUST_LOG 若设置则作为初始级别（配置加载后覆盖）。
pub fn init_tracing() {
    if let Ok(env) = std::env::var("RUST_LOG") {
        // 只认纯级别词（如 RUST_LOG=debug）；复杂过滤表达式忽略，默认 info。
        let _ = set_log_level(&env);
    }
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::Layer as _;
    use tracing_subscriber::util::SubscriberInitExt;
    let _ = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(LogMakeWriter)
                .with_filter(DynamicLevel),
        )
        .try_init();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_and_level_filter() {
        push("debug", "d1".into());
        push("info", "i1".into());
        push("error", "e1".into());
        let infos = recent("info");
        assert!(infos.iter().any(|l| l.payload == "i1"));
        assert!(infos.iter().any(|l| l.payload == "e1"));
        assert!(!infos.iter().any(|l| l.payload == "d1"));
    }

    #[test]
    fn set_and_current_log_level() {
        assert!(set_log_level("error"));
        assert_eq!(current_log_level(), "error");
        assert!(set_log_level("Warning"));
        assert_eq!(current_log_level(), "warning");
        assert!(set_log_level("silent"));
        assert_eq!(current_log_level(), "silent");
        assert!(!set_log_level("bogus"));
        assert_eq!(current_log_level(), "silent");
        assert!(set_log_level("info"));
        assert_eq!(current_log_level(), "info");
    }
}
