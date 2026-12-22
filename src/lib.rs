//! clash-rs 库入口。
//!
//! 提供两层能力：
//! - Rust 侧：`start_file_blocking` / `config::Config::from_str`
//! - C ABI 侧：`clashrs_start` / `clashrs_stop` / `clashrs_version`，
//!   供 Android（JNI）等宿主加载 `.so` 后调用。

pub mod config;
pub mod core;
pub mod inbound;
pub mod outbound;
pub mod proxy;
pub mod router;

use std::os::raw::c_char;
use std::ffi::CStr;
use std::sync::{Arc, Mutex};

use tokio::sync::watch;

/// 运行中实例的状态（用于停止与重启）。
struct RuntimeState {
    shutdown: watch::Sender<bool>,
    thread: std::thread::JoinHandle<()>,
}

static STATE: Mutex<Option<RuntimeState>> = Mutex::new(None);

/// 从 YAML 字符串启动内核，成功返回实际监听的端口，失败返回 -1。
///
/// # Safety
/// `config_yaml` 必须是合法的 NUL 结尾 UTF-8 字符串指针，或空指针。
#[no_mangle]
pub extern "C" fn clashrs_start(config_yaml: *const c_char) -> i32 {
    if config_yaml.is_null() {
        return -1;
    }
    let yaml = unsafe { CStr::from_ptr(config_yaml) }.to_string_lossy().to_string();
    match start_inner(&yaml) {
        Ok(port) => port as i32,
        Err(e) => {
            tracing::error!("clashrs_start failed: {e:#}");
            -1
        }
    }
}

/// 停止当前内核实例，成功返回 0。
#[no_mangle]
pub extern "C" fn clashrs_stop() -> i32 {
    stop_inner();
    0
}

/// 返回版本号（指向静态 C 字符串，无需释放）。
#[no_mangle]
pub extern "C" fn clashrs_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr() as *const c_char
}

/// 阻塞式启动（供 CLI 使用）：解析配置文件并运行 accept 循环直到进程退出。
pub fn start_file_blocking(path: &str) -> anyhow::Result<()> {
    let cfg = config::Config::load(path)?;
    run_blocking(cfg)
}

fn start_inner(yaml: &str) -> anyhow::Result<u16> {
    // 先停止旧实例，避免端口冲突。
    stop_inner();

    let cfg = config::Config::from_str(yaml)?;
    let port = cfg.mixed_port;
    let bind_host = if cfg.allow_lan { "0.0.0.0" } else { "127.0.0.1" };

    let (shutdown, rx) = watch::channel(false);
    let thread = std::thread::spawn(move || {
        let rt = match tokio::runtime::Runtime::new() {
            Ok(rt) => rt,
            Err(e) => {
                tracing::error!("tokio runtime init failed: {e:#}");
                return;
            }
        };
        rt.block_on(async move {
            let listener = match tokio::net::TcpListener::bind((bind_host, port)).await {
                Ok(l) => l,
                Err(e) => {
                    tracing::error!("bind {bind_host}:{port} failed: {e:#}");
                    return;
                }
            };
            let core = Arc::new(core::Core::new(cfg));
            tracing::info!("clash-rs listening on {bind_host}:{port}");
            if let Err(e) = inbound::serve_with_shutdown(listener, core, rx).await {
                tracing::warn!("inbound stopped: {e:#}");
            }
        });
    });

    *STATE.lock().unwrap() = Some(RuntimeState { shutdown, thread });
    Ok(port)
}

fn stop_inner() {
    if let Some(state) = STATE.lock().unwrap().take() {
        let _ = state.shutdown.send(true);
        let _ = state.thread.join();
    }
}

fn run_blocking(cfg: config::Config) -> anyhow::Result<()> {
    let port = cfg.mixed_port;
    let mode = cfg.mode.clone();
    let bind_host = if cfg.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind((bind_host, port)).await?;
        tracing::info!("clash-rs listening on {bind_host}:{port} (mode={mode})");
        let core = Arc::new(core::Core::new(cfg));
        inbound::serve(listener, core).await
    })
}

/// Android JNI 入口：对应 `com.github.clashrs.ClashRs` 的 native 方法。
#[cfg(target_os = "android")]
mod android_jni {
    use jni::objects::{JClass, JString};
    use jni::sys::{jint, jstring};
    use jni::JNIEnv;

    #[no_mangle]
    pub extern "system" fn Java_com_github_clashrs_ClashRs_start(
        mut env: JNIEnv<'_>,
        _class: JClass<'_>,
        config: JString<'_>,
    ) -> jint {
        let yaml = match env.get_string(&config) {
            Ok(s) => s.to_string_lossy().to_string(),
            Err(e) => {
                tracing::error!("JNI get_string failed: {e}");
                return -1;
            }
        };
        match super::start_inner(&yaml) {
            Ok(port) => port as jint,
            Err(e) => {
                tracing::error!("JNI start failed: {e:#}");
                -1
            }
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_com_github_clashrs_ClashRs_stop(
        _env: JNIEnv<'_>,
        _class: JClass<'_>,
    ) -> jint {
        super::stop_inner();
        0
    }

    #[no_mangle]
    pub extern "system" fn Java_com_github_clashrs_ClashRs_version(
        env: JNIEnv<'_>,
        _class: JClass<'_>,
    ) -> jstring {
        match env.new_string(env!("CARGO_PKG_VERSION")) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }
}
