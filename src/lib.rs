//! dance-rs 库入口。
//!
//! 提供两层能力：
//! - Rust 侧：`start_file_blocking` / `config::Config::from_str`
//! - C ABI 侧：`clashrs_start` / `clashrs_stop` / `clashrs_attach_tun` / `clashrs_version`
//! - Android JNI 侧：`com.github.clashrs.ClashRs` 的 native 方法

pub mod config;
pub mod controller;
pub mod core;
pub mod dns;
pub mod inbound;
pub mod logs;
pub mod net;
pub mod outbound;
pub mod provider;
pub mod proxy;
pub mod router;
pub mod sniffer;
pub mod tun;
pub mod udp;

use std::ffi::CStr;
use std::os::raw::c_char;
use std::sync::{Arc, Mutex};

use tokio::sync::watch;

/// 运行中实例的状态（用于停止与重启）。
struct RuntimeState {
    shutdown: watch::Sender<bool>,
    tun_shutdown: Option<watch::Sender<bool>>,
    rt: Arc<tokio::runtime::Runtime>,
    core: Arc<core::Core>,
    thread: std::thread::JoinHandle<()>,
}

static STATE: Mutex<Option<RuntimeState>> = Mutex::new(None);

/// 绑定 mixed 入站监听：allow-lan + ipv6 时用 `[::]:port` 双栈，失败回退 IPv4。
async fn bind_listener(
    bind_host: &str,
    port: u16,
    ipv6: bool,
) -> anyhow::Result<tokio::net::TcpListener> {
    if bind_host == "0.0.0.0" && ipv6 {
        match net::bind_tcp_dual(port) {
            Ok(l) => return Ok(l),
            Err(e) => tracing::warn!("dual-stack listen on {port} failed: {e}"),
        }
    }
    Ok(tokio::net::TcpListener::bind((bind_host, port)).await?)
}

/// 周期把分配器空闲页还给系统：长跑峰值 RSS 不回落是内存虚高主因之一。
/// 每 60 秒 malloc_trim 一次，全进程只起一个线程。
fn spawn_memory_trim() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        std::thread::Builder::new()
            .name("malloc-trim".into())
            .spawn(|| loop {
                std::thread::sleep(std::time::Duration::from_secs(60));
                // Android bionic 无 malloc_trim，用 mallopt(M_PURGE_ALL) 立即归还空闲页；
                // Linux glibc 用 malloc_trim。两者都直接声明，避免 libc crate 覆盖差异。
                #[cfg(target_os = "android")]
                unsafe {
                    // mallopt 是 API 26+ 符号、链接期目标是 24，运行时 dlsym 取，
                    // 老系统取不到就跳过，不影响启动。
                    type MalloptFn = unsafe extern "C" fn(i32, i32) -> i32;
                    static MALLOPT: std::sync::OnceLock<Option<MalloptFn>> =
                        std::sync::OnceLock::new();
                    let f = MALLOPT.get_or_init(|| {
                        let sym = libc::dlsym(
                            libc::RTLD_DEFAULT,
                            b"mallopt\0".as_ptr() as *const libc::c_char,
                        );
                        if sym.is_null() {
                            None
                        } else {
                            Some(std::mem::transmute::<*mut libc::c_void, MalloptFn>(sym))
                        }
                    });
                    if let Some(mallopt) = f {
                        mallopt(-104, 0); // M_PURGE_ALL
                    }
                }
                #[cfg(all(unix, not(target_os = "android")))]
                unsafe {
                    extern "C" {
                        fn malloc_trim(pad: usize) -> i32;
                    }
                    malloc_trim(0);
                }
            })
            .ok();
    });
}

/// 构建 tokio 运行时：固定 2 个 worker，降低移动端线程栈与分配器占用。
fn build_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
}

fn ffi_guard<F: FnOnce() -> i32>(f: F) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or_else(|_| {
        tracing::error!("FFI panic caught");
        -1
    })
}

/// 从 YAML 字符串启动内核，成功返回实际监听的端口，失败返回 -1。
///
/// # Safety
/// `config_yaml` 必须是合法的 NUL 结尾 UTF-8 字符串指针，或空指针。
#[no_mangle]
pub extern "C" fn clashrs_start(config_yaml: *const c_char) -> i32 {
    ffi_guard(|| clashrs_start_impl(config_yaml))
}
fn clashrs_start_impl(config_yaml: *const c_char) -> i32 {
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

/// 接管 Android VpnService 的 tun fd，成功返回 0。
#[no_mangle]
pub extern "C" fn clashrs_attach_tun(fd: i32) -> i32 {
    ffi_guard(|| match attach_tun_inner(fd) {
        Ok(()) => 0,
        Err(e) => {
            tracing::error!("clashrs_attach_tun failed: {e:#}");
            -1
        }
    })
}

/// 停止当前内核实例，成功返回 0。
#[no_mangle]
pub extern "C" fn clashrs_stop() -> i32 {
    ffi_guard(|| { stop_inner(); 0 })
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

/// 独立进程模式（App 外部内核契约）：从配置启动 mixed 入站、控制接口与 TUN fd。
pub fn run_standalone(yaml: &str) -> anyhow::Result<()> {
    logs::init_tracing();
    spawn_memory_trim();
    let cfg = config::Config::from_str(yaml)?;
    let mixed_port = cfg.mixed_port;
    let bind_host = if cfg.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let ipv6 = cfg.ipv6;
    let controller = cfg.external_controller.clone();
    let secret = cfg.secret.clone();
    let tun_fd = cfg.tun.as_ref().and_then(|t| t.enable.then_some(t.file_descriptor)).flatten();
    let dns_cfg = cfg.dns.clone();

    let rt = build_runtime()?;
    rt.block_on(async move {
        let dns_state = if dns_cfg.enable {
            match dns::start(dns_cfg).await {
                Ok((state, _handle)) => Some(state),
                Err(e) => {
                    tracing::warn!("dns init failed: {e:#}");
                    None
                }
            }
        } else {
            None
        };
        let core = Arc::new(core::Core::new(cfg, dns_state));
        if let Some(state) = &core.dns_state {
            state.set_core(Arc::downgrade(&core));
        }
        let (shutdown, rx) = watch::channel(false);
        // controller 先于入站/TUN 启动并同步监听：App 以 /version 判就绪，
        // provider 后台填充不阻塞控制接口（启动秒就绪）。
        if let Some(addr) = controller {
            controller::spawn(&addr, secret, core.clone(), shutdown.subscribe())?;
        }
        core.spawn_health_checks();

        let listener = bind_listener(bind_host, mixed_port, ipv6).await?;
        tracing::info!("dance-rs listening on {bind_host}:{mixed_port} (ipv6={ipv6})");
        let core_in = core.clone();
        tokio::spawn(async move {
            if let Err(e) = inbound::serve_with_shutdown(listener, core_in, rx).await {
                tracing::warn!("inbound stopped: {e:#}");
            }
        });

        if let Some(fd) = tun_fd {
            let (tun_tx, tun_rx) = watch::channel(false);
            tun::attach(fd, core.clone(), tun_rx)?;
            // 保持 tun_tx 存活直到进程退出
            std::mem::forget(tun_tx);
        }

        tracing::info!("dance-rs ready (v{})", env!("CARGO_PKG_VERSION"));
        std::future::pending::<()>().await;
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    })
}

fn start_inner(yaml: &str) -> anyhow::Result<u16> {
    logs::init_tracing();
    spawn_memory_trim();
    stop_inner();

    let cfg = config::Config::from_str(yaml)?;
    let port = cfg.mixed_port;
    let bind_host = if cfg.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let ipv6 = cfg.ipv6;

    let rt = Arc::new(build_runtime()?);
    let dns_state = if cfg.dns.enable {
        match rt.block_on(async { dns::start(cfg.dns.clone()).await }) {
            Ok((state, _handle)) => Some(state),
            Err(e) => {
                tracing::warn!("dns init failed: {e:#}");
                None
            }
        }
    } else {
        None
    };
    let core = Arc::new(core::Core::new(cfg, dns_state));
    if let Some(state) = &core.dns_state {
        state.set_core(Arc::downgrade(&core));
    }

    let (shutdown, rx) = watch::channel(false);
    let rt_clone = rt.clone();
    let core_clone = core.clone();
    let thread = std::thread::spawn(move || {
        rt_clone.block_on(async move {
            core_clone.spawn_health_checks();
            let listener = match bind_listener(bind_host, port, ipv6).await {
                Ok(l) => l,
                Err(e) => {
                    tracing::error!("bind {bind_host}:{port} failed: {e:#}");
                    return;
                }
            };
            tracing::info!("dance-rs listening on {bind_host}:{port} (ipv6={ipv6})");
            if let Err(e) = inbound::serve_with_shutdown(listener, core_clone, rx).await {
                tracing::warn!("inbound stopped: {e:#}");
            }
        });
    });

    *STATE.lock().unwrap_or_else(|e| e.into_inner()) = Some(RuntimeState {
        shutdown,
        tun_shutdown: None,
        rt,
        core,
        thread,
    });
    Ok(port)
}

fn attach_tun_inner(fd: i32) -> anyhow::Result<()> {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let state = guard
        .as_mut()
        .ok_or_else(|| anyhow::anyhow!("core not running"))?;
    let (tx, rx) = watch::channel(false);
    let _enter = state.rt.enter();
    tun::attach(fd, state.core.clone(), rx)?;
    drop(_enter);
    state.tun_shutdown = Some(tx);
    Ok(())
}

fn stop_inner() {
    if let Some(state) = STATE.lock().unwrap_or_else(|e| e.into_inner()).take() {
        let _ = state.shutdown.send(true);
        if let Some(tun_tx) = state.tun_shutdown {
            let _ = tun_tx.send(true);
        }
        let _ = state.thread.join();
    }
}

fn run_blocking(cfg: config::Config) -> anyhow::Result<()> {
    let port = cfg.mixed_port;
    let mode = cfg.mode.clone();
    let bind_host = if cfg.allow_lan { "0.0.0.0" } else { "127.0.0.1" };
    let ipv6 = cfg.ipv6;
    let rt = build_runtime()?;
    rt.block_on(async move {
        let dns_state = if cfg.dns.enable {
            match dns::start(cfg.dns.clone()).await {
                Ok((state, _handle)) => Some(state),
                Err(e) => {
                    tracing::warn!("dns init failed: {e:#}");
                    None
                }
            }
        } else {
            None
        };
        let listener = bind_listener(bind_host, port, ipv6).await?;
        tracing::info!("dance-rs listening on {bind_host}:{port} (mode={mode}, ipv6={ipv6})");
        let core = Arc::new(core::Core::new(cfg, dns_state));
        if let Some(state) = &core.dns_state {
            state.set_core(Arc::downgrade(&core));
        }
        core.spawn_health_checks();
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
        super::ffi_guard(|| {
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
        })
    }

    #[no_mangle]
    pub extern "system" fn Java_com_github_clashrs_ClashRs_startWithTun(
        mut env: JNIEnv<'_>,
        _class: JClass<'_>,
        config: JString<'_>,
        tun_fd: jint,
    ) -> jint {
        super::ffi_guard(|| {
        let yaml = match env.get_string(&config) {
            Ok(s) => s.to_string_lossy().to_string(),
            Err(e) => {
                tracing::error!("JNI get_string failed: {e}");
                return -1;
            }
        };
        match super::start_inner(&yaml) {
            Ok(port) => match super::attach_tun_inner(tun_fd) {
                Ok(()) => port as jint,
                Err(e) => {
                    tracing::error!("JNI startWithTun attach failed: {e:#}");
                    super::stop_inner();
                    -1
                }
            },
            Err(e) => {
                tracing::error!("JNI startWithTun failed: {e:#}");
                -1
            }
        }
        })
    }

    #[no_mangle]
    pub extern "system" fn Java_com_github_clashrs_ClashRs_stop(
        _env: JNIEnv<'_>,
        _class: JClass<'_>,
    ) -> jint {
        super::ffi_guard(|| { super::stop_inner(); 0 })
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
