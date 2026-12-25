//! 核心调度：连接进来后，路由 → 选节点 → 出站 → 转发。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::config::{Config, Proxy, ProxyGroup, ProxyProviderConfig, RuleKind, SnifferConfig};
use crate::dns::DnsState;
use crate::outbound::{connect_outbound, connect_relay, OutboundConn, Target};
use crate::provider::ProviderState;
use crate::proxy::{expand_members, resolve, ExpandInputs, HealthStore, PickContext, Resolved};
use crate::udp::UdpSessions;
use crate::router::{RouteContext, Router};

/// 进程级流量统计（单内核实例）。
pub static TRAFFIC: TrafficStats = TrafficStats::new();

pub struct TrafficStats {
    up: AtomicU64,
    down: AtomicU64,
    active: AtomicUsize,
}

impl TrafficStats {
    pub const fn new() -> Self {
        Self {
            up: AtomicU64::new(0),
            down: AtomicU64::new(0),
            active: AtomicUsize::new(0),
        }
    }

    pub fn add_up(&self, n: u64) {
        self.up.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_down(&self, n: u64) {
        self.down.fetch_add(n, Ordering::Relaxed);
    }

    pub fn conn_open(&self) {
        self.active.fetch_add(1, Ordering::Relaxed);
    }

    pub fn conn_close(&self) {
        let _ = self.active.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
            Some(v.saturating_sub(1))
        });
    }

    pub fn totals(&self) -> (u64, u64, usize) {
        (
            self.up.load(Ordering::Relaxed),
            self.down.load(Ordering::Relaxed),
            self.active.load(Ordering::Relaxed),
        )
    }
}

// ------------------------------------------------------------------ 活跃连接表

/// 一条活跃连接（/connections 与 App 实时会话的数据来源）。
pub struct ActiveConnection {
    pub id: u64,
    pub host: String,
    pub port: u16,
    pub inbound: String,
    pub source_ip: Option<IpAddr>,
    pub sniff_host: Option<String>,
    pub dns_mode: Option<String>,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    pub start_ms: u64,
    upload: AtomicU64,
    download: AtomicU64,
    closed: AtomicBool,
}

impl ActiveConnection {
    fn to_json(&self) -> Value {
        let dest_ip = if self.host.parse::<IpAddr>().is_ok() {
            self.host.clone()
        } else {
            String::new()
        };
        json!({
            "id": self.id.to_string(),
            "metadata": {
                "network": "tcp",
                "type": self.inbound,
                "sourceIP": self.source_ip.map(|ip| ip.to_string()).unwrap_or_default(),
                "sourcePort": "",
                "destinationIP": dest_ip,
                "destinationPort": self.port.to_string(),
                "host": self.host,
                "process": "",
                "dnsMode": self.dns_mode.clone().unwrap_or_default(),
                "sniffHost": self.sniff_host.clone().unwrap_or_default(),
                "inboundName": self.inbound,
            },
            "upload": self.upload.load(Ordering::Relaxed),
            "download": self.download.load(Ordering::Relaxed),
            "start": self.start_ms,
            "chains": self.chains,
            "rule": self.rule,
            "rulePayload": self.rule_payload,
        })
    }
}

struct ConnRegistry {
    next_id: AtomicU64,
    conns: Mutex<HashMap<u64, Arc<ActiveConnection>>>,
}

fn conn_registry() -> &'static ConnRegistry {
    static REG: OnceLock<ConnRegistry> = OnceLock::new();
    REG.get_or_init(|| ConnRegistry {
        next_id: AtomicU64::new(1),
        conns: Mutex::new(HashMap::new()),
    })
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[allow(clippy::too_many_arguments)]
fn open_connection(
    host: String,
    port: u16,
    inbound: &str,
    source_ip: Option<IpAddr>,
    sniff_host: Option<String>,
    dns_mode: Option<String>,
    rule: String,
    rule_payload: String,
    chains: Vec<String>,
) -> Arc<ActiveConnection> {
    let reg = conn_registry();
    let id = reg.next_id.fetch_add(1, Ordering::Relaxed);
    let conn = Arc::new(ActiveConnection {
        id,
        host,
        port,
        inbound: inbound.to_string(),
        source_ip,
        sniff_host,
        dns_mode,
        rule,
        rule_payload,
        chains,
        start_ms: now_ms(),
        upload: AtomicU64::new(0),
        download: AtomicU64::new(0),
        closed: AtomicBool::new(false),
    });
    if let Ok(mut map) = reg.conns.lock() {
        map.insert(id, conn.clone());
    }
    conn
}

fn connection_snapshots() -> Vec<Arc<ActiveConnection>> {
    conn_registry()
        .conns
        .lock()
        .map(|map| map.values().cloned().collect())
        .unwrap_or_default()
}

/// 关闭指定连接的转发（标记 closed 并从列表移除）。
pub fn close_connection(id: &str) -> bool {
    let Ok(id) = id.parse::<u64>() else {
        return false;
    };
    let reg = conn_registry();
    let removed = reg.conns.lock().ok().and_then(|mut map| map.remove(&id));
    if let Some(conn) = removed {
        conn.closed.store(true, Ordering::Relaxed);
        true
    } else {
        false
    }
}

/// 关闭全部活跃连接（DELETE /connections）。
pub fn close_all_connections() {
    let reg = conn_registry();
    if let Ok(mut map) = reg.conns.lock() {
        for conn in map.values() {
            conn.closed.store(true, Ordering::Relaxed);
        }
        map.clear();
    }
}

/// 连接结束（relay 返回 / 任务被取消）时自动从列表移除。
struct ConnGuard {
    id: u64,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = conn_registry().conns.lock() {
            map.remove(&self.id);
        }
    }
}

/// 已被追踪的出站连接：relay 期间累计该连接的上下行字节数。
pub struct TrackedConn {
    inner: OutboundConn,
    record: Arc<ActiveConnection>,
    guard: ConnGuard,
}

impl TrackedConn {
    pub async fn relay<C>(self, client: C) -> anyhow::Result<()>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let TrackedConn {
            inner,
            record,
            guard,
        } = self;
        let tracked = TrackedClient { inner: client, record };
        let result = inner.relay(tracked).await;
        drop(guard);
        result
    }
}

/// 客户端流包装：读（上传）/写（下载）分别累计到对应连接记录。
struct TrackedClient<C> {
    inner: C,
    record: Arc<ActiveConnection>,
}

impl<C: AsyncRead + Unpin> AsyncRead for TrackedClient<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.record.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection closed",
            )));
        }
        let before = buf.filled().len();
        let res = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &res {
            let n = buf.filled().len().saturating_sub(before);
            if n > 0 {
                this.record.upload.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        res
    }
}

impl<C: AsyncWrite + Unpin> AsyncWrite for TrackedClient<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.record.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "connection closed",
            )));
        }
        let res = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            if *n > 0 {
                this.record
                    .download
                    .fetch_add(*n as u64, Ordering::Relaxed);
            }
        }
        res
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// 活跃连接记录（供 /connections 显示）。
pub struct ConnInfo {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub chain: Vec<String>,
}

/// 节点/组/provider 的共享状态：provider 刷新线程与 Core 共用同一份，
/// proxies/groups 成员以 RwLock 保护，解析时克隆快照避免持锁跨 await。
struct SharedState {
    proxies: RwLock<HashMap<String, Proxy>>,
    order: RwLock<Vec<String>>,
    expanded: RwLock<HashMap<String, Vec<String>>>,
    dialers: RwLock<HashMap<String, String>>,
    providers: RwLock<HashMap<String, ProviderState>>,
    base_proxies: HashMap<String, Proxy>,
    base_order: Vec<String>,
    base_names: HashSet<String>,
    base_dialers: HashMap<String, String>,
    groups: HashMap<String, ProxyGroup>,
    provider_order: Vec<String>,
    stopped: AtomicBool,
    /// store-selected 待恢复选择：成员来自尚未后台填充的 provider 时暂存，
    /// 填充后由 fix_selected 应用；用户手动选择会清除对应项。
    pending_selected: RwLock<HashMap<String, String>>,
}

impl SharedState {
    /// 由 base 节点 + 各 provider 节点重建合并视图（proxies/order/dialers/expanded）。
    /// 同名冲突：配置内节点优先，provider 间按 provider_order 先到先得。
    fn rebuild(&self) {
        let providers: Vec<ProviderState> = self
            .providers
            .read()
            .map(|map| {
                self.provider_order
                    .iter()
                    .filter_map(|name| map.get(name).cloned())
                    .collect()
            })
            .unwrap_or_default();
        let mut proxies = self.base_proxies.clone();
        let mut order = self.base_order.clone();
        let mut dialers = self.base_dialers.clone();
        let mut provider_nodes: HashMap<String, Vec<String>> = HashMap::new();
        for state in &providers {
            let mut names = Vec::new();
            for proxy in &state.proxies {
                let name = proxy.name().to_string();
                if proxies.contains_key(&name) {
                    tracing::warn!(
                        "provider {} node {name} conflicts with existing node, skipped",
                        state.name
                    );
                    continue;
                }
                proxies.insert(name.clone(), proxy.clone());
                order.push(name.clone());
                names.push(name);
            }
            for (node, dialer) in &state.dialers {
                dialers.entry(node.clone()).or_insert_with(|| dialer.clone());
            }
            provider_nodes.insert(state.name.clone(), names);
        }
        let inputs = ExpandInputs {
            ordered_names: &order,
            proxies: &proxies,
            provider_nodes: &provider_nodes,
            provider_order: &self.provider_order,
            base_names: &self.base_names,
        };
        let expanded: HashMap<String, Vec<String>> = self
            .groups
            .iter()
            .map(|(name, group)| (name.clone(), expand_members(group, &inputs)))
            .collect();
        if let Ok(mut guard) = self.proxies.write() {
            *guard = proxies;
        }
        if let Ok(mut guard) = self.order.write() {
            *guard = order;
        }
        if let Ok(mut guard) = self.dialers.write() {
            *guard = dialers;
        }
        if let Ok(mut guard) = self.expanded.write() {
            *guard = expanded;
        }
    }

    fn proxies_snapshot(&self) -> HashMap<String, Proxy> {
        self.proxies.read().map(|m| m.clone()).unwrap_or_default()
    }

    fn expanded_snapshot(&self) -> HashMap<String, Vec<String>> {
        self.expanded.read().map(|m| m.clone()).unwrap_or_default()
    }

    fn expanded_members(&self, group: &str) -> Vec<String> {
        self.expanded
            .read()
            .ok()
            .and_then(|m| m.get(group).cloned())
            .unwrap_or_else(|| {
                self.groups
                    .get(group)
                    .map(|g| g.members().to_vec())
                    .unwrap_or_default()
            })
    }

    /// 克隆快照后解析节点/组名（dialer 链、展开成员都在快照内完成，不持锁）。
    fn resolve_name(
        &self,
        name: &str,
        selected: &HashMap<String, String>,
        health: Option<&HealthStore>,
        host: &str,
        exclude: &[String],
    ) -> anyhow::Result<Resolved> {
        let proxies = self.proxies_snapshot();
        let expanded = self.expanded_snapshot();
        let dialers = self.dialers.read().map(|m| m.clone()).unwrap_or_default();
        let pick = PickContext {
            host,
            health,
            exclude,
            expanded: Some(&expanded),
            dialers: Some(&dialers),
        };
        resolve(name, &proxies, &self.groups, selected, &pick)
    }
}

pub struct Core {
    router: Router,
    shared: Arc<SharedState>,
    /// 代理组当前选中的节点（组名 -> 节点名）。
    selected: Arc<RwLock<HashMap<String, String>>>,
    /// 运行模式（rule / global / direct）。
    mode: Arc<RwLock<String>>,
    /// mixed 端口（供 /configs 使用）。
    mixed_port: u16,
    port: u16,
    socks_port: u16,
    bind_address: Option<String>,
    allow_lan: bool,
    /// profile.store-selected：组选择落盘恢复。
    store_selected: bool,
    /// /configs 回显的静态配置部分（profile/hosts/dns/sniffer/tun/杂项）。
    config_echo: Value,
    /// 组健康检查是否已启动（每 Core 一份，重启实例可重新启动）。
    health_started: AtomicBool,
    /// 是否启用 IPv6 双栈（/configs 与设置页开关）。
    ipv6: AtomicBool,
    /// DNS 共享状态（fake-ip 映射还原）。
    pub dns_state: Option<Arc<DnsState>>,
    /// UDP 会话表（SOCKS5 UDP ASSOCIATE / TUN 共用）。
    pub udp_sessions: Arc<UdpSessions>,
    /// 节点健康状态（url-test/fallback/load-balance 选节点依据）。
    pub health: Arc<HealthStore>,
    /// 域名嗅探配置。
    sniffer: SnifferConfig,
    /// 配置解析警告（不支持的节点/组/规则）；后台 provider 加载失败也会追加。
    config_warnings: Arc<RwLock<Vec<String>>>,
    /// 需要健康检查的组：(组名, 探测 URL, 间隔秒)；成员每轮取展开结果。
    health_groups: Vec<(String, String, u64)>,
}

/// 连接元数据：路由规则的额外上下文（IN-PORT / PROCESS-* / NETWORK / 嗅探域名）。
#[derive(Debug, Clone)]
pub struct ConnMeta {
    pub src_ip: Option<IpAddr>,
    pub in_port: Option<u16>,
    pub src_port: Option<u16>,
    pub process: Option<String>,
    /// 网络类型："tcp" / "udp"（NETWORK 规则使用）。
    pub network: &'static str,
    /// 嗅探还原的域名：参与路由匹配，拨号仍用原目标（除非 override-destination）。
    pub sniffed_host: Option<String>,
    /// 入站名称（TUN / Mixed / HTTP），显示在连接详情里。
    pub inbound: Option<String>,
}

impl Default for ConnMeta {
    fn default() -> Self {
        Self {
            src_ip: None,
            in_port: None,
            src_port: None,
            process: None,
            network: "tcp",
            sniffed_host: None,
            inbound: None,
        }
    }
}

/// 组默认选中：展开成员首个，无成员时 DIRECT。
fn default_selected(shared: &SharedState) -> HashMap<String, String> {
    shared
        .groups
        .keys()
        .map(|name| {
            (
                name.clone(),
                shared
                    .expanded_members(name)
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "DIRECT".into()),
            )
        })
        .collect()
}

/// provider 刷新/填充后修正失效的组选择（成员已不存在时回落首成员），
/// 并应用 store-selected 待恢复选择（成员已随填充出现时）。
fn fix_selected(shared: &SharedState, selected: &Arc<RwLock<HashMap<String, String>>>) {
    if let Ok(mut guard) = selected.write() {
        for name in shared.groups.keys() {
            let members = shared.expanded_members(name);
            let valid = guard
                .get(name)
                .map(|cur| members.contains(cur))
                .unwrap_or(false);
            if !valid {
                guard.insert(
                    name.clone(),
                    members.first().cloned().unwrap_or_else(|| "DIRECT".into()),
                );
            }
        }
        if let Ok(mut pending) = shared.pending_selected.write() {
            pending.retain(|group, node| {
                if shared.expanded_members(group).contains(node) {
                    guard.insert(group.clone(), node.clone());
                    false
                } else {
                    true
                }
            });
        }
    }
}

/// store-selected 落盘路径：当前目录 .dance-rs-selected.json
/// （环境变量 DANCE_RS_SELECTED_FILE 可覆盖，供测试/宿主指定）。
fn selected_file_path() -> std::path::PathBuf {
    std::env::var_os("DANCE_RS_SELECTED_FILE")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(".dance-rs-selected.json"))
}

fn load_selected_file(path: &std::path::Path) -> HashMap<String, String> {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str::<HashMap<String, String>>(&text).ok())
        .unwrap_or_default()
}

fn save_selected_file(path: &std::path::Path, selected: &HashMap<String, String>) {
    match serde_json::to_string(selected) {
        Ok(text) => {
            if let Err(e) = std::fs::write(path, text) {
                tracing::warn!("save selected groups failed: {e}");
            }
        }
        Err(e) => tracing::warn!("serialize selected groups failed: {e}"),
    }
}

/// 拉取并解析一次 provider（file 读文件 / inline 用 payload / http 下载并写缓存）。
fn load_provider_once(
    name: &str,
    pcfg: &ProxyProviderConfig,
    shared: &SharedState,
    selected: &Arc<RwLock<HashMap<String, String>>>,
) -> Result<crate::provider::ProviderLoad, String> {
    match pcfg.kind.to_ascii_lowercase().as_str() {
        "file" => {
            let path = pcfg
                .path
                .as_deref()
                .ok_or_else(|| format!("provider {name} file type has no path"))?;
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("provider {name} read {path} failed: {e}"))?;
            crate::provider::parse_provider_content(&text, pcfg)
        }
        "inline" => Ok(crate::provider::parse_provider_values(
            pcfg.payload.clone(),
            pcfg,
        )),
        "http" => {
            let text = match pcfg.proxy.as_deref().filter(|p| !p.is_empty()) {
                Some(via_name) => {
                    let sel = selected.read().map(|s| s.clone()).unwrap_or_default();
                    let resolved = shared
                        .resolve_name(via_name, &sel, None, "", &[])
                        .map_err(|e| {
                            format!("provider {name} download proxy {via_name} resolve failed: {e:#}")
                        })?;
                    crate::provider::fetch_http_via(pcfg, resolved)?
                }
                None => crate::provider::fetch_http_direct(pcfg)?,
            };
            let load = crate::provider::parse_provider_content(&text, pcfg)?;
            if let Some(path) = pcfg.path.as_deref().filter(|p| !p.is_empty()) {
                if let Some(parent) = std::path::Path::new(path).parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                }
                if let Err(e) = std::fs::write(path, &text) {
                    tracing::warn!("provider {name} write cache {path} failed: {e}");
                }
            }
            Ok(load)
        }
        other => Err(format!("provider {name} unsupported type: {other}")),
    }
}

/// 启动时本地加载 provider（不做网络请求，启动秒就绪）：
/// - file/inline：同步读本地内容；
/// - http 有可解析 path 缓存：先用缓存，后台刷新（background_refresh=true）；
/// - http 无缓存/缓存不可解析：先空状态（组先空着），后台首拉填充
///   （needs_fetch=true）。
fn load_provider_local(
    name: &str,
    pcfg: &ProxyProviderConfig,
    shared: &SharedState,
    selected: &Arc<RwLock<HashMap<String, String>>>,
    warnings: &mut Vec<String>,
) -> (ProviderState, bool, bool) {
    if pcfg.kind.eq_ignore_ascii_case("http") {
        if let Some(path) = pcfg.path.as_deref().filter(|p| !p.is_empty()) {
            if let Ok(text) = std::fs::read_to_string(path) {
                if let Ok(load) = crate::provider::parse_provider_content(&text, pcfg) {
                    warnings.extend(load.warnings.clone());
                    tracing::info!(
                        "provider {name} loaded {} nodes from cache {path}",
                        load.proxies.len()
                    );
                    return (ProviderState::new(name, pcfg, load), true, false);
                }
            }
        }
        tracing::info!("provider {name} has no usable cache, fetching in background");
        return (
            ProviderState::new(name, pcfg, crate::provider::ProviderLoad::default()),
            false,
            true,
        );
    }
    match load_provider_once(name, pcfg, shared, selected) {
        Ok(load) => {
            warnings.extend(load.warnings.clone());
            tracing::info!("provider {name} loaded {} nodes", load.proxies.len());
            (ProviderState::new(name, pcfg, load), false, false)
        }
        Err(e) => {
            tracing::warn!("provider {name} load failed: {e}");
            warnings.push(format!("provider「{name}」加载失败：{e}"));
            (
                ProviderState::new(name, pcfg, crate::provider::ProviderLoad::default()),
                false,
                false,
            )
        }
    }
}

/// 可中断睡眠：Core 停止时提前返回 true。
fn sleep_interruptible(shared: &SharedState, secs: u64) -> bool {
    let mut remaining = secs;
    while remaining > 0 {
        if shared.stopped.load(Ordering::Relaxed) {
            return true;
        }
        let step = remaining.min(1);
        std::thread::sleep(std::time::Duration::from_secs(step));
        remaining -= step;
    }
    shared.stopped.load(Ordering::Relaxed)
}

/// provider 后台线程：缓存后刷新 / interval 周期刷新 / health-check 周期探测。
fn spawn_provider_threads(
    name: String,
    pcfg: ProxyProviderConfig,
    shared: Arc<SharedState>,
    selected: Arc<RwLock<HashMap<String, String>>>,
    health: Arc<HealthStore>,
    background_refresh: bool,
) {
    let is_inline = pcfg.kind.eq_ignore_ascii_case("inline");
    if !is_inline && (background_refresh || pcfg.interval > 0) {
        let shared = shared.clone();
        let selected = selected.clone();
        let name = name.clone();
        let pcfg = pcfg.clone();
        std::thread::spawn(move || {
            let refresh = |shared: &SharedState| {
                match load_provider_once(&name, &pcfg, shared, &selected) {
                    Ok(load) => {
                        let count = load.proxies.len();
                        if let Ok(mut map) = shared.providers.write() {
                            map.insert(name.clone(), ProviderState::new(&name, &pcfg, load));
                        }
                        shared.rebuild();
                        fix_selected(shared, &selected);
                        tracing::info!("provider {name} refreshed: {count} nodes");
                    }
                    Err(e) => tracing::warn!("provider {name} refresh failed: {e}"),
                }
            };
            if background_refresh {
                refresh(&shared);
            }
            if pcfg.interval > 0 {
                loop {
                    if sleep_interruptible(&shared, pcfg.interval) {
                        break;
                    }
                    refresh(&shared);
                }
            }
        });
    }
    if let Some(hc) = pcfg.health_check.clone().filter(|h| h.enable) {
        std::thread::spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    tracing::warn!("provider {name} health-check runtime failed: {e}");
                    return;
                }
            };
            let url = hc
                .url
                .clone()
                .filter(|u| !u.is_empty())
                .unwrap_or_else(|| "http://www.gstatic.com/generate_204".to_string());
            let timeout = std::time::Duration::from_millis(if hc.timeout > 0 {
                hc.timeout
            } else {
                5000
            });
            let interval = if hc.interval > 0 { hc.interval } else { 300 };
            rt.block_on(async move {
                loop {
                    if shared.stopped.load(Ordering::Relaxed) {
                        break;
                    }
                    let nodes: Vec<Proxy> = shared
                        .providers
                        .read()
                        .ok()
                        .and_then(|map| map.get(&name).map(|s| s.proxies.clone()))
                        .unwrap_or_default();
                    for proxy in &nodes {
                        if shared.stopped.load(Ordering::Relaxed) {
                            break;
                        }
                        let delay =
                            crate::controller::probe_proxy(proxy, &url, timeout).await;
                        health.record(proxy.name(), delay);
                    }
                    // 分段睡眠以便 Core 停止时及时退出。
                    let mut remaining = interval;
                    while remaining > 0 && !shared.stopped.load(Ordering::Relaxed) {
                        let step = remaining.min(1);
                        tokio::time::sleep(std::time::Duration::from_secs(step)).await;
                        remaining -= step;
                    }
                }
            });
        });
    }
}

/// /configs 静态回显部分（动态字段 mode/log-level/ipv6 在 configs_json 覆盖）。
fn build_config_echo(cfg: &Config) -> Value {
    let yaml_or_null = |v: &Option<serde_yaml::Value>| match v {
        Some(value) => crate::provider::yaml_to_json(value),
        None => Value::Null,
    };
    let tun = cfg.tun.as_ref();
    json!({
        "mode": cfg.mode,
        "mixed-port": cfg.mixed_port,
        "port": cfg.port,
        "socks-port": cfg.socks_port,
        "tproxy-port": cfg.tproxy_port,
        "allow-lan": cfg.allow_lan,
        "log-level": cfg.log_level,
        "ipv6": cfg.ipv6,
        "bind-address": cfg.bind_address.clone().unwrap_or_else(|| if cfg.allow_lan { "*".into() } else { "127.0.0.1".into() }),
        "external-controller": cfg.external_controller,
        "external-ui": cfg.external_ui,
        "external-ui-url": cfg.external_ui_url,
        "find-process-mode": cfg.find_process_mode,
        "unified-delay": cfg.unified_delay,
        "tcp-concurrent": cfg.tcp_concurrent,
        "keep-alive-interval": yaml_or_null(&cfg.keep_alive_interval),
        "keep-alive-idle": yaml_or_null(&cfg.keep_alive_idle),
        "disable-keep-alive": cfg.disable_keep_alive,
        "geo-auto-update": cfg.geo_auto_update,
        "geo-update-interval": yaml_or_null(&cfg.geo_update_interval),
        "geox-url": yaml_or_null(&cfg.geox_url),
        "lgbm-auto-update": yaml_or_null(&cfg.lgbm_auto_update),
        "lgbm-update-interval": yaml_or_null(&cfg.lgbm_update_interval),
        "lgbm-model-url": yaml_or_null(&cfg.lgbm_model_url),
        "listeners": cfg.listeners.iter().map(crate::provider::yaml_to_json).collect::<Vec<_>>(),
        "profile": {
            "store-selected": cfg.profile.store_selected,
            "store-fake-ip": cfg.profile.store_fake_ip,
        },
        "hosts": cfg.hosts,
        "dns": {
            "enable": cfg.dns.enable,
            "listen": cfg.dns.listen,
            "fake-ip": cfg.dns.fake_ip,
            "enhanced-mode": cfg.dns.enhanced_mode,
            "nameserver": cfg.dns.nameserver,
            "fallback": cfg.dns.fallback,
            "respect-rules": cfg.dns.respect_rules,
        },
        "sniffer": {
            "enable": cfg.sniffer.enable,
            "override-destination": cfg.sniffer.override_destination,
        },
        "tun": {
            "enable": tun.map(|t| t.enable).unwrap_or(false),
            "stack": tun.and_then(|t| t.stack.clone()).unwrap_or_else(|| "system".into()),
            "mtu": tun.and_then(|t| t.mtu),
            "device": tun.and_then(|t| t.device.clone()),
            "dns-hijack": tun.map(|t| t.dns_hijack.clone()).unwrap_or_default(),
            "auto-route": tun.map(|t| t.auto_route).unwrap_or(false),
            "strict-route": tun.map(|t| t.strict_route).unwrap_or(false),
            "auto-redirect": tun.map(|t| t.auto_redirect).unwrap_or(false),
            "auto-detect-interface": tun.map(|t| t.auto_detect_interface).unwrap_or(false),
        }
    })
}

impl Drop for Core {
    fn drop(&mut self) {
        // 通知 provider 刷新/health-check 线程退出，避免重启后旧线程残留。
        self.shared.stopped.store(true, Ordering::Relaxed);
    }
}

impl Core {
    pub fn new(cfg: Config, dns_state: Option<Arc<DnsState>>) -> Self {
        // 配置 log-level 启动即生效（此前写死 info，设置页改了又变回去）。
        crate::logs::set_log_level(&cfg.log_level);
        let ipv6 = cfg.ipv6;
        let config_warnings = cfg.warnings.clone();
        let config_echo = build_config_echo(&cfg);
        let store_selected = cfg.profile.store_selected;
        let provider_configs = cfg.proxy_providers.clone();
        let mut provider_order: Vec<String> = provider_configs.keys().cloned().collect();
        provider_order.sort();
        // 配置内节点（base）：provider 节点同名时 base 优先。
        let mut base_proxies: HashMap<String, Proxy> = HashMap::new();
        let mut base_order: Vec<String> = Vec::new();
        let mut base_names: HashSet<String> = HashSet::new();
        for proxy in &cfg.proxies {
            let name = proxy.name().to_string();
            base_names.insert(name.clone());
            if !base_proxies.contains_key(&name) {
                base_order.push(name.clone());
            }
            base_proxies.insert(name, proxy.clone());
        }
        // 内置 DIRECT 出站：规则可直接引用 "DIRECT" 而无需在 proxies 里定义。
        if !base_proxies.contains_key("DIRECT") {
            base_proxies.insert(
                "DIRECT".to_string(),
                Proxy::Direct {
                    name: "DIRECT".to_string(),
                },
            );
            base_order.push("DIRECT".to_string());
        }
        let groups: HashMap<String, ProxyGroup> = cfg
            .proxy_groups
            .iter()
            .map(|g| (g.name().to_string(), g.clone()))
            .collect();
        let shared = Arc::new(SharedState {
            proxies: RwLock::new(HashMap::new()),
            order: RwLock::new(Vec::new()),
            expanded: RwLock::new(HashMap::new()),
            dialers: RwLock::new(HashMap::new()),
            providers: RwLock::new(HashMap::new()),
            base_proxies,
            base_order,
            base_names,
            base_dialers: cfg.dialer_proxies.clone(),
            groups,
            provider_order: provider_order.clone(),
            stopped: AtomicBool::new(false),
            pending_selected: RwLock::new(HashMap::new()),
        });
        shared.rebuild();
        let providers = Arc::new(crate::router::rule_provider::RuleProviderStore::new());
        let home_dir = std::env::current_dir().unwrap_or_else(|_| std::path::PathBuf::from("."));
        crate::router::geoip::load_override(&home_dir);
        // DNS 接线：hosts / rule-set 引用 / store-fake-ip / proxy-server-nameserver 全局配置。
        crate::dns::install_global(&cfg.dns);
        if let Some(state) = &dns_state {
            state.set_hosts(cfg.hosts.clone());
            state.set_rule_providers(providers.clone());
            if cfg.profile.store_fake_ip {
                state.set_store_fake_ip(true, None);
            }
        }
        let selected = Arc::new(RwLock::new(default_selected(&shared)));
        let health = Arc::new(HealthStore::new());
        let config_warnings = Arc::new(RwLock::new(config_warnings));
        // proxy-providers 启动只做本地加载（file/inline/缓存），http 无缓存先空组，
        // 网络拉取全部放后台协调线程，Core::new 不被订阅下载阻塞。
        // 协调线程按 provider_order 顺序首拉/刷新（provider 经 proxy: 下载可能
        // 依赖先填充的组），每完成一个就 rebuild 成员并修正组选择。
        let mut background_jobs: Vec<(String, ProxyProviderConfig, bool, bool)> = Vec::new();
        for name in &provider_order {
            let pcfg = &provider_configs[name];
            let (state, background_refresh, needs_fetch) = {
                let mut warnings = config_warnings.write().expect("warnings mutex");
                load_provider_local(name, pcfg, &shared, &selected, &mut warnings)
            };
            if let Ok(mut map) = shared.providers.write() {
                map.insert(name.clone(), state);
            }
            shared.rebuild();
            fix_selected(&shared, &selected);
            if background_refresh || needs_fetch {
                background_jobs.push((
                    name.clone(),
                    pcfg.clone(),
                    background_refresh,
                    needs_fetch,
                ));
            } else {
                spawn_provider_threads(
                    name.clone(),
                    pcfg.clone(),
                    shared.clone(),
                    selected.clone(),
                    health.clone(),
                    false,
                );
            }
        }
        // profile.store-selected：读回上次组选择；成员来自未填充 provider 时
        // 暂存 pending，填充后自动恢复。
        if store_selected {
            let saved = load_selected_file(&selected_file_path());
            for (group, node) in saved {
                if shared.expanded_members(&group).contains(&node) {
                    if let Ok(mut guard) = selected.write() {
                        guard.insert(group, node);
                    }
                } else if shared.groups.contains_key(&group) {
                    if let Ok(mut pending) = shared.pending_selected.write() {
                        pending.insert(group, node);
                    }
                }
            }
        }
        // rule-providers 本地阶段同步（inline/file/缓存立即可用），http 下载
        // 待 proxy-provider 后台填充完成后再启动，避免 proxy: 下载解析到空组。
        let rule_pending = crate::router::rule_provider::load_providers_local(
            &cfg.rule_providers,
            &providers,
            &home_dir,
        );
        if !background_jobs.is_empty() || !rule_pending.is_empty() {
            let shared_c = shared.clone();
            let selected_c = selected.clone();
            let health_c = health.clone();
            let warnings_c = config_warnings.clone();
            let providers_c = providers.clone();
            let home_dir_c = home_dir.clone();
            std::thread::spawn(move || {
                for (name, pcfg, background_refresh, needs_fetch) in background_jobs {
                    if shared_c.stopped.load(Ordering::Relaxed) {
                        return;
                    }
                    match load_provider_once(&name, &pcfg, &shared_c, &selected_c) {
                        Ok(load) => {
                            let count = load.proxies.len();
                            if let Ok(mut warnings) = warnings_c.write() {
                                warnings.extend(load.warnings.clone());
                            }
                            if let Ok(mut map) = shared_c.providers.write() {
                                map.insert(
                                    name.clone(),
                                    ProviderState::new(&name, &pcfg, load),
                                );
                            }
                            shared_c.rebuild();
                            fix_selected(&shared_c, &selected_c);
                            tracing::info!(
                                "provider {name} {}: {count} nodes",
                                if needs_fetch { "fetched" } else { "refreshed" }
                            );
                        }
                        Err(e) => {
                            tracing::warn!("provider {name} background load failed: {e}");
                            if needs_fetch {
                                if let Ok(mut warnings) = warnings_c.write() {
                                    warnings
                                        .push(format!("provider「{name}」加载失败：{e}"));
                                }
                            }
                            let _ = background_refresh;
                        }
                    }
                    // 首拉/刷新完成后再起 interval/health 线程，避免与首拉竞态。
                    spawn_provider_threads(
                        name.clone(),
                        pcfg.clone(),
                        shared_c.clone(),
                        selected_c.clone(),
                        health_c.clone(),
                        false,
                    );
                }
                // proxy 组已填充，此时启动 rule-provider http 下载。
                if !rule_pending.is_empty() && !shared_c.stopped.load(Ordering::Relaxed) {
                    let shared_f = shared_c.clone();
                    let selected_f = selected_c.clone();
                    let fetcher: crate::router::rule_provider::ProviderFetcher =
                        Arc::new(move |url: &str, via_name: &str| {
                            let sel =
                                selected_f.read().map(|s| s.clone()).unwrap_or_default();
                            let resolved =
                                shared_f.resolve_name(via_name, &sel, None, "", &[]).ok()?;
                            let mut pcfg = crate::config::ProxyProviderConfig::default();
                            pcfg.kind = "http".to_string();
                            pcfg.url = Some(url.to_string());
                            crate::provider::fetch_http_via_bytes(&pcfg, resolved).ok()
                        });
                    crate::router::rule_provider::spawn_rule_downloads(
                        rule_pending,
                        &providers_c,
                        &home_dir_c,
                        Some(fetcher),
                    );
                }
                // 首拉阶段结束仍未出现的 pending 选择不再保留。
                if let Ok(mut pending) = shared_c.pending_selected.write() {
                    pending.clear();
                }
            });
        }
        let router = Router::with_providers(cfg.rules.clone(), providers);
        let health_groups = shared
            .groups
            .values()
            .filter_map(|g| match g {
                ProxyGroup::UrlTest {
                    name, url, interval, ..
                }
                | ProxyGroup::Fallback {
                    name, url, interval, ..
                }
                | ProxyGroup::LoadBalance {
                    name, url, interval, ..
                }
                | ProxyGroup::Smart {
                    name, url, interval, ..
                } => Some((name.clone(), url.clone(), (*interval).max(10))),
                _ => None,
            })
            .collect();
        Self {
            router,
            shared,
            selected,
            mode: Arc::new(RwLock::new(cfg.mode.clone())),
            mixed_port: cfg.mixed_port,
            port: cfg.port,
            socks_port: cfg.socks_port,
            bind_address: cfg.bind_address.clone(),
            allow_lan: cfg.allow_lan,
            store_selected,
            config_echo,
            health_started: AtomicBool::new(false),
            ipv6: AtomicBool::new(ipv6),
            dns_state,
            udp_sessions: Arc::new(UdpSessions::new()),
            health,
            sniffer: cfg.sniffer.clone(),
            config_warnings,
            health_groups,
        }
    }

    /// 按当前模式与路由规则选出实际出站（TCP / UDP 共用）。
    pub async fn select_resolved(
        &self,
        target: &Target,
        meta: &ConnMeta,
    ) -> anyhow::Result<Resolved> {
        Ok(self.select_with_rule(target, meta, &[]).await?.0)
    }

    /// 同 select_resolved，但额外返回命中的规则（供连接列表展示）。
    async fn select_with_rule(
        &self,
        target: &Target,
        meta: &ConnMeta,
        exclude: &[String],
    ) -> anyhow::Result<(Resolved, crate::router::RuleHit)> {
        // 嗅探域名只参与路由；override-destination 时也用作选节点哈希键。
        let route_host = meta.sniffed_host.as_deref().unwrap_or(&target.host);
        let ctx = RouteContext {
            host: route_host,
            port: target.port,
            src_ip: meta.src_ip,
            in_port: meta.in_port,
            process: meta.process.as_deref(),
            network: meta.network,
            src_port: meta.src_port,
        };
        let mode = self
            .mode
            .read()
            .map(|m| m.clone())
            .unwrap_or_else(|_| "rule".to_string());
        let (selected, hit) = if mode.eq_ignore_ascii_case("direct") {
            (
                "DIRECT".to_string(),
                crate::router::RuleHit {
                    kind: "Match",
                    payload: String::new(),
                    target: "DIRECT".to_string(),
                },
            )
        } else if mode.eq_ignore_ascii_case("global") {
            let name = self
                .shared
                .groups
                .keys()
                .next()
                .cloned()
                .unwrap_or_else(|| "DIRECT".to_string());
            (
                name.clone(),
                crate::router::RuleHit {
                    kind: "Match",
                    payload: String::new(),
                    target: name,
                },
            )
        } else {
            let hit = self.router.route_with_rule(&ctx).await;
            (hit.target.clone(), hit)
        };
        if selected.eq_ignore_ascii_case("REJECT")
            || selected.eq_ignore_ascii_case("REJECT-DROP")
        {
            anyhow::bail!("rejected by rule: {}:{}", target.host, target.port);
        }
        let sel = self
            .selected
            .read()
            .map(|s| s.clone())
            .unwrap_or_default();
        let resolved = self
            .shared
            .resolve_name(&selected, &sel, Some(&self.health), route_host, exclude)?;
        tracing::debug!("{}:{} -> {selected}", target.host, target.port);
        Ok((resolved, hit))
    }

    /// 建立连接并登记到活跃连接表（供 /connections 与 App 实时会话显示）。
    pub async fn connect_tracked(
        &self,
        target: &Target,
        meta: &ConnMeta,
    ) -> anyhow::Result<TrackedConn> {
        let has_smart = self
            .shared
            .groups
            .values()
            .any(|g| matches!(g, ProxyGroup::Smart { .. }));
        let attempts = if has_smart { 3 } else { 1 };
        let mut excluded: Vec<String> = Vec::new();
        let mut last_err = None;
        for attempt in 0..attempts {
            let (resolved, hit) = match self.select_with_rule(target, meta, &excluded).await {
                Ok(v) => v,
                Err(e) => {
                    if last_err.is_some() {
                        break;
                    }
                    return Err(e);
                }
            };
            let dial_target;
            let dial = if self.sniffer.override_destination {
                match &meta.sniffed_host {
                    Some(host) => {
                        dial_target = Target {
                            host: host.clone(),
                            port: target.port,
                        };
                        &dial_target
                    }
                    None => target,
                }
            } else {
                target
            };
            let chains: Vec<String> = match &resolved {
                Resolved::Single(p) => vec![p.name().to_string()],
                Resolved::Relay(chain) => chain.iter().map(|p| p.name().to_string()).collect(),
            };
            let t0 = now_ms();
            let inner = match &resolved {
                Resolved::Single(proxy) => connect_outbound(proxy, dial).await,
                Resolved::Relay(chain) => connect_relay(chain, dial).await,
            };
            match inner {
                Ok(inner) => {
                    let elapsed = now_ms().saturating_sub(t0);
                    for name in &chains {
                        self.health.note_success(name, elapsed);
                    }
                    let record = open_connection(
                        target.host.clone(),
                        target.port,
                        meta.inbound.as_deref().unwrap_or("TUN"),
                        meta.src_ip,
                        meta.sniffed_host.clone(),
                        self.dns_state.as_ref().map(|_| "fake-ip".to_string()),
                        hit.kind.to_string(),
                        hit.payload,
                        chains,
                    );
                    let id = record.id;
                    return Ok(TrackedConn {
                        inner,
                        record,
                        guard: ConnGuard { id },
                    });
                }
                Err(e) => {
                    for name in &chains {
                        self.health.note_failure(name);
                    }
                    if let Some(first) = chains.first() {
                        if !excluded.contains(first) {
                            excluded.push(first.clone());
                        }
                    }
                    last_err = Some(e);
                    if attempt + 1 >= attempts {
                        break;
                    }
                    tracing::debug!("smart retry {} after connect failure", attempt + 1);
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("connect failed")))
    }

    /// 单节点版选择（UDP 等不支持 relay 的路径；relay 组取最后一跳）。
    pub async fn select_proxy_for(
        &self,
        target: &Target,
        src_ip: Option<IpAddr>,
    ) -> anyhow::Result<Proxy> {
        let meta = ConnMeta {
            src_ip,
            network: "udp",
            ..Default::default()
        };
        let resolved = self.select_resolved(target, &meta).await?;
        resolved
            .representative()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no proxy resolved for {}", target.host))
    }

    pub async fn connect_target(
        &self,
        target: &Target,
        src_ip: Option<IpAddr>,
    ) -> anyhow::Result<OutboundConn> {
        let meta = ConnMeta {
            src_ip,
            ..Default::default()
        };
        self.connect_target_meta(target, &meta).await
    }

    pub async fn connect_target_meta(
        &self,
        target: &Target,
        meta: &ConnMeta,
    ) -> anyhow::Result<OutboundConn> {
        let resolved = self.select_resolved(target, meta).await?;
        // override-destination：用嗅探域名拨号；否则保持原 IP 目标。
        let dial_target;
        let target = if self.sniffer.override_destination {
            match &meta.sniffed_host {
                Some(host) => {
                    dial_target = Target {
                        host: host.clone(),
                        port: target.port,
                    };
                    &dial_target
                }
                None => target,
            }
        } else {
            target
        };
        match resolved {
            Resolved::Single(proxy) => connect_outbound(&proxy, target).await,
            Resolved::Relay(chain) => connect_relay(&chain, target).await,
        }
    }

    /// 用已解析的出站连接目标（DNS respect-rules 经代理查询上游用，不再走路由）。
    pub async fn connect_via_resolved(
        &self,
        resolved: &Resolved,
        target: &Target,
    ) -> anyhow::Result<OutboundConn> {
        match resolved {
            Resolved::Single(proxy) => connect_outbound(proxy, target).await,
            Resolved::Relay(chain) => connect_relay(chain, target).await,
        }
    }

    /// 是否需要对该目标做域名嗅探（IP 直连且端口在嗅探列表内）。
    pub fn sniff_protocol(&self, target: &Target) -> Option<&'static str> {
        if target.host.parse::<IpAddr>().is_err() {
            return None;
        }
        self.sniffer.protocol_for(target.port)
    }

    /// 处理一个已建立入站握手的客户端连接。
    pub async fn handle(&self, target: Target, client: TcpStream) -> anyhow::Result<()> {
        let src_ip = client.peer_addr().ok().map(|a| a.ip());
        let mut meta = ConnMeta {
            src_ip,
            in_port: Some(self.mixed_port),
            inbound: Some("Mixed".to_string()),
            ..Default::default()
        };
        // IP 直连时 peek 首包嗅探域名（不消费字节，转发不受影响）。
        if let Some(proto) = self.sniff_protocol(&target) {
            meta.sniffed_host = sniff_peek(&client, proto).await;
            if let Some(host) = &meta.sniffed_host {
                tracing::debug!("sniffed {}:{} -> {host}", target.host, target.port);
            }
        }
        let conn = self.connect_tracked(&target, &meta).await?;
        conn.relay(client).await
    }

    /// 启动 url-test/fallback/load-balance 组的定期健康检查。
    /// 需在 tokio runtime 内调用；每 Core 只启动一次，成员每轮取展开结果。
    pub fn spawn_health_checks(self: &Arc<Self>) {
        if self.health_groups.is_empty()
            || self.health_started.swap(true, Ordering::Relaxed)
            || tokio::runtime::Handle::try_current().is_err()
        {
            return;
        }
        for (name, url, interval) in self.health_groups.clone() {
            let core = self.clone();
            tokio::spawn(async move {
                loop {
                    if core.shared.stopped.load(Ordering::Relaxed) {
                        break;
                    }
                    for member in core.shared.expanded_members(&name) {
                        if let Some(proxy) = core.proxy_for_probe(&member) {
                            let delay = crate::controller::probe_proxy(
                                &proxy,
                                &url,
                                std::time::Duration::from_secs(5),
                            )
                            .await;
                            core.health.record(&member, delay);
                        }
                    }
                    tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
                }
            });
        }
    }

    // ------------------------------------------------ external-controller 接口

    pub fn configs_json(&self) -> Value {
        let mut out = self.config_echo.clone();
        if let Some(map) = out.as_object_mut() {
            map.insert(
                "mode".into(),
                json!(self.mode.read().map(|m| m.clone()).unwrap_or_else(|_| "rule".into())),
            );
            map.insert("mixed-port".into(), json!(self.mixed_port));
            map.insert("port".into(), json!(self.port));
            map.insert("socks-port".into(), json!(self.socks_port));
            map.insert("allow-lan".into(), json!(self.allow_lan));
            map.insert("log-level".into(), json!(crate::logs::current_log_level()));
            map.insert("ipv6".into(), json!(self.ipv6.load(Ordering::Relaxed)));
            map.insert(
                "bind-address".into(),
                json!(self.bind_address.clone().unwrap_or_else(|| {
                    if self.allow_lan { "*".into() } else { "127.0.0.1".into() }
                })),
            );
        }
        out
    }

    /// 配置健康报告：可用节点数、被跳过的节点/组/规则明细，供 App 与 CLI 排障。
    pub fn warnings_json(&self) -> Value {
        let proxies = self.shared.proxies_snapshot();
        let unsupported: Vec<String> = proxies
            .values()
            .filter_map(|p| match p {
                Proxy::Unsupported { name, kind } => Some(format!("{name} ({kind})")),
                _ => None,
            })
            .collect();
        let unknown_rules = self
            .router
            .rules()
            .iter()
            .filter(|r| r.kind == crate::config::RuleKind::Unknown)
            .count();
        let usable = proxies.len().saturating_sub(unsupported.len());
        json!({
            "totalProxies": proxies.len(),
            "usableProxies": usable,
            "unsupportedProxies": unsupported,
            "proxyGroups": self.shared.groups.len(),
            "rules": self.router.rules().len(),
            "unknownRules": unknown_rules,
            "warnings": self
                .config_warnings
                .read()
                .map(|w| w.clone())
                .unwrap_or_default(),
        })
    }

    pub fn ipv6_enabled(&self) -> bool {
        self.ipv6.load(Ordering::Relaxed)
    }

    pub fn apply_config_patch(&self, patch: &Value) {
        if let Some(ipv6) = patch.get("ipv6").and_then(|v| v.as_bool()) {
            self.ipv6.store(ipv6, Ordering::Relaxed);
        }
        if let Some(level) = patch.get("log-level").and_then(|v| v.as_str()) {
            crate::logs::set_log_level(level);
        }
        if let Some(mode) = patch.get("mode").and_then(|v| v.as_str()) {
            let m = mode.to_ascii_lowercase();
            if ["rule", "global", "direct"].contains(&m.as_str()) {
                if let Ok(mut guard) = self.mode.write() {
                    *guard = m;
                }
            }
        }
        if patch.get("mixed-port").is_some() || patch.get("allow-lan").is_some() {
            // 端口与 LAN 监听需要重启内核生效，这里不动态改动。
            tracing::info!("config patch requires restart");
        }
    }

    pub fn connections_json(&self) -> Value {
        let (up, down, _active) = TRAFFIC.totals();
        let connections: Vec<Value> = connection_snapshots()
            .iter()
            .map(|c| c.to_json())
            .collect();
        json!({
            "downloadTotal": down,
            "uploadTotal": up,
            "connections": connections
        })
    }

    fn node_json(&self, name: &str, p: &Proxy) -> Value {
        let kind = match p {
            Proxy::Direct { .. } => "Direct",
            Proxy::Shadowsocks { .. } => "Shadowsocks",
            Proxy::Socks5 { .. } => "Socks5",
            Proxy::Http { .. } => "Http",
            Proxy::Vmess { .. } => "VMess",
            Proxy::Vless { .. } => "VLESS",
            Proxy::Trojan { .. } => "Trojan",
            Proxy::Dns { .. } => "Dns",
            Proxy::Hysteria2 { .. } => "Hysteria2",
            Proxy::Tuic { .. } => "TuIC",
            Proxy::Wireguard { .. } => "WireGuard",
            Proxy::Cns { .. } => "Cns",
            Proxy::Anytls { .. } => "AnyTLS",
            Proxy::Shadowtls { .. } => "ShadowTLS",
            Proxy::Mieru { .. } => "Mieru",
            Proxy::Snell { .. } => "Snell",
            Proxy::Ssh { .. } => "SSH",
            Proxy::Hysteria { .. } => "Hysteria",
            Proxy::Unsupported { kind, .. } => kind.as_str(),
        };
        let history = match self.health.delay(name) {
            Some(d) => vec![json!({"time": "", "delay": d})],
            None => Vec::new(),
        };
        json!({
            "name": name,
            "type": kind,
            "now": name,
            "history": history,
            "alive": self.health.delay(name).map(|d| d > 0).unwrap_or(true),
            "udp": matches!(p, Proxy::Cns { udp: true, .. } | Proxy::Shadowsocks { udp: true, .. } | Proxy::Vmess { udp: true, .. } | Proxy::Vless { udp: true, .. } | Proxy::Trojan { udp: true, .. } | Proxy::Anytls { udp: true, .. } | Proxy::Shadowtls { udp: true, .. } | Proxy::Mieru { udp: true, .. } | Proxy::Snell { udp: true, version: Some(3..=5), .. } | Proxy::Hysteria { .. }),
        })
    }

    pub fn proxies_json(&self) -> Value {
        let mut map = serde_json::Map::new();
        let sel = self.selected.read().map(|s| s.clone()).unwrap_or_default();
        let proxies = self.shared.proxies_snapshot();
        let order = self
            .shared
            .order
            .read()
            .map(|o| o.clone())
            .unwrap_or_default();
        for name in &order {
            if let Some(p) = proxies.get(name) {
                map.insert(name.clone(), self.node_json(name, p));
            }
        }
        for (name, g) in &self.shared.groups {
            let kind = match g {
                ProxyGroup::Select { .. } => "Selector",
                ProxyGroup::UrlTest { .. } => "URLTest",
                ProxyGroup::Fallback { .. } => "Fallback",
                ProxyGroup::LoadBalance { .. } => "LoadBalance",
                ProxyGroup::Smart { .. } => "Smart",
                ProxyGroup::Relay { .. } => "Relay",
            };
            let members = self.shared.expanded_members(name);
            map.insert(
                name.clone(),
                json!({
                    "name": name,
                    "type": kind,
                    "now": self.group_now(name, g, &members, &sel),
                    "all": members,
                    "icon": g.icon().unwrap_or_default(),
                    "hidden": g.hidden(),
                    "history": []
                }),
            );
        }
        json!({"proxies": map})
    }

    pub fn rules_json(&self) -> Value {
        let rules: Vec<Value> = self
            .router
            .rules()
            .iter()
            .map(|r| {
                let kind = match r.kind {
                    RuleKind::Domain => "DOMAIN",
                    RuleKind::DomainSuffix => "DOMAIN-SUFFIX",
                    RuleKind::DomainKeyword => "DOMAIN-KEYWORD",
                    RuleKind::DomainRegex => "DOMAIN-REGEX",
                    RuleKind::IpCidr => "IP-CIDR",
                    RuleKind::GeoIp => "GEOIP",
                    RuleKind::GeoSite => "GEOSITE",
                    RuleKind::DstPort => "DST-PORT",
                    RuleKind::InPort => "IN-PORT",
                    RuleKind::SrcPort => "SRC-PORT",
                    RuleKind::SrcIpCidr => "SRC-IP-CIDR",
                    RuleKind::Network => "NETWORK",
                    RuleKind::ProcessName => "PROCESS-NAME",
                    RuleKind::ProcessPath => "PROCESS-PATH",
                    RuleKind::ProcessNameRegex => "PROCESS-NAME-REGEX",
                    RuleKind::ProcessPathRegex => "PROCESS-PATH-REGEX",
                    RuleKind::And => "AND",
                    RuleKind::Or => "OR",
                    RuleKind::Not => "NOT",
                    RuleKind::RuleSet => "RULE-SET",
                    RuleKind::Match => "MATCH",
                    RuleKind::Unknown => "UNKNOWN",
                    // RuleKind 后续新增变体时先以 UNKNOWN 回显，避免整表编译耦合。
                    _ => "UNKNOWN",
                };
                json!({"type": kind, "payload": r.payload, "target": r.target})
            })
            .collect();
        json!({"rules": rules})
    }

    /// 按名称取出用于延迟探测的出站：节点名直接返回，组名按其当前选中项解析。
    pub fn proxy_for_probe(&self, name: &str) -> Option<Proxy> {
        let proxies = self.shared.proxies_snapshot();
        if let Some(p) = proxies.get(name) {
            return Some(p.clone());
        }
        if self.shared.groups.contains_key(name) {
            let selected = self
                .selected
                .read()
                .map(|s| s.clone())
                .unwrap_or_default();
            return self
                .shared
                .resolve_name(name, &selected, Some(&self.health), "", &[])
                .ok()
                .and_then(|r| r.representative().cloned());
        }
        None
    }

    /// 组当前生效成员（自动组按健康状态推导，供 /proxies 的 now 字段）。
    fn group_now(
        &self,
        name: &str,
        group: &ProxyGroup,
        members: &[String],
        sel: &HashMap<String, String>,
    ) -> String {
        match group {
            ProxyGroup::Fallback { .. } => members
                .iter()
                .find(|m| self.health.alive(m))
                .cloned()
                .unwrap_or_else(|| members.first().cloned().unwrap_or_default()),
            ProxyGroup::UrlTest { .. } => members
                .iter()
                .filter_map(|m| self.health.delay(m).filter(|d| *d > 0).map(|d| (d, m)))
                .min_by_key(|(d, _)| *d)
                .map(|(_, m)| m.clone())
                .unwrap_or_else(|| members.first().cloned().unwrap_or_default()),
            ProxyGroup::Smart { .. } => self
                .health
                .pick_smart(name, members, "", &[])
                .unwrap_or_else(|| members.first().cloned().unwrap_or_default()),
            _ => sel
                .get(name)
                .filter(|cur| members.contains(cur))
                .cloned()
                .unwrap_or_else(|| members.first().cloned().unwrap_or_default()),
        }
    }

    /// /providers/proxies：真实 proxy-providers 列表 + default（全部节点，Compatible）。
    pub fn providers_json(&self) -> Value {
        let proxies = self.shared.proxies_snapshot();
        let order = self
            .shared
            .order
            .read()
            .map(|o| o.clone())
            .unwrap_or_default();
        let all: Vec<Value> = order
            .iter()
            .filter_map(|name| proxies.get(name).map(|p| self.node_json(name, p)))
            .collect();
        let mut providers = serde_json::Map::new();
        providers.insert(
            "default".to_string(),
            json!({
                "name": "default",
                "type": "Proxy",
                "vehicleType": "Compatible",
                "proxies": all,
                "updatedAt": ""
            }),
        );
        if let Ok(map) = self.shared.providers.read() {
            for name in &self.shared.provider_order {
                if let Some(state) = map.get(name) {
                    let nodes: Vec<Value> = state
                        .proxies
                        .iter()
                        .map(|p| self.node_json(p.name(), p))
                        .collect();
                    providers.insert(
                        name.clone(),
                        json!({
                            "name": state.name,
                            "type": "Proxy",
                            "vehicleType": state.vehicle_type,
                            "proxies": nodes,
                            "updatedAt": state.updated_at_ms,
                        }),
                    );
                }
            }
        }
        json!({ "providers": providers })
    }

    pub fn select_group(&self, group: &str, node: &str) -> bool {
        if !self.shared.groups.contains_key(group) {
            return false;
        }
        if !self.shared.expanded_members(group).iter().any(|m| m == node) {
            return false;
        }
        if let Ok(mut pending) = self.shared.pending_selected.write() {
            pending.remove(group);
        }
        let snapshot = match self.selected.write() {
            Ok(mut guard) => {
                guard.insert(group.to_string(), node.to_string());
                guard.clone()
            }
            Err(_) => return false,
        };
        if self.store_selected {
            save_selected_file(&selected_file_path(), &snapshot);
        }
        true
    }
}

/// peek 客户端首包嗅探域名：最多等 300ms 凑齐可解析的首包，不消费任何字节。
async fn sniff_peek(client: &TcpStream, protocol: &str) -> Option<String> {
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(300);
    loop {
        match tokio::time::timeout_at(deadline, client.peek(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                if let Some(host) = crate::sniffer::sniff_domain(protocol, &buf[..n]) {
                    return Some(host);
                }
                // 首包还不完整：短暂等待更多数据再 peek。
                if tokio::time::Instant::now() >= deadline {
                    return None;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            _ => return None,
        }
    }
}

#[cfg(test)]
mod provider_core_tests {
    use super::*;

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "dance-rs-core-test-{}-{tag}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn file_provider_use_filter_and_providers_json() {
        let dir = temp_dir("file-provider");
        let sub = dir.join("sub.yaml");
        std::fs::write(
            &sub,
            "proxies:\n  - { name: HK-1, type: ss, server: 1.1.1.1, port: 8388, cipher: aes-256-gcm, password: p }\n  - { name: US-1, type: ss, server: 2.2.2.2, port: 8388, cipher: aes-256-gcm, password: p }\n  - { name: cns-node, type: cns, server: 3.3.3.3, port: 443, password: pw }\n",
        )
        .unwrap();
        let yaml = format!(
            r#"
proxies:
  - {{ name: front, type: ss, server: 9.9.9.9, port: 8388, cipher: aes-256-gcm, password: p }}
proxy-providers:
  sub:
    type: file
    path: {}
    override:
      additional-prefix: "[s] "
      dialer-proxy: front
proxy-groups:
  - name: G
    type: select
    proxies: [DIRECT]
    use: [sub]
    filter: "HK|US"
    icon: "https://example.com/g.png"
  - {{ name: ALL, type: select, include-all: true, exclude-type: "dns" }}
rules:
  - MATCH,G
"#,
            sub.display()
        );
        let cfg = Config::from_str(&yaml).unwrap();
        let core = Core::new(cfg, None);
        let proxies = core.proxies_json();
        let g = &proxies["proxies"]["G"];
        assert_eq!(g["all"], json!(["DIRECT", "[s] HK-1", "[s] US-1"]));
        assert_eq!(g["icon"], "https://example.com/g.png");
        assert_eq!(proxies["proxies"]["[s] cns-node"]["type"], "Cns");
        let all = &proxies["proxies"]["ALL"]["all"];
        assert!(all.as_array().unwrap().iter().any(|v| v == "[s] cns-node"));
        assert!(all.as_array().unwrap().iter().any(|v| v == "front"));
        // dialer-proxy 生效：选 [s] HK-1 解析为 front -> [s] HK-1 链。
        assert!(core.select_group("G", "[s] HK-1"));
        let sel = core.selected.read().unwrap().clone();
        let resolved = core
            .shared
            .resolve_name("G", &sel, None, "example.com", &[])
            .unwrap();
        match resolved {
            Resolved::Relay(chain) => {
                let names: Vec<&str> = chain.iter().map(|p| p.name()).collect();
                assert_eq!(names, vec!["front", "[s] HK-1"]);
            }
            other => panic!("expected relay chain, got {other:?}"),
        }
        let providers = core.providers_json();
        assert_eq!(providers["providers"]["sub"]["vehicleType"], "File");
        assert_eq!(
            providers["providers"]["sub"]["proxies"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert!(providers["providers"]["default"].is_object());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_provider_uses_path_cache_first() {
        let dir = temp_dir("http-cache");
        let cache = dir.join("cache.yaml");
        std::fs::write(
            &cache,
            "proxies:\n  - { name: Cached, type: ss, server: 1.1.1.1, port: 8388, cipher: aes-256-gcm, password: p }\n",
        )
        .unwrap();
        // URL 不可达：启动应先用缓存节点，后台刷新失败不影响现有节点。
        let yaml = format!(
            r#"
proxy-providers:
  sub:
    type: http
    url: http://127.0.0.1:1/sub.yaml
    path: {}
proxy-groups:
  - {{ name: G, type: select, use: [sub] }}
rules:
  - MATCH,G
"#,
            cache.display()
        );
        let cfg = Config::from_str(&yaml).unwrap();
        let core = Core::new(cfg, None);
        assert_eq!(
            core.proxies_json()["proxies"]["G"]["all"],
            json!(["Cached"])
        );
        assert_eq!(
            core.providers_json()["providers"]["sub"]["vehicleType"],
            "HTTP"
        );
        drop(core);
        let _ = std::fs::remove_dir_all(&dir);
    }

#[test]
    fn slow_http_provider_does_not_block_startup() {
        use std::io::{Read, Write};
        // 慢 provider：延迟 2 秒才返回订阅。Core::new 必须秒返回（空组），
        // 后台填充后节点出现且组选择自动修正到该节点。
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                std::thread::sleep(std::time::Duration::from_secs(2));
                let body = "proxies:\n  - { name: Slow-1, type: ss, server: 1.1.1.1, port: 8388, cipher: aes-256-gcm, password: p }\n";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/yaml\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        let yaml = format!(
            r#"
proxy-providers:
  sub:
    type: http
    url: http://127.0.0.1:{port}/sub.yaml
proxy-groups:
  - {{ name: G, type: select, use: [sub] }}
rules:
  - MATCH,G
"#
        );
        let cfg = Config::from_str(&yaml).unwrap();
        let start = std::time::Instant::now();
        let core = Core::new(cfg, None);
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(1),
            "Core::new blocked for {elapsed:?}"
        );
        // 填充前组为空。
        assert_eq!(core.proxies_json()["proxies"]["G"]["all"], json!([]));
        // 后台填充后节点出现。
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
        loop {
            let all = core.proxies_json()["proxies"]["G"]["all"].clone();
            if all == json!(["Slow-1"]) {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "provider node never appeared, all={all}"
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert_eq!(core.proxies_json()["proxies"]["G"]["now"], json!("Slow-1"));
        drop(core);
    }

    #[test]
    fn store_selected_roundtrip() {
        let dir = temp_dir("store-selected");
        let file = dir.join("selected.json");
        std::env::set_var("DANCE_RS_SELECTED_FILE", &file);
        let yaml = r#"
profile:
  store-selected: true
proxies:
  - { name: A, type: ss, server: 1.1.1.1, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: B, type: ss, server: 2.2.2.2, port: 8388, cipher: aes-256-gcm, password: p }
proxy-groups:
  - { name: G, type: select, proxies: [A, B] }
rules:
  - MATCH,G
"#;
        {
            let core = Core::new(Config::from_str(yaml).unwrap(), None);
            assert!(core.select_group("G", "B"));
        }
        assert!(file.exists());
        let core = Core::new(Config::from_str(yaml).unwrap(), None);
        assert_eq!(core.proxies_json()["proxies"]["G"]["now"], "B");
        // configs 回显 profile/hosts/tun 等。
        let configs = core.configs_json();
        assert_eq!(configs["profile"]["store-selected"], true);
        assert!(configs.get("hosts").is_some());
        assert!(configs["tun"].get("mtu").is_some());
        drop(core);
        std::env::remove_var("DANCE_RS_SELECTED_FILE");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
