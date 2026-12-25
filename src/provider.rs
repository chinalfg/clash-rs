//! proxy-providers：订阅节点加载、override-expr 改写、经代理下载。
//!
//! 加载策略（Core::new 同步阶段）：
//! - file：直接读 path；inline：用 payload 内嵌节点。
//! - http 且有 path 缓存：先读缓存（Core 随后后台刷新）。
//! - http 无缓存：同步拉取（超时 10s），失败只警告不阻塞启动超过超时；
//!   成功后写回 path 缓存（若配置了 path）。
//! - http 配置了 proxy（订阅出口）：经指定组/节点的出站流发 HTTP 请求，
//!   https 在代理流上再包一层 rustls（webpki 根证书校验）。

use std::collections::HashMap;
use std::time::Duration;

use serde_yaml::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::{Proxy, ProxyProviderConfig};
use crate::outbound::{connect_outbound, connect_relay, Target};
use crate::proxy::Resolved;

/// 单次 http 拉取超时。
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// 一个 provider 的运行状态（Core 持有，刷新时整体替换节点列表）。
#[derive(Debug, Clone)]
pub struct ProviderState {
    pub name: String,
    /// http / file / inline。
    pub kind: String,
    /// mihomo vehicleType：HTTP / File / Inline。
    pub vehicle_type: String,
    pub proxies: Vec<Proxy>,
    /// 节点名 -> dialer-proxy（节点自带或 override.dialer-proxy）。
    pub dialers: HashMap<String, String>,
    pub updated_at_ms: i64,
}

impl ProviderState {
    pub fn new(name: &str, cfg: &ProxyProviderConfig, load: ProviderLoad) -> Self {
        let vehicle_type = match cfg.kind.to_ascii_lowercase().as_str() {
            "file" => "File",
            "inline" => "Inline",
            _ => "HTTP",
        }
        .to_string();
        Self {
            name: name.to_string(),
            kind: cfg.kind.clone(),
            vehicle_type,
            proxies: load.proxies,
            dialers: load.dialers,
            updated_at_ms: now_ms(),
        }
    }

    pub fn node_names(&self) -> Vec<String> {
        self.proxies.iter().map(|p| p.name().to_string()).collect()
    }
}

/// provider 内容解析结果。
#[derive(Debug, Default)]
pub struct ProviderLoad {
    pub proxies: Vec<Proxy>,
    pub dialers: HashMap<String, String>,
    pub warnings: Vec<String>,
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// 编译筛选正则；非法正则警告并返回 None（等价不筛选）。
pub fn compile_regex(pat: &str) -> Option<regex::Regex> {
    match regex::Regex::new(pat) {
        Ok(re) => Some(re),
        Err(e) => {
            tracing::warn!("invalid filter regex {pat:?}: {e}");
            None
        }
    }
}

/// 解析 provider 文本内容：YAML `{proxies: [...]}` 或纯节点列表。
pub fn parse_provider_content(
    text: &str,
    cfg: &ProxyProviderConfig,
) -> Result<ProviderLoad, String> {
    let value: Value =
        serde_yaml::from_str(text).map_err(|e| format!("provider yaml parse failed: {e}"))?;
    let nodes = match &value {
        Value::Mapping(map) => map
            .get("proxies")
            .and_then(|p| p.as_sequence())
            .cloned()
            .ok_or_else(|| "provider content has no proxies list".to_string())?,
        Value::Sequence(seq) => seq.clone(),
        _ => return Err("provider content is not a mapping or list".to_string()),
    };
    Ok(parse_provider_values(nodes, cfg))
}

/// 对节点 YAML 列表依次做 override-expr、前后缀、dialer 提取、筛选，再反序列化。
pub fn parse_provider_values(nodes: Vec<Value>, cfg: &ProxyProviderConfig) -> ProviderLoad {
    let mut load = ProviderLoad::default();
    let filter = cfg.filter.as_deref().and_then(compile_regex);
    let exclude_filter = cfg.exclude_filter.as_deref().and_then(compile_regex);
    let exclude_type: Vec<String> = cfg
        .exclude_type
        .iter()
        .map(|t| t.to_ascii_lowercase())
        .collect();
    let mut seen = std::collections::HashSet::new();
    for mut node in nodes {
        if !node.is_mapping() {
            load.warnings.push("provider node is not a mapping, skipped".into());
            continue;
        }
        if let Some(ov) = &cfg.override_ {
            for expr in &ov.override_expr {
                if let Err(e) = apply_override_expr(&mut node, expr) {
                    load.warnings
                        .push(format!("override-expr {expr:?} failed: {e}"));
                }
            }
            // additional-prefix/suffix 加到节点名上。
            if ov.additional_prefix.is_some() || ov.additional_suffix.is_some() {
                if let Some(map) = node.as_mapping_mut() {
                    let old = map
                        .get("name")
                        .and_then(|n| n.as_str())
                        .unwrap_or_default()
                        .to_string();
                    let new = format!(
                        "{}{}{}",
                        ov.additional_prefix.as_deref().unwrap_or_default(),
                        old,
                        ov.additional_suffix.as_deref().unwrap_or_default()
                    );
                    map.insert("name".into(), Value::String(new));
                }
            }
        }
        let name = node
            .get("name")
            .and_then(|n| n.as_str())
            .unwrap_or("未命名节点")
            .to_string();
        let kind = node
            .get("type")
            .and_then(|t| t.as_str())
            .unwrap_or("unknown")
            .to_string();
        if let Some(re) = &filter {
            if !re.is_match(&name) {
                continue;
            }
        }
        if let Some(re) = &exclude_filter {
            if re.is_match(&name) {
                continue;
            }
        }
        if exclude_type.iter().any(|t| t == &kind.to_ascii_lowercase()) {
            continue;
        }
        if !seen.insert(name.clone()) {
            load.warnings
                .push(format!("provider node {name} duplicated, skipped"));
            continue;
        }
        // dialer-proxy：节点自带优先，其次 override.dialer-proxy。
        let dialer = node
            .get("dialer-proxy")
            .and_then(|d| d.as_str())
            .map(str::to_string)
            .filter(|d| !d.is_empty())
            .or_else(|| {
                cfg.override_
                    .as_ref()
                    .and_then(|ov| ov.dialer_proxy.clone())
                    .filter(|d| !d.is_empty())
            });
        if let Some(d) = dialer {
            load.dialers.insert(name.clone(), d);
        }
        match serde_yaml::from_value::<Proxy>(node) {
            Ok(p) => load.proxies.push(p),
            Err(_) => {
                load.warnings
                    .push(format!("节点「{name}」类型 {kind} 不支持或字段不完整，已跳过"));
                load.proxies.push(Proxy::Unsupported { name, kind });
            }
        }
    }
    load
}

// ---------------------------------------------------------------- override-expr

/// 路径段：映射键或序列下标。
#[derive(Debug, Clone, PartialEq, Eq)]
enum Seg {
    Key(String),
    Index(usize),
}

/// 对单个节点 YAML 应用一条 override-expr（jq 风格子集）。
///
/// 支持形式：
/// - `.field = "字面量"` / `.field = true` / `.field = 123`
/// - `.field = .other`（右侧路径缺失时不赋值）
/// - `.field = ("@" + .field)`、`"lit" + .path`、`.a + .b`
/// - `.field = [.path]` / `["lit", .path]`
/// - `(select(.network == "ws") | .["ws-opts"].headers.Host) = .servername`
/// - `(select(.type == "cns") | .headers.Host) = .servername`
/// - select 条件支持 `==` / `!=`，多条件以 `and` / `or` 连接。
pub fn apply_override_expr(node: &mut Value, expr: &str) -> Result<(), String> {
    let expr = expr.trim().trim_end_matches(';').trim();
    let eq = find_assignment(expr).ok_or_else(|| format!("no assignment in {expr:?}"))?;
    let (left, right) = (&expr[..eq], expr[eq + 1..].trim());
    let left = left.trim();
    // 左侧可选 (select(cond) | path) 包裹。
    let path_text = if left.starts_with('(') && left.ends_with(')') {
        let inner = &left[1..left.len() - 1];
        match split_top_level_char(inner, '|') {
            Some((cond_part, path_part)) => {
                let cond_part = cond_part.trim();
                let cond = cond_part
                    .strip_prefix("select(")
                    .and_then(|c| c.strip_suffix(')'))
                    .ok_or_else(|| format!("unsupported select form: {cond_part:?}"))?;
                if !eval_select(node, cond)? {
                    return Ok(());
                }
                path_part.trim().to_string()
            }
            None => inner.trim().to_string(),
        }
    } else {
        left.to_string()
    };
    let path = parse_path(&path_text)?;
    if path.is_empty() {
        return Err(format!("empty left path in {expr:?}"));
    }
    // 右侧基于赋值前的快照求值（.field = ("@" + .field) 用旧值）。
    let snapshot = node.clone();
    let Some(value) = eval_rhs(&snapshot, right)? else {
        return Ok(()); // 右侧路径缺失：不赋值，避免写出 null 覆盖原值。
    };
    set_path(node, &path, value);
    Ok(())
}

/// 找顶层赋值 `=`（不在引号/括号内，且不是 ==/!=/>=/<=）。
fn find_assignment(expr: &str) -> Option<usize> {
    let bytes = expr.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == b'\\' {
                    i += 1;
                } else if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth -= 1,
                b'=' if depth == 0 => {
                    let prev_ok = i == 0 || !matches!(bytes[i - 1], b'=' | b'!' | b'>' | b'<');
                    let next_ok = bytes.get(i + 1) != Some(&b'=');
                    if prev_ok && next_ok {
                        return Some(i);
                    }
                }
                _ => {}
            },
        }
        i += 1;
    }
    None
}

/// 在顶层（括号/引号外）按字符切分一次。
fn split_top_level_char(s: &str, target: char) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == b'\\' {
                    i += 1;
                } else if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b'(' | b'[' => depth += 1,
                b')' | b']' => depth -= 1,
                _ if b as char == target && depth == 0 => {
                    // 避免把 || 当作单竖线切分点。
                    if target == '|' && bytes.get(i + 1) == Some(&b'|') {
                        i += 1;
                    } else {
                        return Some((&s[..i], &s[i + 1..]));
                    }
                }
                _ => {}
            },
        }
        i += 1;
    }
    None
}

/// 顶层按分隔符切分全部段（引号/括号内不切）。
fn split_top_level_all(s: &str, target: char) -> Vec<String> {
    let mut parts = Vec::new();
    let mut rest = s;
    while let Some((a, b)) = split_top_level_char(rest, target) {
        parts.push(a.trim().to_string());
        rest = b;
    }
    parts.push(rest.trim().to_string());
    parts
}

fn eval_select(node: &Value, cond: &str) -> Result<bool, String> {
    // or 优先级低于 and（与 jq 一致的粗略实现）。
    for or_part in split_keyword(cond, "or") {
        let mut all = true;
        for and_part in split_keyword(&or_part, "and") {
            if !eval_condition(node, and_part.trim())? {
                all = false;
                break;
            }
        }
        if all {
            return Ok(true);
        }
    }
    Ok(false)
}

/// 按独立单词关键字切分（引号内不切）。
fn split_keyword(s: &str, keyword: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == b'\\' {
                    i += 1;
                } else if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if s[i..].starts_with(keyword)
                    && (i == 0 || bytes[i - 1].is_ascii_whitespace())
                    && bytes
                        .get(i + keyword.len())
                        .map(|c| c.is_ascii_whitespace())
                        .unwrap_or(true)
                {
                    parts.push(s[start..i].trim().to_string());
                    i += keyword.len();
                    start = i;
                    continue;
                }
            }
        }
        i += 1;
    }
    parts.push(s[start..].trim().to_string());
    parts.into_iter().filter(|p| !p.is_empty()).collect()
}

fn eval_condition(node: &Value, cond: &str) -> Result<bool, String> {
    for op in ["==", "!="] {
        if let Some(idx) = cond.find(op) {
            let (lhs, rhs) = (cond[..idx].trim(), cond[idx + op.len()..].trim());
            let path = parse_path(lhs)?;
            let actual = get_path(node, &path);
            let expected = eval_rhs(node, rhs)?;
            let eq = match (actual, expected) {
                (Some(a), Some(b)) => scalar_eq(a, &b),
                (None, None) => true,
                _ => false,
            };
            return Ok(if op == "==" { eq } else { !eq });
        }
    }
    // 裸路径：存在且非 false/null 即真。
    let path = parse_path(cond)?;
    Ok(match get_path(node, &path) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Null) | None => false,
        Some(_) => true,
    })
}

fn scalar_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::String(x), Value::String(y)) => x == y,
        _ => a == b || scalar_to_string(a) == scalar_to_string(b),
    }
}

fn scalar_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Null => String::new(),
        other => serde_yaml::to_string(other)
            .unwrap_or_default()
            .trim()
            .to_string(),
    }
}

/// 解析路径：`.a.b` / `.["a-b"].c` / `.a[0]`。
fn parse_path(text: &str) -> Result<Vec<Seg>, String> {
    let text = text.trim();
    let bytes = text.as_bytes();
    let mut segs = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'.' => {
                i += 1;
                let start = i;
                while i < bytes.len()
                    && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' || bytes[i] == b'-')
                {
                    i += 1;
                }
                if i > start {
                    segs.push(Seg::Key(text[start..i].to_string()));
                }
                // `.["key"]` 形式：点后直接跟 [，下一轮处理。
            }
            b'[' => {
                let close = find_closing_bracket(text, i)
                    .ok_or_else(|| format!("unclosed [ in path {text:?}"))?;
                let inner = text[i + 1..close].trim();
                if let Some(s) = parse_string_literal(inner) {
                    segs.push(Seg::Key(s));
                } else if let Ok(n) = inner.parse::<usize>() {
                    segs.push(Seg::Index(n));
                } else {
                    return Err(format!("unsupported path segment [{inner}]"));
                }
                i = close + 1;
            }
            b' ' | b'\t' => i += 1,
            _ => return Err(format!("unsupported path {text:?}")),
        }
    }
    Ok(segs)
}

fn find_closing_bracket(s: &str, open: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = open + 1;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == b'\\' {
                    i += 1;
                } else if b == q {
                    quote = None;
                }
            }
            None => match b {
                b'"' | b'\'' => quote = Some(b),
                b']' => return Some(i),
                _ => {}
            },
        }
        i += 1;
    }
    None
}

/// 解析字符串字面量（单/双引号），非字面量返回 None。
fn parse_string_literal(text: &str) -> Option<String> {
    let text = text.trim();
    let bytes = text.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let q = bytes[0];
    if (q != b'"' && q != b'\'') || bytes[bytes.len() - 1] != q {
        return None;
    }
    let inner = &text[1..text.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn get_path<'a>(node: &'a Value, path: &[Seg]) -> Option<&'a Value> {
    let mut cur = node;
    for seg in path {
        cur = match (seg, cur) {
            (Seg::Key(k), Value::Mapping(map)) => map.get(k.as_str())?,
            (Seg::Index(n), Value::Sequence(seq)) => seq.get(*n)?,
            _ => return None,
        };
    }
    Some(cur)
}

fn set_path(node: &mut Value, path: &[Seg], value: Value) {
    fn set_rec(cur: &mut Value, path: &[Seg], value: Value) {
        match &path[0] {
            Seg::Key(k) => {
                if !cur.is_mapping() {
                    *cur = Value::Mapping(serde_yaml::Mapping::new());
                }
                let map = cur.as_mapping_mut().expect("mapping checked");
                if path.len() == 1 {
                    map.insert(Value::String(k.clone()), value);
                } else {
                    let entry = map
                        .entry(Value::String(k.clone()))
                        .or_insert_with(|| Value::Mapping(serde_yaml::Mapping::new()));
                    set_rec(entry, &path[1..], value);
                }
            }
            Seg::Index(n) => {
                if !cur.is_sequence() {
                    *cur = Value::Sequence(Vec::new());
                }
                let seq = cur.as_sequence_mut().expect("sequence checked");
                while seq.len() <= *n {
                    seq.push(Value::Null);
                }
                if path.len() == 1 {
                    seq[*n] = value;
                } else {
                    set_rec(&mut seq[*n], &path[1..], value);
                }
            }
        }
    }
    if !path.is_empty() {
        set_rec(node, path, value);
    }
}

/// 右侧求值；路径缺失返回 Ok(None)（调用方不赋值）。
fn eval_rhs(node: &Value, text: &str) -> Result<Option<Value>, String> {
    let text = text.trim();
    // 数组字面量 [.path] / ["lit", .path]（整体被 [] 包裹时）。
    if text.starts_with('[') && find_closing_bracket(text, 0) == Some(text.len() - 1) {
        let inner = &text[1..text.len() - 1];
        if inner.trim().is_empty() {
            return Ok(Some(Value::Sequence(Vec::new())));
        }
        let mut items = Vec::new();
        for part in split_top_level_all(inner, ',') {
            if let Some(v) = eval_rhs(node, &part)? {
                items.push(v);
            }
        }
        return Ok(Some(Value::Sequence(items)));
    }
    // 字符串拼接 "lit" + .path / .a + .b（顶层 +）。
    let plus_parts = split_top_level_all(text, '+');
    if plus_parts.len() > 1 {
        let mut out = String::new();
        for part in &plus_parts {
            match eval_rhs(node, part)? {
                Some(v) => out.push_str(&scalar_to_string(&v)),
                None => {} // 缺失段按空串拼接（jq 中 null + "x" == "x"）。
            }
        }
        return Ok(Some(Value::String(out)));
    }
    // 括号包裹 ("@" + .field) / (.path)。
    if text.starts_with('(') && text.ends_with(')') {
        return eval_rhs(node, &text[1..text.len() - 1]);
    }
    if let Some(s) = parse_string_literal(text) {
        return Ok(Some(Value::String(s)));
    }
    if text.starts_with('.') {
        let path = parse_path(text)?;
        return Ok(get_path(node, &path).cloned());
    }
    // 裸字面量 true/false/数字/null。
    match text {
        "true" => return Ok(Some(Value::Bool(true))),
        "false" => return Ok(Some(Value::Bool(false))),
        "null" | "~" => return Ok(Some(Value::Null)),
        _ => {}
    }
    if let Ok(n) = text.parse::<i64>() {
        return Ok(Some(Value::Number(n.into())));
    }
    if let Ok(f) = text.parse::<f64>() {
        return Ok(Some(Value::Number(serde_yaml::Number::from(f))));
    }
    Err(format!("unsupported override-expr rhs: {text:?}"))
}

// ---------------------------------------------------------------- 下载

struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    path_query: String,
}

fn parse_url(url: &str) -> Result<ParsedUrl, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("invalid url: {url}"))?;
    let https = match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        other => return Err(format!("unsupported url scheme: {other}")),
    };
    let rest = rest.split('#').next().unwrap_or(rest);
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, tail) = stripped
            .split_once(']')
            .ok_or_else(|| format!("invalid url host: {url}"))?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(if https { 443 } else { 80 });
        (h.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        match p.parse::<u16>() {
            Ok(port) => (h.to_string(), port),
            Err(_) => (authority.to_string(), if https { 443 } else { 80 }),
        }
    } else {
        (authority.to_string(), if https { 443 } else { 80 })
    };
    if host.is_empty() {
        return Err(format!("invalid url host: {url}"));
    }
    Ok(ParsedUrl {
        https,
        host,
        port,
        path_query: if path.is_empty() { "/".into() } else { path.to_string() },
    })
}

fn resolve_redirect(base: &ParsedUrl, location: &str) -> Result<String, String> {
    if location.contains("://") {
        return Ok(location.to_string());
    }
    let scheme = if base.https { "https" } else { "http" };
    let host = if base.host.contains(':') {
        format!("[{}]", base.host)
    } else {
        base.host.clone()
    };
    if let Some(rest) = location.strip_prefix("//") {
        return Ok(format!("{scheme}://{rest}"));
    }
    if location.starts_with('/') {
        return Ok(format!("{scheme}://{host}:{}{location}", base.port));
    }
    // 相对路径：替换 base 路径最后一段。
    let base_path = base.path_query.split('?').next().unwrap_or("/");
    let dir = base_path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    Ok(format!("{scheme}://{host}:{}{dir}/{location}", base.port))
}

/// 在独立线程里跑阻塞/异步下载并限时等待，避免在 tokio runtime 内调用 blocking API。
fn run_fetch_thread<T, F>(f: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(FETCH_TIMEOUT + Duration::from_secs(5))
        .map_err(|_| "provider fetch timed out".to_string())?
}

/// 直连下载（reqwest blocking，独立线程）。
pub fn fetch_http_direct(cfg: &ProxyProviderConfig) -> Result<String, String> {
    let cfg = cfg.clone();
    run_fetch_thread(move || {
        let url = cfg
            .url
            .clone()
            .ok_or_else(|| "http provider has no url".to_string())?;
        let client = reqwest::blocking::Client::builder()
            .timeout(FETCH_TIMEOUT)
            .build()
            .map_err(|e| e.to_string())?;
        let mut req = client.get(&url);
        let mut has_ua = false;
        for (k, vals) in &cfg.header {
            if k.eq_ignore_ascii_case("user-agent") {
                has_ua = true;
            }
            for v in vals {
                req = req.header(k, v);
            }
        }
        if !has_ua {
            req = req.header("User-Agent", "clash.meta");
        }
        let resp = req.send().map_err(|e| format!("provider fetch failed: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("provider fetch http {}", resp.status()));
        }
        resp.text().map_err(|e| format!("provider read failed: {e}"))
    })
}

/// 经指定出站（组/节点已解析）下载：代理流上发 HTTP，https 再包 rustls。
pub fn fetch_http_via(cfg: &ProxyProviderConfig, via: Resolved) -> Result<String, String> {
    fetch_http_via_bytes(cfg, via).map(|b| String::from_utf8_lossy(&b).to_string())
}

/// 同 fetch_http_via，但保留原始字节（rule-provider 的 mrs 二进制下载用）。
pub fn fetch_http_via_bytes(
    cfg: &ProxyProviderConfig,
    via: Resolved,
) -> Result<Vec<u8>, String> {
    let cfg = cfg.clone();
    run_fetch_thread(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        rt.block_on(async move {
            tokio::time::timeout(FETCH_TIMEOUT, fetch_via_async(&cfg, &via))
                .await
                .map_err(|_| "provider fetch via proxy timed out".to_string())?
        })
    })
}

async fn fetch_via_async(cfg: &ProxyProviderConfig, via: &Resolved) -> Result<Vec<u8>, String> {
    let mut url = cfg
        .url
        .clone()
        .ok_or_else(|| "http provider has no url".to_string())?;
    for _ in 0..=5 {
        let parsed = parse_url(&url)?;
        let target = Target {
            host: parsed.host.clone(),
            port: parsed.port,
        };
        let conn = match via {
            Resolved::Single(p) => connect_outbound(p, &target).await,
            Resolved::Relay(chain) => connect_relay(chain, &target).await,
        }
        .map_err(|e| format!("provider fetch connect via proxy failed: {e:#}"))?;
        let stream = conn.into_boxed_stream();
        let (status, headers, body) = if parsed.https {
            let tls = crate::outbound::tls::connect_any(stream, &parsed.host, false)
                .await
                .map_err(|e| format!("provider fetch tls failed: {e:#}"))?;
            http_get(tls, cfg, &parsed).await?
        } else {
            http_get(stream, cfg, &parsed).await?
        };
        if (300..400).contains(&status) {
            if let Some(loc) = headers.get("location") {
                url = resolve_redirect(&parsed, loc)?;
                continue;
            }
        }
        if !(200..300).contains(&status) {
            return Err(format!("provider fetch http {status}"));
        }
        return Ok(body);
    }
    Err("provider fetch too many redirects".to_string())
}

async fn http_get<S>(
    mut stream: S,
    cfg: &ProxyProviderConfig,
    parsed: &ParsedUrl,
) -> Result<(u16, HashMap<String, String>, Vec<u8>), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let host_header = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else if (parsed.https && parsed.port == 443) || (!parsed.https && parsed.port == 80) {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_header}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        parsed.path_query
    );
    let mut has_ua = false;
    for (k, vals) in &cfg.header {
        if k.eq_ignore_ascii_case("user-agent") {
            has_ua = true;
        }
        if k.eq_ignore_ascii_case("host") {
            continue;
        }
        for v in vals {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    if !has_ua {
        req.push_str("User-Agent: clash.meta\r\n");
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("provider fetch write failed: {e}"))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("provider fetch flush failed: {e}"))?;
    read_http_response(&mut stream).await
}

/// 读 HTTP 响应：按 Content-Length / chunked 判断完整，不等连接关闭。
async fn read_http_response<S>(
    stream: &mut S,
) -> Result<(u16, HashMap<String, String>, Vec<u8>), String>
where
    S: AsyncRead + Unpin,
{
    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    let mut tmp = [0u8; 8192];
    let header_end = loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("provider fetch read failed: {e}"))?;
        if n == 0 {
            return Err("provider fetch connection closed before headers".into());
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 256 * 1024 {
            return Err("provider fetch headers too large".into());
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("provider fetch bad status line: {status_line}"))?;
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let content_length: Option<usize> = headers
        .get("content-length")
        .and_then(|v| v.parse().ok());
    let mut body: Vec<u8> = buf.split_off(header_end);
    loop {
        let complete = if chunked {
            decode_chunked(&body).is_some()
        } else if let Some(len) = content_length {
            body.len() >= len
        } else {
            false // 无长度信息：读到 EOF。
        };
        if complete {
            break;
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| format!("provider fetch read failed: {e}"))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > 64 * 1024 * 1024 {
            return Err("provider content too large".into());
        }
    }
    let body = if chunked {
        decode_chunked(&body).unwrap_or(body)
    } else if let Some(len) = content_length {
        body.truncate(len);
        body
    } else {
        body
    };
    Ok((status, headers, body))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

/// 解码 chunked body；不完整返回 None。
fn decode_chunked(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let line_end = find_subslice(&data[pos..], b"\r\n")? + pos;
        let size_text = String::from_utf8_lossy(&data[pos..line_end]).to_string();
        let size = usize::from_str_radix(size_text.trim().split(';').next()?.trim(), 16).ok()?;
        let start = line_end + 2;
        if size == 0 {
            return Some(out);
        }
        if data.len() < start + size + 2 {
            return None;
        }
        out.extend_from_slice(&data[start..start + size]);
        pos = start + size + 2; // 跳过块尾 CRLF
    }
}

/// YAML Value 转 JSON Value（/configs 回显杂项字段用）。
pub fn yaml_to_json(v: &Value) -> serde_json::Value {
    match v {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                serde_json::json!(i)
            } else if let Some(u) = n.as_u64() {
                serde_json::json!(u)
            } else if let Some(f) = n.as_f64() {
                serde_json::json!(f)
            } else {
                serde_json::Value::Null
            }
        }
        Value::String(s) => serde_json::Value::String(s.clone()),
        Value::Sequence(seq) => {
            serde_json::Value::Array(seq.iter().map(yaml_to_json).collect())
        }
        Value::Mapping(map) => {
            let mut out = serde_json::Map::new();
            for (k, val) in map {
                let key = match k {
                    Value::String(s) => s.clone(),
                    other => scalar_to_string(other),
                };
                out.insert(key, yaml_to_json(val));
            }
            serde_json::Value::Object(out)
        }
        Value::Tagged(tagged) => yaml_to_json(&tagged.value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(yaml: &str) -> Value {
        serde_yaml::from_str(yaml).unwrap()
    }

    #[test]
    fn override_expr_user_forms() {
        // 1. 字面量赋值
        let mut n = node("name: a\ntype: vmess\nservername: front.example.com\n");
        apply_override_expr(&mut n, ".udp = true").unwrap();
        assert_eq!(n.get("udp").and_then(|v| v.as_bool()), Some(true));

        // 2. 路径引用
        apply_override_expr(&mut n, ".sni = .servername").unwrap();
        assert_eq!(n.get("sni").and_then(|v| v.as_str()), Some("front.example.com"));

        // 3. ("@" + .field) 用旧值拼接
        let mut n = node("name: a\ntype: http\npath: /abc\n");
        apply_override_expr(&mut n, ".path = (\"@\" + .path)").unwrap();
        assert_eq!(n.get("path").and_then(|v| v.as_str()), Some("@/abc"));

        // 4. select ws + 嵌套 headers.Host = .servername（自动建中间层）
        let mut n = node(
            "name: a\ntype: vmess\nnetwork: ws\nservername: cdn.example.com\nws-opts:\n  path: /ws\n",
        );
        apply_override_expr(
            &mut n,
            "(select(.network == \"ws\") | .[\"ws-opts\"].headers.Host) = .servername",
        )
        .unwrap();
        assert_eq!(
            n.get("ws-opts")
                .and_then(|w| w.get("headers"))
                .and_then(|h| h.get("Host"))
                .and_then(|v| v.as_str()),
            Some("cdn.example.com")
        );

        // 5. select 条件不命中时不改
        let mut n = node("name: a\ntype: vmess\nnetwork: tcp\nservername: cdn.example.com\n");
        apply_override_expr(
            &mut n,
            "(select(.network == \"ws\") | .[\"ws-opts\"].headers.Host) = .servername",
        )
        .unwrap();
        assert!(n.get("ws-opts").is_none());

        // 6. select cns headers.Host
        let mut n = node("name: a\ntype: cns\nservername: front.example.com\nheaders: {}\n");
        apply_override_expr(
            &mut n,
            "(select(.type == \"cns\") | .headers.Host) = .servername",
        )
        .unwrap();
        assert_eq!(
            n.get("headers")
                .and_then(|h| h.get("Host"))
                .and_then(|v| v.as_str()),
            Some("front.example.com")
        );

        // 7. 字符串字面量路径赋值
        let mut n = node("name: a\ntype: http\n");
        apply_override_expr(&mut n, ".path = \"@mix.example.com\"").unwrap();
        assert_eq!(n.get("path").and_then(|v| v.as_str()), Some("@mix.example.com"));

        // 8. select http + ("@" + .path)
        let mut n = node("name: a\ntype: http\npath: /x\n");
        apply_override_expr(
            &mut n,
            "(select(.type == \"http\") | .path) = (\"@\" + .path)",
        )
        .unwrap();
        assert_eq!(n.get("path").and_then(|v| v.as_str()), Some("@/x"));
        let mut n = node("name: a\ntype: vmess\npath: /x\n");
        apply_override_expr(
            &mut n,
            "(select(.type == \"http\") | .path) = (\"@\" + .path)",
        )
        .unwrap();
        assert_eq!(n.get("path").and_then(|v| v.as_str()), Some("/x"));

        // 9. 数组字面量 [.path] 与字符串拼接前缀
        let mut n = node("name: node1\ntype: vmess\nservername: cdn.example.com\n");
        apply_override_expr(&mut n, ".alpn = [.servername]").unwrap();
        assert_eq!(
            n.get("alpn")
                .and_then(|v| v.as_sequence())
                .map(|s| s.len()),
            Some(1)
        );
        apply_override_expr(&mut n, ".name = (\"[sub] \" + .name)").unwrap();
        assert_eq!(n.get("name").and_then(|v| v.as_str()), Some("[sub] node1"));

        // 右侧路径缺失：不赋值、不写 null。
        let mut n = node("name: a\ntype: cns\nheaders: { Host: keep.example.com }\n");
        apply_override_expr(
            &mut n,
            "(select(.type == \"cns\") | .headers.Host) = .servername",
        )
        .unwrap();
        assert_eq!(
            n.get("headers")
                .and_then(|h| h.get("Host"))
                .and_then(|v| v.as_str()),
            Some("keep.example.com")
        );
    }

    #[test]
    fn parse_provider_content_forms_and_override() {
        let mut cfg = ProxyProviderConfig::default();
        cfg.override_ = Some(crate::config::ProviderOverride {
            additional_prefix: Some("[s] ".into()),
            additional_suffix: None,
            override_expr: vec![".udp = true".into()],
            dialer_proxy: Some("front".into()),
        });
        let text = r#"
proxies:
  - { name: A, type: ss, server: 1.1.1.1, port: 8388, cipher: aes-256-gcm, password: p }
  - { name: B, type: cns, server: 2.2.2.2, port: 443, password: pw, dialer-proxy: own }
"#;
        let load = parse_provider_content(text, &cfg).unwrap();
        assert_eq!(load.proxies.len(), 2);
        assert_eq!(load.proxies[0].name(), "[s] A");
        assert_eq!(load.dialers.get("[s] A").map(|s| s.as_str()), Some("front"));
        // 节点自带 dialer-proxy 优先于 override。
        assert_eq!(load.dialers.get("[s] B").map(|s| s.as_str()), Some("own"));

        // 纯列表形式。
        let list = "- { name: C, type: ss, server: 3.3.3.3, port: 8388, cipher: aes-256-gcm, password: p }\n";
        let load = parse_provider_content(list, &ProxyProviderConfig::default()).unwrap();
        assert_eq!(load.proxies.len(), 1);
        assert_eq!(load.proxies[0].name(), "C");
    }

    #[test]
    fn file_provider_loading() {
        let dir = std::env::temp_dir().join(format!("dance-rs-provider-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("sub.yaml");
        std::fs::write(
            &path,
            "proxies:\n  - { name: F1, type: ss, server: 1.1.1.1, port: 8388, cipher: aes-256-gcm, password: p }\n",
        )
        .unwrap();
        let mut cfg = ProxyProviderConfig::default();
        cfg.kind = "file".into();
        cfg.path = Some(path.to_string_lossy().to_string());
        let text = std::fs::read_to_string(cfg.path.as_ref().unwrap()).unwrap();
        let load = parse_provider_content(&text, &cfg).unwrap();
        assert_eq!(load.proxies.len(), 1);
        assert_eq!(load.proxies[0].name(), "F1");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fetch_http_via_outbound_stream() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = stream.read(&mut tmp).unwrap();
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let req = String::from_utf8_lossy(&buf).to_string();
            assert!(req.starts_with("GET /sub.yaml HTTP/1.1\r\n"), "{req}");
            assert!(req.contains("User-Agent: clash.meta"), "{req}");
            let body = "proxies:\n  - { name: Via, type: ss, server: 1.1.1.1, port: 8388, cipher: aes-256-gcm, password: p }\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        });
        let mut cfg = ProxyProviderConfig::default();
        cfg.url = Some(format!("http://{addr}/sub.yaml"));
        // 以 DIRECT 为下载出口验证代理流 HTTP 请求路径（真实节点同路）。
        let via = Resolved::Single(Proxy::Direct {
            name: "DIRECT".into(),
        });
        let text = fetch_http_via(&cfg, via).unwrap();
        let load = parse_provider_content(&text, &cfg).unwrap();
        assert_eq!(load.proxies.len(), 1);
        assert_eq!(load.proxies[0].name(), "Via");
        server.join().unwrap();
    }

    #[test]
    fn chunked_decode_and_url_parse() {
        let data = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked(data).unwrap(), b"Wikipedia");
        assert!(decode_chunked(b"4\r\nWi").is_none());
        let u = parse_url("https://example.com:8443/sub?token=x").unwrap();
        assert!(u.https);
        assert_eq!(u.host, "example.com");
        assert_eq!(u.port, 8443);
        assert_eq!(u.path_query, "/sub?token=x");
        let u = parse_url("http://127.0.0.1/sub").unwrap();
        assert_eq!(u.port, 80);
    }
}
