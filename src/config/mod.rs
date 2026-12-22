//! Clash 配置解析模块。
//!
//! 支持 Clash YAML 配置的一个子集，包括：
//! - 入站端口（mixed-port）
//! - 出站代理（direct / shadowsocks / socks5 / http）
//! - 代理组（select / url-test）
//! - 路由规则（DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR / GEOIP / MATCH）

pub mod model;

pub use model::*;
