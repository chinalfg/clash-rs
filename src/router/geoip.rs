//! 简化版 GeoIP 判断：内置常用中国 IP 网段。
//!
//! 注意：这是 MVP 的精简实现，用 /8 等大网段近似覆盖中国大陆 IP，
//! 精度有限（可能误判少量邻国/港澳台 IP）。生产环境建议改用
//! maxminddb 加载 GeoLite2 数据库。

use std::net::IpAddr;
use std::sync::LazyLock;

use crate::config::Cidr;

static CN_CIDRS: LazyLock<Vec<Cidr>> = LazyLock::new(|| {
    // 仅保留「整段基本确定属于中国大陆」的 /8 网段，宁漏判、不误判：
    // 误判国外为国内会让流量绕过代理直连泄露，比漏判（多走代理）更危险。
    const RAW: &[&str] = &[
        "14.0.0.0/8",
        "27.0.0.0/8",
        "36.0.0.0/8",
        "39.0.0.0/8",
        "42.0.0.0/8",
        "49.0.0.0/8",
        "58.0.0.0/8",
        "59.0.0.0/8",
        "60.0.0.0/8",
        "61.0.0.0/8",
        "101.0.0.0/8",
        "106.0.0.0/8",
        "110.0.0.0/8",
        "111.0.0.0/8",
        "112.0.0.0/8",
        "113.0.0.0/8",
        "114.0.0.0/8",
        "115.0.0.0/8",
        "116.0.0.0/8",
        "117.0.0.0/8",
        "118.0.0.0/8",
        "119.0.0.0/8",
        "120.0.0.0/8",
        "121.0.0.0/8",
        "122.0.0.0/8",
        "123.0.0.0/8",
        "124.0.0.0/8",
        "125.0.0.0/8",
        "153.0.0.0/8",
        "163.0.0.0/8",
        "171.0.0.0/8",
        "175.0.0.0/8",
        "180.0.0.0/8",
        "182.0.0.0/8",
        "183.0.0.0/8",
        "211.0.0.0/8",
        "218.0.0.0/8",
        "219.0.0.0/8",
        "220.0.0.0/8",
        "221.0.0.0/8",
        "222.0.0.0/8",
        "223.0.0.0/8",
    ];
    RAW.iter().map(|s| s.parse().expect("valid cidr")).collect()
});

/// 判断 IP 是否属于中国大陆（简化版）。
pub fn is_cn(ip: IpAddr) -> bool {
    CN_CIDRS.iter().any(|c| c.contains(ip))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cn_ips() {
        assert!(is_cn(ip("180.101.51.73")), "baidu should be CN");
        assert!(is_cn(ip("153.3.238.127")), "baidu cdn should be CN");
        assert!(is_cn(ip("223.5.5.5")), "ali dns should be CN");
        assert!(is_cn(ip("114.114.114.114")), "114 dns should be CN");
    }

    #[test]
    fn foreign_ips() {
        assert!(!is_cn(ip("104.20.23.154")), "example.com should not be CN");
        assert!(!is_cn(ip("8.8.8.8")), "google dns should not be CN");
        assert!(!is_cn(ip("1.1.1.1")), "cloudflare dns should not be CN");
    }
}
