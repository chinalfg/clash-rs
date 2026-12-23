//! 基于 MaxMind DB（GeoLite2-Country）的精确 GeoIP 查询。
//!
//! 默认使用随二进制打包的 `geoip/GeoLite2-Country.mmdb`（约 3.3 MB，无需联网或外部文件）；
//! 若工作目录（CLI `-d` 指定的目录）存在同名文件，则加载它覆盖内置库，方便更新数据库。

use std::net::IpAddr;
use std::path::Path;
use std::sync::{LazyLock, RwLock};

use maxminddb::geoip2::Country;
use maxminddb::Reader;

static BUILTIN_DB: &[u8] = include_bytes!("../../geoip/GeoLite2-Country.mmdb");

static READER: LazyLock<RwLock<Reader<Vec<u8>>>> = LazyLock::new(|| {
    let reader = Reader::from_source(BUILTIN_DB.to_vec())
        .expect("embedded GeoLite2-Country.mmdb is valid");
    RwLock::new(reader)
});

/// 若工作目录存在 `GeoLite2-Country.mmdb`，用它覆盖内置数据库。
pub fn load_override(dir: &Path) {
    let path = dir.join("GeoLite2-Country.mmdb");
    match Reader::open_readfile(&path) {
        Ok(reader) => {
            *READER.write().unwrap_or_else(|e| e.into_inner()) = reader;
            tracing::info!("geoip: loaded {}", path.display());
        }
        Err(e) => tracing::debug!("geoip: no usable override at {}: {e}", path.display()),
    }
}

/// 返回 IP 所属 ISO 3166-1 alpha-2 国家码（如 `CN` / `US`）。
pub fn country(ip: IpAddr) -> Option<String> {
    let reader = READER.read().unwrap_or_else(|e| e.into_inner());
    let result = reader.lookup(ip).ok()?;
    let record: Country<'_> = result.decode::<Country<'_>>().ok()??;
    record
        .country
        .iso_code
        .or(record.registered_country.iso_code)
        .map(str::to_ascii_uppercase)
}

/// 判断 IP 是否属于中国大陆。
pub fn is_cn(ip: IpAddr) -> bool {
    country(ip).as_deref() == Some("CN")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn cn_ips() {
        assert!(is_cn(ip("180.101.51.73")), "baidu should be CN");
        assert!(is_cn(ip("153.3.238.127")), "baidu cdn should be CN");
        assert!(is_cn(ip("223.5.5.5")), "ali dns should be CN");
        assert!(is_cn(ip("114.114.114.114")), "114 dns should be CN");
        // 旧 /8 粗粒度网段漏判的中国 IP，现在能精确识别
        assert!(is_cn(ip("1.2.4.8")), "1.2.4.8 should be CN");
    }

    #[test]
    fn foreign_ips() {
        assert!(!is_cn(ip("104.20.23.154")), "cloudflare should not be CN");
        assert!(!is_cn(ip("8.8.8.8")), "google dns should not be CN");
        assert!(!is_cn(ip("1.1.1.1")), "cloudflare dns should not be CN");
        assert_eq!(country(ip("8.8.8.8")).as_deref(), Some("US"));
        assert_eq!(country(ip("1.1.1.1")).as_deref(), Some("AU"));
    }

    #[test]
    fn precise_country_codes() {
        assert_eq!(country(ip("180.101.51.73")).as_deref(), Some("CN"));
        assert_eq!(country(ip("1.1.1.1")).as_deref(), Some("AU"));
        assert_eq!(country(ip("8.8.8.8")).as_deref(), Some("US"));
    }
}
