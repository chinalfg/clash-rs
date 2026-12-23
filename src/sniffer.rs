//! 域名嗅探：从 TCP 首包还原 TLS SNI / HTTP Host。
//!
//! 只解析、不消费：调用方用 peek 或缓冲首包，嗅探结果仅用于路由决策，
//! 原始字节完整转发，不破坏现有链路。

/// 嗅探首包中的域名。protocol 为 "TLS" 或 "HTTP"；解析不出返回 None。
pub fn sniff_domain(protocol: &str, data: &[u8]) -> Option<String> {
    match protocol {
        "TLS" => sniff_tls_sni(data),
        "HTTP" => sniff_http_host(data),
        _ => None,
    }
}

/// 解析 TLS ClientHello 的 server_name 扩展。
pub fn sniff_tls_sni(data: &[u8]) -> Option<String> {
    // TLS record: type(1)=22, version(2), length(2)
    if data.len() < 5 || data[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let body = data.get(5..5 + record_len.min(data.len().saturating_sub(5)))?;
    // Handshake: type(1)=1 ClientHello, length(3), version(2), random(32)
    if body.len() < 4 + 2 + 32 || body[0] != 0x01 {
        return None;
    }
    let mut off = 4 + 2 + 32;
    // session id
    let sid_len = *body.get(off)? as usize;
    off += 1 + sid_len;
    // cipher suites
    let cs_len = u16::from_be_bytes([*body.get(off)?, *body.get(off + 1)?]) as usize;
    off += 2 + cs_len;
    // compression methods
    let comp_len = *body.get(off)? as usize;
    off += 1 + comp_len;
    // extensions
    let ext_total = u16::from_be_bytes([*body.get(off)?, *body.get(off + 1)?]) as usize;
    off += 2;
    let ext_end = (off + ext_total).min(body.len());
    while off + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[off], body[off + 1]]);
        let ext_len = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
        off += 4;
        let ext = body.get(off..off + ext_len)?;
        if ext_type == 0x0000 {
            return parse_sni_extension(ext);
        }
        off += ext_len;
    }
    None
}

fn parse_sni_extension(ext: &[u8]) -> Option<String> {
    // server_name_list: length(2), then entries: type(1)=0, length(2), name
    if ext.len() < 2 {
        return None;
    }
    let mut off = 2;
    while off + 3 <= ext.len() {
        let name_type = ext[off];
        let name_len = u16::from_be_bytes([ext[off + 1], ext[off + 2]]) as usize;
        off += 3;
        let name = ext.get(off..off + name_len)?;
        if name_type == 0 {
            let host = String::from_utf8_lossy(name).trim().to_ascii_lowercase();
            if is_plausible_host(&host) {
                return Some(host);
            }
            return None;
        }
        off += name_len;
    }
    None
}

/// 解析 HTTP 请求头中的 Host。
pub fn sniff_http_host(data: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(data);
    let mut lines = text.lines();
    let first = lines.next()?;
    // 请求行形如 `GET /path HTTP/1.1`
    if !first.contains(" HTTP/") {
        return None;
    }
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let host = v.trim();
                // 去掉端口（IPv6 字面量带 [] 时保留括号内部分不处理，直接放弃）。
                let host = match host.rsplit_once(':') {
                    Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) => h,
                    _ => host,
                };
                let host = host.trim().to_ascii_lowercase();
                if is_plausible_host(&host) {
                    return Some(host);
                }
                return None;
            }
        }
    }
    None
}

fn is_plausible_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.contains('.')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn client_hello(sni: &str) -> Vec<u8> {
        let mut ext = Vec::new();
        // server_name extension
        let mut sni_ext = Vec::new();
        let entry_len = 1 + 2 + sni.len();
        sni_ext.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni.as_bytes());
        ext.extend_from_slice(&0x0000u16.to_be_bytes());
        ext.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]); // cipher suites
        body.push(1);
        body.push(0); // compression
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = vec![0x01];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);

        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn tls_sni_parsed() {
        let pkt = client_hello("www.example.com");
        assert_eq!(sniff_tls_sni(&pkt).as_deref(), Some("www.example.com"));
        assert_eq!(sniff_domain("TLS", &pkt).as_deref(), Some("www.example.com"));
        // 截断/非 TLS 不 panic。
        assert_eq!(sniff_tls_sni(&pkt[..10]), None);
        assert_eq!(sniff_tls_sni(b"GET / HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn http_host_parsed() {
        let req = b"GET /index.html HTTP/1.1\r\nHost: Example.COM:8080\r\nAccept: */*\r\n\r\n";
        assert_eq!(sniff_http_host(req).as_deref(), Some("example.com"));
        assert_eq!(sniff_http_host(b"garbage\r\n\r\n"), None);
    }
}
