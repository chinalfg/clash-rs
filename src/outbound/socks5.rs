//! SOCKS5 上游代理出站。

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::{encode_target_addr, Target};

pub struct Socks5Node {
    pub server: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

pub async fn connect(node: &Socks5Node, target: &Target) -> anyhow::Result<TcpStream> {
    let s = crate::net::tcp_connect((node.server.as_str(), node.port)).await?;
    handshake(s, node, target).await
}

/// 在已有流上做 SOCKS5 握手（relay 链式转发用）。
pub async fn handshake<S>(mut s: S, node: &Socks5Node, target: &Target) -> anyhow::Result<S>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{

    // 认证方法协商。
    if node.username.is_some() {
        s.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
        let mut resp = [0u8; 2];
        s.read_exact(&mut resp).await?;
        match resp[1] {
            0x00 => {}
            0x02 => {
                let u = node.username.as_deref().unwrap_or("");
                let p = node.password.as_deref().unwrap_or("");
                let mut auth = vec![0x01, u.len() as u8];
                auth.extend_from_slice(u.as_bytes());
                auth.push(p.len() as u8);
                auth.extend_from_slice(p.as_bytes());
                s.write_all(&auth).await?;
                let mut r = [0u8; 2];
                s.read_exact(&mut r).await?;
                if r[1] != 0x00 {
                    anyhow::bail!("socks5 username/password auth failed");
                }
            }
            m => anyhow::bail!("socks5 unsupported auth method: {m}"),
        }
    } else {
        s.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut resp = [0u8; 2];
        s.read_exact(&mut resp).await?;
        if resp[1] != 0x00 {
            anyhow::bail!("socks5 no acceptable auth method");
        }
    }

    // CONNECT 请求。
    let mut req = vec![0x05, 0x01, 0x00];
    req.extend_from_slice(&encode_target_addr(target));
    s.write_all(&req).await?;

    // 响应头。
    let mut resp = [0u8; 4];
    s.read_exact(&mut resp).await?;
    if resp[1] != 0x00 {
        anyhow::bail!("socks5 connect failed, code: {}", resp[1]);
    }
    // 跳过 BND.ADDR 与 BND.PORT。
    match resp[3] {
        0x01 => {
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await?;
        }
        0x04 => {
            let mut b = [0u8; 16];
            s.read_exact(&mut b).await?;
        }
        0x03 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize];
            s.read_exact(&mut b).await?;
        }
        a => anyhow::bail!("socks5 unexpected atyp: {a}"),
    }
    let mut port = [0u8; 2];
    s.read_exact(&mut port).await?;

    Ok(s)
}
