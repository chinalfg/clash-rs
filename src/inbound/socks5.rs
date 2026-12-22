//! SOCKS5 入站（服务端握手）。

use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::core::Core;
use crate::outbound::Target;

pub async fn handle(mut stream: TcpStream, core: Arc<Core>) -> anyhow::Result<()> {
    // 方法协商。
    let mut head = [0u8; 2];
    stream.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        anyhow::bail!("not socks5");
    }
    let nmethods = head[1] as usize;
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    // 第一版仅支持无认证（0x00）。
    if !methods.contains(&0x00) {
        stream.write_all(&[0x05, 0xff]).await?;
        anyhow::bail!("no acceptable auth method");
    }
    stream.write_all(&[0x05, 0x00]).await?;

    // 请求头：VER CMD RSV（ATYP 及后续地址由 parse_addr 读取）。
    let mut req = [0u8; 3];
    stream.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        // 仅支持 CONNECT。
        stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        anyhow::bail!("unsupported socks5 command: {}", req[1]);
    }
    let target = parse_addr(&mut stream).await?;

    // 成功响应，绑定地址回填 0.0.0.0:0。
    stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    core.handle(target, stream).await
}

async fn parse_addr(stream: &mut TcpStream) -> anyhow::Result<Target> {
    let mut atyp = [0u8; 1];
    stream.read_exact(&mut atyp).await?;
    let host = match atyp[0] {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize];
            stream.read_exact(&mut b).await?;
            String::from_utf8(b)?
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        a => anyhow::bail!("unsupported atyp: {a}"),
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    Ok(Target {
        host,
        port: u16::from_be_bytes(port),
    })
}
