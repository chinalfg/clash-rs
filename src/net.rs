//! 双栈网络辅助：按目标地址族绑定 UDP，以及同时服务 IPv4/IPv6 的 TCP 监听。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::net::{TcpListener, UdpSocket};

/// 按目标地址族绑定一个临时 UDP socket。
///
/// Linux/Android 上 AF_INET6 socket 不保证能直接向 IPv4 目标发送
/// （取决于 `IPV6_V6ONLY` 与套接字封装），因此按目标地址族分别绑定最稳妥。
pub async fn bind_udp_for(target: SocketAddr) -> std::io::Result<UdpSocket> {
    if target.is_ipv6() {
        UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)).await
    } else {
        UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).await
    }
}

/// 绑定一个同时接受 IPv4 与 IPv6 的 TCP 监听（`[::]:port`，关闭 v6only）。
///
/// 仅在系统支持 IPv6 时可用；调用方失败后可回退到 IPv4 监听。
pub fn bind_tcp_dual(port: u16) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};

    let sock = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_only_v6(false)?;
    sock.set_reuse_address(true)?;
    sock.bind(&SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port).into())?;
    sock.listen(1024)?;
    sock.set_nonblocking(true)?;
    TcpListener::from_std(sock.into())
}

/// 出站拨号超时：上游黑洞时快速失败让组回退，不卡 OS SYN 超时。
pub const DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub async fn tcp_connect<A: tokio::net::ToSocketAddrs>(addr: A) -> std::io::Result<tokio::net::TcpStream> {
    match tokio::time::timeout(DIAL_TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
        Ok(r) => r,
        Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "dial timeout")),
    }
}
