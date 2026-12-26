//! DIRECT 直连出站。

use tokio::net::TcpStream;

use super::Target;

pub async fn connect(target: &Target) -> anyhow::Result<TcpStream> {
    let stream = crate::net::tcp_connect((target.host.as_str(), target.port)).await?;
    Ok(stream)
}
