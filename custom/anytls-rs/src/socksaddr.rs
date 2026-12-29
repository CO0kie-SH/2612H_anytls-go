use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_IPV6: u8 = 0x04;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SocksAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl SocksAddr {
    pub fn parse_host_port(addr: &str) -> io::Result<Self> {
        if let Ok(sa) = addr.parse::<SocketAddr>() {
            return Ok(Self::Ip(sa));
        }
        let (host, port_str) = addr
            .rsplit_once(':')
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing port"))?;
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let port: u16 = port_str
            .parse()
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port"))?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            Ok(Self::Ip(SocketAddr::new(ip, port)))
        } else {
            Ok(Self::Domain(host.to_string(), port))
        }
    }

    pub fn to_bytes(&self) -> io::Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(32);
        match self {
            SocksAddr::Ip(SocketAddr::V4(v4)) => {
                buf.push(ATYP_IPV4);
                buf.extend_from_slice(&v4.ip().octets());
                buf.extend_from_slice(&v4.port().to_be_bytes());
            }
            SocksAddr::Ip(SocketAddr::V6(v6)) => {
                buf.push(ATYP_IPV6);
                buf.extend_from_slice(&v6.ip().octets());
                buf.extend_from_slice(&v6.port().to_be_bytes());
            }
            SocksAddr::Domain(domain, port) => {
                let bytes = domain.as_bytes();
                if bytes.len() > 255 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "domain name too long",
                    ));
                }
                buf.push(ATYP_DOMAIN);
                buf.push(bytes.len() as u8);
                buf.extend_from_slice(bytes);
                buf.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(buf)
    }

    pub async fn write_to<W: AsyncWrite + Unpin>(&self, w: &mut W) -> io::Result<()> {
        let bytes = self.to_bytes()?;
        w.write_all(&bytes).await?;
        w.flush().await
    }

    pub async fn read_from<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Self> {
        let atyp = r.read_u8().await?;
        match atyp {
            ATYP_IPV4 => {
                let mut ip = [0u8; 4];
                r.read_exact(&mut ip).await?;
                let port = r.read_u16().await?;
                Ok(SocksAddr::Ip(SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(ip)),
                    port,
                )))
            }
            ATYP_IPV6 => {
                let mut ip = [0u8; 16];
                r.read_exact(&mut ip).await?;
                let port = r.read_u16().await?;
                Ok(SocksAddr::Ip(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::from(ip)),
                    port,
                )))
            }
            ATYP_DOMAIN => {
                let len = r.read_u8().await? as usize;
                let mut domain = vec![0u8; len];
                r.read_exact(&mut domain).await?;
                let port = r.read_u16().await?;
                let domain_str = String::from_utf8(domain).map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 domain")
                })?;
                Ok(SocksAddr::Domain(domain_str, port))
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported socks address type: 0x{other:02x}"),
            )),
        }
    }

    pub fn to_connect_string(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for SocksAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SocksAddr::Ip(sa) => write!(f, "{sa}"),
            SocksAddr::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn roundtrip_socksaddr() {
        let cases = vec![
            SocksAddr::Ip("127.0.0.1:8080".parse().unwrap()),
            SocksAddr::Ip("[::1]:443".parse().unwrap()),
            SocksAddr::Domain("example.com".to_string(), 443),
        ];
        for c in cases {
            let bytes = c.to_bytes().unwrap();
            let mut cursor = io::Cursor::new(bytes);
            let decoded = SocksAddr::read_from(&mut cursor).await.unwrap();
            assert_eq!(decoded, c);
        }
    }
}
