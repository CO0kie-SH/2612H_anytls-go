use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::socksaddr::SocksAddr;

/// Magic domain used by sing-box UoT v2 (and anytls-go).
pub const MAGIC_ADDRESS_V2: &str = "sp.v2.udp-over-tcp.arpa";

// NOTE: sing-box uot.AddrParser uses DIFFERENT address family bytes than RFC 1928 SOCKS5!
// Reference: github.com/sagernet/sing/common/uot/protocol.go
const UOT_ATYP_IPV4: u8 = 0x00;
const UOT_ATYP_IPV6: u8 = 0x01;
const UOT_ATYP_FQDN: u8 = 0x02;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UotRequest {
    pub is_connect: bool,
    pub destination: SocksAddr,
}

impl UotRequest {
    pub fn magic_destination_v2() -> SocksAddr {
        SocksAddr::Domain(MAGIC_ADDRESS_V2.to_string(), 0)
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let addr_bytes = self.destination.to_bytes()?;
        let mut out = Vec::with_capacity(1 + addr_bytes.len());
        out.push(u8::from(self.is_connect));
        out.extend_from_slice(&addr_bytes);
        Ok(out)
    }

    pub async fn read_from<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Self> {
        let is_connect = r.read_u8().await? != 0;
        let destination = SocksAddr::read_from(r).await?;
        Ok(Self {
            is_connect,
            destination,
        })
    }
}

/// Encode a UoT address using sing-box uot.AddrParser (0x00=IPv4, 0x01=IPv6, 0x02=FQDN).
pub fn encode_uot_addr(addr: &SocksAddr, out: &mut Vec<u8>) -> io::Result<()> {
    match addr {
        SocksAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(UOT_ATYP_IPV4);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocksAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(UOT_ATYP_IPV6);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        SocksAddr::Domain(domain, port) => {
            let bytes = domain.as_bytes();
            if bytes.len() > 255 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "UoT domain name too long",
                ));
            }
            out.push(UOT_ATYP_FQDN);
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

/// Read a UoT address using sing-box uot.AddrParser (0x00=IPv4, 0x01=IPv6, 0x02=FQDN).
pub async fn read_uot_addr<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<SocksAddr> {
    let atyp = r.read_u8().await?;
    match atyp {
        UOT_ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(SocksAddr::Ip(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(ip)),
                port,
            )))
        }
        UOT_ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            r.read_exact(&mut ip).await?;
            let port = r.read_u16().await?;
            Ok(SocksAddr::Ip(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(ip)),
                port,
            )))
        }
        UOT_ATYP_FQDN => {
            let len = r.read_u8().await? as usize;
            let mut domain = vec![0u8; len];
            r.read_exact(&mut domain).await?;
            let port = r.read_u16().await?;
            let domain_str = String::from_utf8(domain).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 UoT domain")
            })?;
            Ok(SocksAddr::Domain(domain_str, port))
        }
        other => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("unsupported UoT address type: 0x{other:02x}"),
        )),
    }
}

/// Encode a single UoT v2 UDP packet into `out` (appends to `out`).
pub fn encode_uot_packet(
    is_connect: bool,
    destination: &SocksAddr,
    payload: &[u8],
    out: &mut Vec<u8>,
) -> io::Result<()> {
    if payload.len() > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP payload exceeds u16::MAX",
        ));
    }
    if !is_connect {
        encode_uot_addr(destination, out)?;
    }
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Read a single UoT v2 UDP packet from `r`.
pub async fn read_uot_packet<R: AsyncRead + Unpin>(
    r: &mut R,
    request: &UotRequest,
) -> io::Result<(SocksAddr, Vec<u8>)> {
    let dest = if request.is_connect {
        request.destination.clone()
    } else {
        read_uot_addr(r).await?
    };
    let len = r.read_u16().await? as usize;
    let mut payload = vec![0u8; len];
    r.read_exact(&mut payload).await?;
    Ok((dest, payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn roundtrip_uot_request_and_packets() {
        let req = UotRequest {
            is_connect: false,
            destination: SocksAddr::Ip("0.0.0.0:0".parse().unwrap()),
        };
        let encoded_req = req.encode().unwrap();
        let mut cursor = io::Cursor::new(encoded_req);
        let decoded_req = UotRequest::read_from(&mut cursor).await.unwrap();
        assert_eq!(decoded_req, req);

        let dests = vec![
            SocksAddr::Ip("127.0.0.1:53".parse().unwrap()),
            SocksAddr::Ip("[::1]:5353".parse().unwrap()),
            SocksAddr::Domain("dns.google".to_string(), 53),
        ];
        let mut wire = Vec::new();
        for d in &dests {
            encode_uot_packet(false, d, b"udp-hello", &mut wire).unwrap();
        }
        // Check first byte is 0x00 (sing-box uot.AddrParser IPv4)
        assert_eq!(wire[0], 0x00);

        let mut cursor = io::Cursor::new(wire);
        for d in &dests {
            let (got_d, got_p) = read_uot_packet(&mut cursor, &req).await.unwrap();
            assert_eq!(&got_d, d);
            assert_eq!(got_p, b"udp-hello");
        }
    }
}
