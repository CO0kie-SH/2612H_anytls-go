use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Mutex as AsyncMutex;
use tracing::{debug, error};

use crate::session::Client;
use crate::socksaddr::SocksAddr;
use crate::uot::{UotRequest, encode_uot_packet, read_uot_packet};

/// Bidirectional TCP <-> AnyTLS relay using a 32KB reusable read buffer and lock-free split halves.
/// AnyTLS has no half-close frame, so when either side finishes we close the stream promptly
/// (matching sing's bufio.CopyConn behavior and returning the session to the idle pool right away).
pub async fn relay_bidirectional(local: TcpStream, proxy: crate::session::AnyTlsStream) {
    let (mut lr, mut lw) = local.into_split();
    let (mut pr, pw) = proxy.split_io();

    let c2s = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match lr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if pw.write_chunk(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    };

    let s2c = async {
        loop {
            match pr.recv_chunk().await {
                Ok(Some(chunk)) => {
                    if lw.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            }
        }
        let _ = lw.shutdown().await;
    };

    tokio::select! {
        _ = c2s => {}
        _ = s2c => {}
    }

    pw.close().await;
}
async fn create_proxy(
    client: &Arc<Client>,
    dest: &SocksAddr,
) -> io::Result<crate::session::AnyTlsStream> {
    let mut stream = client.create_stream().await?;
    if let Err(e) = dest.write_to(&mut stream).await {
        stream.close().await;
        return Err(e);
    }
    Ok(stream)
}

/// Handle a local TCP proxy connection (auto-detects SOCKS5 vs HTTP/HTTPS CONNECT).
pub async fn handle_tcp_inbound(conn: TcpStream, client: Arc<Client>) {
    let mut peek = [0u8; 1];
    match conn.peek(&mut peek).await {
        Ok(0) | Err(_) => return,
        Ok(_) => {}
    }

    let res = match peek[0] {
        0x05 => handle_socks5(conn, client).await,
        _ => handle_http(conn, client).await,
    };

    if let Err(e) = res {
        debug!("inbound connection ended: {e}");
    }
}

async fn handle_socks5(mut conn: TcpStream, client: Arc<Client>) -> io::Result<()> {
    // Greeting: VER(1) NMETHODS(1) METHODS(NMETHODS)
    let ver = conn.read_u8().await?;
    if ver != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not socks5",
        ));
    }
    let nmethods = conn.read_u8().await? as usize;
    let mut methods = vec![0u8; nmethods];
    conn.read_exact(&mut methods).await?;

    // Reply: no authentication required (0x00)
    if !methods.contains(&0x00) {
        let _ = conn.write_all(&[0x05, 0xFF]).await;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "no acceptable socks5 auth method",
        ));
    }
    conn.write_all(&[0x05, 0x00]).await?;

    // Request: VER(1) CMD(1) RSV(1) ATYP + DST.ADDR + DST.PORT
    let mut head = [0u8; 3];
    conn.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid socks5 request version",
        ));
    }
    let cmd = head[1];
    let dest = SocksAddr::read_from(&mut conn).await?;

    if cmd == 0x03 {
        return handle_socks5_udp_associate(conn, client, dest).await;
    }

    if cmd != 0x01 {
        // Only CONNECT (0x01) and UDP ASSOCIATE (0x03) are supported
        let _ = conn
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("unsupported socks5 command: 0x{cmd:02x}"),
        ));
    }

    let proxy_stream = match create_proxy(&client, &dest).await {
        Ok(s) => s,
        Err(e) => {
            error!("CreateProxy({dest}): {e}");
            let _ = conn
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(e);
        }
    };

    // Success reply (bound addr 0.0.0.0:0)
    conn.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;

    relay_bidirectional(conn, proxy_stream).await;
    Ok(())
}

/// Parse an RFC 1928 SOCKS5 UDP datagram: RSV(2) + FRAG(1) + ATYP + DST.ADDR + DST.PORT + DATA.
async fn parse_socks5_udp_packet(pkt: &[u8]) -> io::Result<Option<(SocksAddr, &[u8])>> {
    if pkt.len() < 4 {
        return Ok(None);
    }
    if pkt[0] != 0x00 || pkt[1] != 0x00 || pkt[2] != 0x00 {
        // Ignore invalid RSV or fragmented UDP datagrams (FRAG != 0)
        return Ok(None);
    }
    let mut cursor = io::Cursor::new(&pkt[3..]);
    let dest = SocksAddr::read_from(&mut cursor).await?;
    let header_end = 3 + cursor.position() as usize;
    Ok(Some((dest, &pkt[header_end..])))
}

/// Encode an RFC 1928 SOCKS5 UDP datagram header + payload.
fn encode_socks5_udp_packet(src: &SocksAddr, payload: &[u8]) -> io::Result<Vec<u8>> {
    let addr_bytes = src.to_bytes()?;
    let mut out = Vec::with_capacity(3 + addr_bytes.len() + payload.len());
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2) + FRAG(0)
    out.extend_from_slice(&addr_bytes);
    out.extend_from_slice(payload);
    Ok(out)
}

async fn handle_socks5_udp_associate(
    mut tcp_conn: TcpStream,
    client: Arc<Client>,
    req_dest: SocksAddr,
) -> io::Result<()> {
    // Bind local UDP relay socket on the same IP as the accepted TCP connection
    let bind_ip = tcp_conn.local_addr()?.ip();
    let udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
    let udp_local = udp.local_addr()?;

    // Open AnyTLS stream to sing-box UoT v2 magic address
    let mut proxy_stream = match create_proxy(&client, &UotRequest::magic_destination_v2()).await {
        Ok(s) => s,
        Err(e) => {
            error!("CreateProxy(UoT v2): {e}");
            let _ = tcp_conn
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Err(e);
        }
    };

    // Write UoT v2 request header immediately so server completes handshake & sends cmdSYNACK promptly
    let uot_req = UotRequest {
        is_connect: false,
        destination: req_dest,
    };
    let req_bytes = uot_req.encode()?;
    if let Err(e) = proxy_stream.write_all(&req_bytes).await {
        proxy_stream.close().await;
        let _ = tcp_conn
            .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Err(e);
    }

    // Send SOCKS5 UDP ASSOCIATE reply with the bound local UDP address
    let bnd_bytes = SocksAddr::Ip(udp_local).to_bytes()?;
    let mut reply = Vec::with_capacity(3 + bnd_bytes.len());
    reply.extend_from_slice(&[0x05, 0x00, 0x00]);
    reply.extend_from_slice(&bnd_bytes);
    tcp_conn.write_all(&reply).await?;

    let (mut pr, pw) = proxy_stream.split_io();
    let client_udp_peer: Arc<AsyncMutex<Option<SocketAddr>>> = Arc::new(AsyncMutex::new(None));

    let udp_recv = Arc::new(udp);
    let udp_send = udp_recv.clone();
    let peer_for_u2t = client_udp_peer.clone();
    let peer_for_t2u = client_udp_peer.clone();

    // Local UDP -> AnyTLS UoT v2 stream
    let u2t = async {
        let mut buf = vec![0u8; 65535];
        let mut wire = Vec::with_capacity(2048);
        loop {
            let (n, src_addr) = match udp_recv.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            {
                let mut guard = peer_for_u2t.lock().await;
                *guard = Some(src_addr);
            }
            let Ok(Some((dest, payload))) = parse_socks5_udp_packet(&buf[..n]).await else {
                continue;
            };
            wire.clear();
            if encode_uot_packet(false, &dest, payload, &mut wire).is_err() {
                continue;
            }
            if pw.write_chunk(&wire).await.is_err() {
                break;
            }
        }
    };

    // AnyTLS UoT v2 stream -> Local UDP
    let t2u = async {
        loop {
            let (src_dest, payload) = match read_uot_packet(&mut pr, &uot_req).await {
                Ok(v) => v,
                Err(_) => break,
            };
            let peer = *peer_for_t2u.lock().await;
            let Some(client_peer) = peer else {
                continue;
            };
            if let Ok(socks_pkt) = encode_socks5_udp_packet(&src_dest, &payload) {
                let _ = udp_send.send_to(&socks_pkt, client_peer).await;
            }
        }
    };

    // RFC 1928: UDP association terminates when the controlling TCP connection closes
    let tcp_watch = async {
        let mut discard = [0u8; 64];
        loop {
            match tcp_conn.read(&mut discard).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    };

    tokio::select! {
        _ = tcp_watch => {}
        _ = u2t => {}
        _ = t2u => {}
    }

    pw.close().await;
    Ok(())
}

async fn handle_http(conn: TcpStream, client: Arc<Client>) -> io::Result<()> {
    let mut reader = BufReader::new(conn);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).await? == 0 {
        return Ok(());
    }

    let parts: Vec<&str> = request_line.trim_end().split_whitespace().collect();
    if parts.len() < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed HTTP request line",
        ));
    }
    let method = parts[0];
    let target = parts[1];
    let version = parts[2];

    // Read headers until blank line
    let mut headers = Vec::new();
    let mut host_header: Option<String> = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                host_header = Some(v.trim().to_string());
            }
            if k.eq_ignore_ascii_case("proxy-connection") {
                continue;
            }
        }
        headers.push(line);
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let dest = SocksAddr::parse_host_port(target)?;
        let mut proxy_stream = match create_proxy(&client, &dest).await {
            Ok(s) => s,
            Err(e) => {
                error!("CreateProxy({dest}): {e}");
                let _ = reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    .await;
                return Err(e);
            }
        };

        reader
            .get_mut()
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;

        // Drain any buffered bytes already read into BufReader before bidirectional copy
        let leftover = reader.buffer().to_vec();
        let raw_conn = reader.into_inner();
        if !leftover.is_empty() {
            proxy_stream.write_all(&leftover).await?;
        }

        relay_bidirectional(raw_conn, proxy_stream).await;
        Ok(())
    } else {
        // Plain HTTP proxy request (e.g. GET http://example.com/path HTTP/1.1)
        let (dest, path) = if let Ok(parsed) = url::Url::parse(target) {
            let host = parsed
                .host_str()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing host in URL"))?;
            let port = parsed.port_or_known_default().unwrap_or(80);
            let mut p = parsed.path().to_string();
            if let Some(q) = parsed.query() {
                p.push('?');
                p.push_str(q);
            }
            (SocksAddr::parse_host_port(&format!("{host}:{port}"))?, p)
        } else if let Some(host) = host_header {
            let hp = if host.contains(':') {
                host
            } else {
                format!("{host}:80")
            };
            (SocksAddr::parse_host_port(&hp)?, target.to_string())
        } else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cannot determine HTTP proxy destination",
            ));
        };

        let mut proxy_stream = match create_proxy(&client, &dest).await {
            Ok(s) => s,
            Err(e) => {
                error!("CreateProxy({dest}): {e}");
                let _ = reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                    .await;
                return Err(e);
            }
        };

        let mut req_buf = format!("{method} {path} {version}\r\n");
        for h in headers {
            req_buf.push_str(&h);
        }
        req_buf.push_str("\r\n");
        proxy_stream.write_all(req_buf.as_bytes()).await?;

        let leftover = reader.buffer().to_vec();
        let raw_conn = reader.into_inner();
        if !leftover.is_empty() {
            proxy_stream.write_all(&leftover).await?;
        }

        relay_bidirectional(raw_conn, proxy_stream).await;
        Ok(())
    }
}
