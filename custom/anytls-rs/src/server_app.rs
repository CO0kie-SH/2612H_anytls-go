use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::Args;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info};

use crate::PROGRAM_VERSION_NAME;
use crate::inbound::relay_bidirectional;
use crate::padding::SharedPadding;
use crate::session::{AnyTlsStream, BoxedStream, OnNewStreamFn, Session};
use crate::socksaddr::SocksAddr;
use crate::tls::build_server_config;
use crate::uot::{UotRequest, encode_uot_packet, read_uot_packet};
use crate::util::sha256_password;

#[derive(Args, Debug)]
pub struct ServerArgs {
    /// Server listen address
    #[arg(short = 'l', default_value = "0.0.0.0:8443")]
    pub listen: String,

    /// Password
    #[arg(short = 'p', default_value = "")]
    pub password: String,

    /// Optional custom padding-scheme file path
    #[arg(long = "padding-scheme", default_value = "")]
    pub padding_scheme: String,
}

async fn handle_server_stream(mut stream: AnyTlsStream) {
    let dest = match SocksAddr::read_from(&mut stream).await {
        Ok(d) => d,
        Err(e) => {
            debug!("ReadAddrPort: {e}");
            stream.close().await;
            return;
        }
    };

    let dest_str = dest.to_connect_string();
    if dest_str.contains("udp-over-tcp.arpa") {
        proxy_outbound_uot(stream).await;
        return;
    }

    let outbound = match TcpStream::connect(&dest_str).await {
        Ok(c) => {
            let _ = c.set_nodelay(true);
            c
        }
        Err(e) => {
            debug!("proxyOutboundTCP connect({dest_str}): {e}");
            let _ = stream.handshake_failure(&e.to_string()).await;
            stream.close().await;
            return;
        }
    };

    if let Err(e) = stream.handshake_success().await {
        debug!("handshake_success: {e}");
        stream.close().await;
        return;
    }

    relay_bidirectional(outbound, stream).await;
}

async fn resolve_udp_target(addr: &SocksAddr) -> Option<SocketAddr> {
    match addr {
        SocksAddr::Ip(sa) => Some(*sa),
        SocksAddr::Domain(host, port) => {
            let mut addrs = tokio::net::lookup_host((host.as_str(), *port)).await.ok()?;
            let mut first = None;
            for sa in &mut addrs {
                if sa.is_ipv4() {
                    return Some(sa);
                }
                if first.is_none() {
                    first = Some(sa);
                }
            }
            first
        }
    }
}

async fn proxy_outbound_uot(mut stream: AnyTlsStream) {
    let request = match UotRequest::read_from(&mut stream).await {
        Ok(r) => r,
        Err(e) => {
            debug!("proxyOutboundUoT ReadRequest: {e}");
            stream.close().await;
            return;
        }
    };

    let udp = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(u) => Arc::new(u),
        Err(e) => {
            debug!("proxyOutboundUoT bind udp: {e}");
            let _ = stream.handshake_failure(&e.to_string()).await;
            stream.close().await;
            return;
        }
    };

    if let Err(e) = stream.handshake_success().await {
        debug!("proxyOutboundUoT handshake_success: {e}");
        stream.close().await;
        return;
    }

    let (mut pr, pw) = stream.split_io();
    let udp_send = udp.clone();
    let udp_recv = udp;
    let req_for_read = request.clone();

    let t2u = async {
        loop {
            let (dest, payload) = match read_uot_packet(&mut pr, &req_for_read).await {
                Ok(v) => v,
                Err(_) => break,
            };
            if let Some(target_sa) = resolve_udp_target(&dest).await {
                let _ = udp_send.send_to(&payload, target_sa).await;
            }
        }
    };

    let u2t = async {
        let mut buf = vec![0u8; 65535];
        let mut wire = Vec::with_capacity(2048);
        loop {
            let (n, src_sa) = match udp_recv.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            wire.clear();
            let src = SocksAddr::Ip(src_sa);
            if encode_uot_packet(request.is_connect, &src, &buf[..n], &mut wire).is_err() {
                continue;
            }
            if pw.write_chunk(&wire).await.is_err() {
                break;
            }
        }
    };

    tokio::select! {
        _ = t2u => {}
        _ = u2t => {}
    }

    pw.close().await;
}

async fn handle_tls_connection(
    tcp: TcpStream,
    peer_addr: SocketAddr,
    acceptor: TlsAcceptor,
    password_sha256: [u8; 32],
    padding: SharedPadding,
) {
    let mut tls_stream = match acceptor.accept(tcp).await {
        Ok(s) => s,
        Err(e) => {
            debug!("tls accept({peer_addr}): {e}");
            return;
        }
    };

    let mut hash_buf = [0u8; 32];
    if tls_stream.read_exact(&mut hash_buf).await.is_err() || hash_buf != password_sha256 {
        debug!("fallback (auth failed): {peer_addr}");
        return;
    }

    let padding_len = match tls_stream.read_u16().await {
        Ok(n) => n as usize,
        Err(_) => {
            debug!("fallback (missing padding len): {peer_addr}");
            return;
        }
    };

    if padding_len > 0 {
        let mut pad_buf = vec![0u8; padding_len];
        if tls_stream.read_exact(&mut pad_buf).await.is_err() {
            debug!("fallback (short padding): {peer_addr}");
            return;
        }
    }

    let on_new_stream: OnNewStreamFn = Arc::new(|stream| {
        tokio::spawn(async move {
            handle_server_stream(stream).await;
        });
    });

    let boxed: BoxedStream = Box::new(tls_stream);
    let session = Session::new_server(boxed, on_new_stream, padding);
    let _ = session.run_server().await;
    session.close().await;
}

pub async fn run(args: ServerArgs) -> Result<()> {
    if args.password.is_empty() {
        bail!("please set -p password");
    }

    let padding = SharedPadding::new_default();
    if !args.padding_scheme.is_empty() {
        let bytes = std::fs::read(&args.padding_scheme).with_context(|| {
            format!(
                "failed to read padding-scheme file: {}",
                args.padding_scheme
            )
        })?;
        if padding.update(bytes) {
            info!("loaded padding scheme file: {}", args.padding_scheme);
        } else {
            error!("wrong format padding scheme file: {}", args.padding_scheme);
        }
    }

    let password_sha256 = sha256_password(&args.password);
    info!("[Server] {}", PROGRAM_VERSION_NAME);
    info!("[Server] Listening TCP {}", args.listen);

    let tls_config = build_server_config("")?;
    let acceptor = TlsAcceptor::from(tls_config);

    let listener = TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("listen server tcp: {}", args.listen))?;

    loop {
        match listener.accept().await {
            Ok((conn, peer)) => {
                let _ = conn.set_nodelay(true);
                let acc = acceptor.clone();
                let pad = padding.clone();
                tokio::spawn(async move {
                    handle_tls_connection(conn, peer, acc, password_sha256, pad).await;
                });
            }
            Err(e) => {
                error!("accept: {e}");
                break;
            }
        }
    }

    Ok(())
}
