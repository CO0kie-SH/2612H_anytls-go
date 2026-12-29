use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use clap::Parser;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info};
use tracing_subscriber::EnvFilter;

use anytls_rs::PROGRAM_VERSION_NAME;
use anytls_rs::padding::SharedPadding;
use anytls_rs::session::{AnyTlsStream, BoxedStream, OnNewStreamFn, Session};
use anytls_rs::socksaddr::SocksAddr;
use anytls_rs::tls::build_server_config;
use anytls_rs::util::sha256_password;

#[derive(Parser, Debug)]
#[command(name = "anytls-server", version = "0.0.13", about = "AnyTLS Rust server")]
struct Args {
    /// Server listen address
    #[arg(short = 'l', default_value = "0.0.0.0:8443")]
    listen: String,

    /// Password
    #[arg(short = 'p', default_value = "")]
    password: String,

    /// Optional custom padding-scheme file path
    #[arg(long = "padding-scheme", default_value = "")]
    padding_scheme: String,
}

fn normalize_args() -> Vec<String> {
    std::env::args()
        .map(|arg| match arg.as_str() {
            "-padding-scheme" => "--padding-scheme".to_string(),
            _ if arg.starts_with("-padding-scheme=") => format!("--{}", &arg[1..]),
            _ => arg,
        })
        .collect()
}

fn init_logging() {
    let level = std::env::var("LOG_LEVEL").unwrap_or_else(|_| "info".to_string());
    let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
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
        let msg = "udp-over-tcp is not enabled in TCP-only build";
        let _ = stream.handshake_failure(msg).await;
        stream.close().await;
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

    anytls_rs::inbound::relay_bidirectional(outbound, stream).await;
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

    // Auth packet: sha256(password) [32B] + padding0_len [2B BE] + padding0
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

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse_from(normalize_args());

    if args.password.is_empty() {
        bail!("please set -p password");
    }

    init_logging();

    let padding = SharedPadding::new_default();
    if !args.padding_scheme.is_empty() {
        let bytes = std::fs::read(&args.padding_scheme)
            .with_context(|| format!("failed to read padding-scheme file: {}", args.padding_scheme))?;
        if padding.update(bytes) {
            info!("loaded padding scheme file: {}", args.padding_scheme);
        } else {
            error!("wrong format padding scheme file: {}", args.padding_scheme);
        }
    }

    let password_sha256 = sha256_password(&args.password);
    info!("[Server] {}", PROGRAM_VERSION_NAME);
    info!("[Server] Listening TCP {}", args.listen);

    let listener = TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("listen server tcp: {}", args.listen))?;

    let tls_config = build_server_config("")?;
    let acceptor = TlsAcceptor::from(tls_config);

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
