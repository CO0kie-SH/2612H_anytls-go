use std::io;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use clap::Parser;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;
use url::Url;

use anytls_rs::PROGRAM_VERSION_NAME;
use anytls_rs::inbound::handle_tcp_inbound;
use anytls_rs::padding::SharedPadding;
use anytls_rs::session::{BoxedStream, Client, DialOutFn};
use anytls_rs::tls::{build_client_config, make_server_name};
use anytls_rs::util::sha256_password;

#[derive(Parser, Debug)]
#[command(name = "anytls-client", version = "0.0.13", about = "AnyTLS Rust client")]
struct Args {
    /// Local SOCKS5/HTTP listen address
    #[arg(short = 'l', default_value = "127.0.0.1:1080")]
    listen: String,

    /// Server address (host:port) or anytls:// link
    #[arg(short = 's', default_value = "")]
    server: String,

    /// Server Name Indication
    #[arg(long = "sni", default_value = "")]
    sni: String,

    /// Password
    #[arg(short = 'p', default_value = "")]
    password: String,

    /// Reserved min idle session
    #[arg(short = 'm', default_value_t = 5)]
    min_idle_session: usize,

    /// Disable client session reuse
    #[arg(long = "dr", default_value_t = false)]
    disable_reuse: bool,
}

/// Allow Go-style single-dash multi-letter flags (-sni, -dr) alongside --sni, --dr.
fn normalize_args() -> Vec<String> {
    std::env::args()
        .map(|arg| match arg.as_str() {
            "-sni" => "--sni".to_string(),
            "-dr" => "--dr".to_string(),
            _ if arg.starts_with("-sni=") => format!("--{}", &arg[1..]),
            _ => arg,
        })
        .collect()
}

fn init_logging() {
    let level = std::env::var("LOG_LEVEL").unwrap_or_else(|_| "info".to_string());
    let filter = EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = Args::parse_from(normalize_args());

    if let Ok(parsed) = Url::parse(&args.server) {
        if parsed.scheme() == "anytls" {
            let host = parsed.host_str().unwrap_or("");
            if let Some(port) = parsed.port() {
                args.server = format!("{host}:{port}");
            } else {
                args.server = host.to_string();
            }
            if !parsed.username().is_empty() {
                if let Some(pw) = parsed.password() {
                    args.password = format!("{}:{pw}", parsed.username());
                } else {
                    args.password = parsed.username().to_string();
                }
            }
            for (k, v) in parsed.query_pairs() {
                if k == "sni" {
                    args.sni = v.into_owned();
                }
            }
        }
    }

    if args.server.is_empty() {
        bail!("please set -s server address");
    }
    if args.password.is_empty() {
        bail!("please set -p password");
    }
    if args.server.rsplit_once(':').is_none() {
        bail!("error server address (missing port): {}", args.server);
    }

    init_logging();

    let password_sha256 = sha256_password(&args.password);
    info!("[Client] {}", PROGRAM_VERSION_NAME);
    info!("[Client] socks5/http {} => {}", args.listen, args.server);

    let listener = TcpListener::bind(&args.listen)
        .await
        .with_context(|| format!("listen socks5 tcp: {}", args.listen))?;

    let key_log = std::env::var("TLS_KEY_LOG").ok();
    let tls_config = build_client_config(key_log.as_deref())?;
    let connector = TlsConnector::from(tls_config);
    let server_name = make_server_name(&args.sni)?;
    let server_addr = Arc::new(args.server);
    let padding = SharedPadding::new_default();

    let padding_for_dial = padding.clone();
    let dial_out: DialOutFn = Arc::new(move || {
        let connector = connector.clone();
        let server_name = server_name.clone();
        let server_addr = server_addr.clone();
        let padding = padding_for_dial.clone();
        Box::pin(async move {
            let tcp = TcpStream::connect(server_addr.as_str()).await?;
            let _ = tcp.set_nodelay(true);
            let mut tls_stream = connector
                .connect(server_name, tcp)
                .await
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("tls handshake: {e}")))?;

            // Send authentication packet: sha256(password) [32B] + padding0_len [2B BE] + padding0
            let pad_sizes = padding.load().generate_record_payload_sizes(0);
            let padding_len = pad_sizes.first().copied().unwrap_or(0).max(0) as usize;
            let mut auth = Vec::with_capacity(34 + padding_len);
            auth.extend_from_slice(&password_sha256);
            auth.extend_from_slice(&(padding_len as u16).to_be_bytes());
            auth.resize(34 + padding_len, 0);

            tls_stream.write_all(&auth).await?;
            tls_stream.flush().await?;

            let boxed: BoxedStream = Box::new(tls_stream);
            Ok(boxed)
        })
    });

    let client = Client::new(
        dial_out,
        padding,
        Duration::from_secs(30),
        Duration::from_secs(30),
        args.min_idle_session,
        args.disable_reuse,
    );

    loop {
        match listener.accept().await {
            Ok((conn, _)) => {
                let _ = conn.set_nodelay(true);
                let c = client.clone();
                tokio::spawn(async move {
                    handle_tcp_inbound(conn, c).await;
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
