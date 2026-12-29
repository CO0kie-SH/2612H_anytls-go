use anyhow::Result;
use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use anytls_rs::PROGRAM_VERSION_NAME;
use anytls_rs::client_app::{self, ClientArgs};
use anytls_rs::server_app::{self, ServerArgs};

#[derive(Parser, Debug)]
#[command(
    name = "anytls",
    version = "0.0.13",
    about = "AnyTLS Rust (unified single binary: client + server)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run local SOCKS5/HTTP proxy client
    Client(ClientArgs),
    /// Run AnyTLS proxy server
    Server(ServerArgs),
    /// Print version information
    Version,
}

/// Allow Go-style single-dash multi-letter flags (-sni, -dr, -padding-scheme) alongside -- flags.
fn normalize_args() -> Vec<String> {
    std::env::args()
        .map(|arg| match arg.as_str() {
            "-sni" => "--sni".to_string(),
            "-dr" => "--dr".to_string(),
            "-padding-scheme" => "--padding-scheme".to_string(),
            _ if arg.starts_with("-sni=") => format!("--{}", &arg[1..]),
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

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse_from(normalize_args());

    match cli.command {
        Commands::Client(args) => {
            init_logging();
            client_app::run(args).await
        }
        Commands::Server(args) => {
            init_logging();
            server_app::run(args).await
        }
        Commands::Version => {
            println!("{PROGRAM_VERSION_NAME}");
            Ok(())
        }
    }
}
