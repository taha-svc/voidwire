//! The `voidwire` command line (also installed as `vw`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;
use voidwire_core::home::default_home;
use voidwire_core::pairings::default_client_home;

mod client_commands;
mod migrate;
mod relay_ca;
pub mod relay_choice;
mod server_commands;
pub mod service;

use client_commands::ConnectArgs;
use server_commands::{LinkArgs, RotateKeyArgs, ServeArgs};

#[derive(Parser)]
#[command(
    name = "voidwire",
    version,
    about = "End-to-end encrypted TCP tunnels through a relay you choose"
)]
struct Cli {
    /// Server home [default: $VOIDWIRE_HOME, else ~/.voidwire]
    #[arg(long, global = true, value_name = "DIR")]
    home: Option<PathBuf>,
    /// Client home [default: $VOIDWIRE_CLIENT_HOME, else ~/.voidwire-client]
    #[arg(long, global = true, value_name = "DIR")]
    client_home: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Register a tunnel with --port, then serve every tunnel in the home
    Serve(ServeArgs),
    /// Mint a single-use pairing link for a tunnel
    Link(LinkArgs),
    /// List a tunnel's devices and pending links
    Devices {
        /// Tunnel name
        #[arg(long, short)]
        name: String,
    },
    /// Unpin a device; a running server closes its connections
    Revoke {
        /// Tunnel name
        #[arg(long, short)]
        name: String,
        /// Device id, as `devices` lists it
        #[arg(long)]
        device: String,
    },
    /// Replace the server key, optionally keeping the old key for a grace period
    RotateKey(RotateKeyArgs),
    /// Show the server id, relays, whether serve runs, and each tunnel
    Status,
    /// Show the newest audit log entries
    Audit {
        /// Most entries to show, 1 to 1000
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=1000))]
        limit: u32,
    },
    /// Listen locally for a tunnel, enrolling first if given a pairing link
    Connect(ConnectArgs),
    /// Connect once, then print the path (direct or relay) and its round trip
    Probe {
        /// Pairing link, `-` to read the link from stdin, or the tunnel name
        /// of a saved pairing
        #[arg(value_name = "LINK|-|TUNNEL")]
        target: String,
    },
    /// List this client's pairings with their device ids
    Whoami,
    /// Print the home's systemd user unit or launchd LaunchAgent for serve;
    /// --install writes it
    Service(service::ServiceArgs),
    /// Import a 0.1 home's tunnels, targets and caps; devices pair again
    Migrate {
        /// 0.1 home holding voidwire.sqlite [default: the home]
        #[arg(long, value_name = "DIR")]
        from: Option<PathBuf>,
    },
}

/// Entry point shared by the `voidwire` and `vw` binaries.
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
    let home = cli.home.unwrap_or_else(default_home);
    let client_home = cli.client_home.unwrap_or_else(default_client_home);
    let result = tokio::runtime::Runtime::new()
        .map_err(anyhow::Error::from)
        .and_then(|runtime| runtime.block_on(dispatch(&home, &client_home, cli.command)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(home: &Path, client_home: &Path, command: Commands) -> anyhow::Result<()> {
    match command {
        Commands::Serve(args) => server_commands::serve(home, args).await,
        Commands::Link(args) => server_commands::link(home, args),
        Commands::Devices { name } => server_commands::devices(home, &name),
        Commands::Revoke { name, device } => server_commands::revoke(home, &name, &device),
        Commands::RotateKey(args) => server_commands::rotate_key(home, args),
        Commands::Status => server_commands::status(home),
        Commands::Audit { limit } => server_commands::audit(home, limit),
        Commands::Connect(args) => client_commands::connect(client_home, args).await,
        Commands::Probe { target } => client_commands::probe(client_home, &target).await,
        Commands::Whoami => client_commands::whoami(client_home),
        Commands::Service(args) => service::service(home, args),
        Commands::Migrate { from } => migrate::migrate(home, from.as_deref().unwrap_or(home)),
    }
}
