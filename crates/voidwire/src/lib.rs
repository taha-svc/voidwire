//! The `voidwire` command line (also installed as `vw`).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use voidwire_core::home::default_home;

pub mod relay_choice;
mod server_commands;
pub mod service;

use server_commands::{LinkArgs, ServeArgs};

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
    /// Show the server id, relays, whether serve runs, and each tunnel
    Status,
    /// Show the newest audit log entries
    Audit {
        /// Most entries to show, 1 to 1000
        #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=1000))]
        limit: u32,
    },
    /// Print the home's systemd user unit or launchd LaunchAgent for serve;
    /// --install writes it
    Service(service::ServiceArgs),
}

/// Entry point shared by the `voidwire` and `vw` binaries.
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    let home = cli.home.unwrap_or_else(default_home);
    let result = tokio::runtime::Runtime::new()
        .map_err(anyhow::Error::from)
        .and_then(|runtime| runtime.block_on(dispatch(&home, cli.command)));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

async fn dispatch(home: &Path, command: Commands) -> anyhow::Result<()> {
    match command {
        Commands::Serve(args) => server_commands::serve(home, args).await,
        Commands::Link(args) => server_commands::link(home, args),
        Commands::Devices { name } => server_commands::devices(home, &name),
        Commands::Revoke { name, device } => server_commands::revoke(home, &name, &device),
        Commands::Status => server_commands::status(home),
        Commands::Audit { limit } => server_commands::audit(home, limit),
        Commands::Service(args) => service::service(home, args),
    }
}
