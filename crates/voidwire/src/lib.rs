//! The `voidwire` command line (also installed as `vw`).

use std::process::ExitCode;

use clap::Parser;

pub mod relay_choice;

#[derive(Parser)]
#[command(
    name = "voidwire",
    version,
    about = "End-to-end encrypted TCP tunnels through a relay you choose"
)]
struct Cli {}

/// Entry point shared by the `voidwire` and `vw` binaries.
pub fn run() -> ExitCode {
    let _cli = Cli::parse();
    ExitCode::SUCCESS
}
