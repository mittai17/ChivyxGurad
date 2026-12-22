//! ChivyxGurad developer and CI command-line interface.

use clap::{Parser, Subcommand};

/// ChivyxGurad CLI arguments.
#[derive(Debug, Parser)]
#[command(
    name = "chivyxgurad",
    version,
    about = "Post-quantum Soroban release assurance CLI"
)]
struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    command: Option<Commands>,
}

/// Available CLI subcommands.
#[derive(Debug, Subcommand)]
enum Commands {
    /// Display workspace protocol constants and version status.
    Status,
}

fn main() {
    let cli = Cli::parse();
    match cli.command {
        Some(Commands::Status) | None => {
            #[expect(clippy::print_stdout, reason = "CLI primary output")]
            {
                println!(
                    "chivyxgurad protocol v{} ({} bytes)",
                    chivyxgurad_protocol::RELEASE_MANIFEST_VERSION_V1,
                    chivyxgurad_protocol::RELEASE_MANIFEST_V1_LEN
                );
            }
        }
    }
}
