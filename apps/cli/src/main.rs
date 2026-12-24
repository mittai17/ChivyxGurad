//! Release evidence and explicit Testnet operations.

#[cfg(feature = "dashboard")]
mod dashboard;
mod index;
mod inventory;
mod ledger;
mod local;
mod portable;

use anyhow::{Result, ensure};
use chivyxgurad_crypto::{self as crypto, Ed25519SigningKey, MlDsa65SigningKey};
use chivyxgurad_evidence::ReleaseStatus;
use chivyxgurad_protocol::{EvidenceVerdict, RELEASE_MANIFEST_V1_LEN, RELEASE_MANIFEST_VERSION_V1};
use chivyxgurad_stellar::StellarError;
use chivyxgurad_verifier::{VerificationReport, verify_packet_offline};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

type Output = (u8, Value);

#[derive(Debug, Clone, Copy)]
enum OutputMode {
    Human,
    Json,
}

impl OutputMode {
    fn is_json(self) -> bool {
        matches!(self, Self::Json)
    }
}

#[derive(Debug, Parser)]
#[command(
    version,
    about = "Compare Soroban builds and review hybrid release evidence"
)]
struct Cli {
    /// Emit compact JSON on stdout.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Show the release protocol version.
    Status,
    /// Review local evidence in an interactive terminal. Never queries the ledger.
    #[cfg(feature = "dashboard")]
    Dashboard(dashboard::Inputs),
    /// Print a shell completion script to stdout.
    #[cfg(feature = "completions")]
    Completions {
        /// Shell to generate completions for.
        shell: clap_complete::Shell,
    },
    /// List application signature support and optional offline packet readiness.
    Inventory {
        #[arg(long)]
        packet: Option<PathBuf>,
    },
    /// Observe one page of finalized contract events on Testnet without submitting a transaction.
    IndexEvents {
        #[arg(long, value_parser = ["testnet"])]
        network: String,
        #[arg(long)]
        target: String,
        #[arg(
            long,
            conflicts_with = "previous",
            required_unless_present = "previous"
        )]
        start_ledger: Option<u32>,
        #[arg(long)]
        previous: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Snapshot the public policy of an owned Testnet contract.
    Init {
        #[command(flatten)]
        live: ledger::Scope,
        #[arg(long, default_value = "policy-public.json")]
        out: PathBuf,
    },
    /// Manage local signing keys.
    #[command(subcommand)]
    Keys(Keys),
    /// Exercise the guarded counter ABI on two local WASMs.
    Compare {
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        to: PathBuf,
        #[arg(long, default_value = "report.json")]
        out: PathBuf,
    },
    /// Compare Soroban WASM exports and ABI signatures without executing code.
    Interface {
        #[arg(long)]
        from: PathBuf,
        #[arg(long)]
        to: PathBuf,
        #[arg(long, default_value = "interface-report.json")]
        out: PathBuf,
    },
    /// Prepare, sign, simulate or submit a release.
    #[command(subcommand)]
    Release(Release),
    /// Check packet consistency offline, or reconcile a Testnet transaction.
    Verify {
        #[arg(long)]
        packet: PathBuf,
        #[arg(long,value_parser=["testnet"])]
        network: Option<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        source: Option<chivyxgurad_stellar::SourceAccount>,
        #[arg(long)]
        tx: Option<String>,
        /// Select an explicit Stellar Testnet RPC provider for live verification.
        #[arg(long, value_enum, requires = "tx")]
        rpc_provider: Option<ledger::RpcProvider>,
        /// Write a new local receipt only after successful live verification.
        #[arg(long, requires = "tx")]
        receipt_out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum Keys {
    /// Create a new private key; output includes only public material.
    Generate {
        #[arg(long)]
        algorithm: Algorithm,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, ValueEnum, Clone, Copy)]
enum Algorithm {
    Ed25519,
    #[value(name = "ml-dsa-65")]
    MlDsa65,
}

#[derive(Debug, Subcommand)]
enum Release {
    /// Export public artifacts and existing signatures as a deterministic offline packet.
    Export {
        #[arg(long)]
        packet: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Verify and unpack a previously exported packet into a new directory.
    Import {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Fetch deployed code, test the candidate and prepare an unsigned release.
    Prepare {
        #[command(flatten)]
        live: ledger::Scope,
        #[arg(long)]
        candidate: PathBuf,
        /// Existing build-info.json to bind to the proposed WASM.
        #[arg(long)]
        build_info: Option<PathBuf>,
        #[arg(long)]
        expires_at_ledger: u32,
        #[arg(long, default_value = "release-packet")]
        out: PathBuf,
    },
    /// Simulate and install the exact approved WASM on Testnet.
    Upload {
        #[arg(long)]
        packet: PathBuf,
        #[command(flatten)]
        live: ledger::Scope,
    },
    /// Sign a reviewed Testnet packet using a pinned manifest digest.
    Sign {
        #[command(flatten)]
        live: ledger::Scope,
        #[arg(long)]
        packet: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        manifest_sha256: String,
    },
    /// Check current policy and simulate without submitting.
    Simulate {
        #[arg(long)]
        packet: PathBuf,
        #[command(flatten)]
        live: ledger::Scope,
    },
    /// Simulate, prompt for explicit approval, then submit once.
    Execute {
        #[arg(long)]
        packet: PathBuf,
        #[command(flatten)]
        live: ledger::Scope,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mode = if cli.json {
        OutputMode::Json
    } else {
        OutputMode::Human
    };
    let (code, value) = match run(cli.command.unwrap_or(Command::Status), mode) {
        Ok(Some(output)) => output,
        Ok(None) => return ExitCode::SUCCESS,
        Err(err) => {
            let code = match err.downcast_ref::<StellarError>() {
                Some(
                    StellarError::TransactionPending { .. }
                    | StellarError::TransactionTimeout { .. },
                ) => 5,
                Some(_) => 4,
                None => 2,
            };
            (code, json!({"error":format!("{err:#}")}))
        }
    };
    let mut stdout = io::stdout().lock();
    let result = if mode.is_json() {
        writeln!(stdout, "{value}")
    } else if let Some(text) = value.get("message").and_then(Value::as_str) {
        writeln!(stdout, "{text}")
    } else {
        writeln!(stdout, "{value:#}")
    };
    if result.is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::from(code)
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    fs::File::create_new(path)?.write_all(bytes)?;
    Ok(())
}

fn run(command: Command, mode: OutputMode) -> Result<Option<Output>> {
    #[cfg(not(any(feature = "dashboard", feature = "completions")))]
    let _ = mode;
    let value = match command {
        #[cfg(feature = "dashboard")]
        Command::Dashboard(inputs) => {
            ensure!(!mode.is_json(), "dashboard does not support --json");
            dashboard::run(&inputs)?;
            return Ok(None);
        }
        #[cfg(feature = "completions")]
        Command::Completions { shell } => {
            use clap::CommandFactory;

            ensure!(!mode.is_json(), "completions does not support --json");
            let mut command = Cli::command();
            let mut buffer = Vec::new();
            clap_complete::generate(shell, &mut command, "chivyxgurad", &mut buffer);
            io::stdout().lock().write_all(&buffer)?;
            return Ok(None);
        }
        Command::Status => {
            json!({"message":format!("chivyxgurad protocol v{RELEASE_MANIFEST_VERSION_V1} ({RELEASE_MANIFEST_V1_LEN} bytes)"),"version":RELEASE_MANIFEST_VERSION_V1,"bytes":RELEASE_MANIFEST_V1_LEN})
        }
        Command::Inventory { packet } => inventory::inventory(packet.as_deref())?,
        Command::IndexEvents {
            network,
            target,
            start_ledger,
            previous,
            out,
        } => index::page(
            network.parse()?,
            &target,
            start_ledger,
            previous.as_deref(),
            &out,
        )?,
        Command::Init { live, out } => {
            let policy = live.policy()?;
            write_new(&out, &policy.to_canonical_json()?)?;
            json!({"policy":out,"network":"testnet","target":live.target,"current_wasm":hex::encode(policy.current_wasm_hash)})
        }
        Command::Keys(Keys::Generate { algorithm, out }) => generate(algorithm, &out)?,
        Command::Interface { from, to, out } => {
            return local::interface(&from, &to, &out).map(Some);
        }
        Command::Compare { from, to, out } => {
            let report = local::compare(&from, &to, &out)?;
            return Ok(Some((
                if report.verdict == EvidenceVerdict::Passed {
                    0
                } else {
                    3
                },
                json!(report),
            )));
        }
        Command::Release(action) => return run_release(action),
        Command::Verify {
            packet,
            network,
            target,
            source,
            tx,
            rpc_provider,
            receipt_out,
        } => {
            return match (network, target, source, tx) {
                (None, None, None, None) => Ok(summary(&verify_packet_offline(&packet)?)),
                (Some(network), Some(target), Some(source), Some(hash)) => ledger::Scope {
                    network,
                    target,
                    source,
                    rpc_provider: rpc_provider.unwrap_or_default(),
                }
                .reconcile(&packet, &hash, receipt_out.as_deref()),
                _ => anyhow::bail!(
                    "live verification requires --network testnet --target --source and --tx"
                ),
            }
            .map(Some);
        }
    };
    Ok(Some((0, value)))
}

fn run_release(action: Release) -> Result<Option<Output>> {
    let value = match action {
        Release::Export { packet, out } => portable::export(&packet, &out)?,
        Release::Import { file, out } => portable::import(&file, &out)?,
        Release::Prepare {
            live,
            candidate,
            build_info,
            expires_at_ledger,
            out,
        } => {
            return local::prepare(
                &live,
                &candidate,
                build_info.as_deref(),
                expires_at_ledger,
                &out,
            )
            .map(Some);
        }
        Release::Upload { packet, live } => return live.upload(&packet).map(Some),
        Release::Sign {
            live,
            packet,
            key,
            manifest_sha256,
        } => local::sign(&packet, &key, &manifest_sha256, &live)?,
        Release::Simulate { packet, live } => {
            return live.invoke(&packet, ledger::Mode::Simulate).map(Some);
        }
        Release::Execute { packet, live } => {
            return live.invoke(&packet, ledger::Mode::Execute).map(Some);
        }
    };
    Ok(Some((0, value)))
}

fn generate(algorithm: Algorithm, out: &Path) -> Result<Value> {
    fs::create_dir_all(out)?;
    let dir = out.canonicalize()?;
    ensure!(
        !dir.ancestors().any(|p| p.join(".git").exists()),
        "choose a key directory outside Git"
    );
    let (file, public, id) = match algorithm {
        Algorithm::Ed25519 => {
            let key = Ed25519SigningKey::try_generate()?;
            crypto::save_ed25519_key_file(dir.join("classical.key"), &key)?;
            (
                "classical.key",
                hex::encode(key.verifying_key_bytes()),
                key.key_id(),
            )
        }
        Algorithm::MlDsa65 => {
            let key = MlDsa65SigningKey::try_generate()?;
            crypto::save_mldsa65_key_file(dir.join("pq.key"), &key)?;
            (
                "pq.key",
                hex::encode(key.verifying_key_bytes()),
                key.key_id(),
            )
        }
    };
    Ok(json!({"file":file,"public_key":public,"key_id":hex::encode(id.0)}))
}

fn summary(report: &VerificationReport) -> Output {
    let checks: Vec<_> = report
        .checks()
        .iter()
        .map(|c| json!({"check":c.name,"status":c.status.to_string(),"detail":c.detail}))
        .collect();
    let code = match report.overall_status {
        ReleaseStatus::Ready | ReleaseStatus::Verified => 0,
        ReleaseStatus::Rejected | ReleaseStatus::TestsFailed => 3,
        _ => 5,
    };
    (
        code,
        json!({"status":format!("{:?}",report.overall_status),"is_verified":report.is_verified,"checks":checks,"manifest":report.manifest}),
    )
}
