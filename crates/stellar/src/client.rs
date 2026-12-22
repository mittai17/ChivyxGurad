//! High-level Stellar CLI adapter and fail-closed output parsers.

use std::path::Path;
use std::time::Duration;

use chivyxgurad_protocol::{Digest32, ED25519_SIG_LEN, MLDSA65_SIG_LEN};
use serde_json::Value;

use crate::error::StellarError;
use crate::network::{
    NetworkConfig, SourceAccount, StellarNetwork, is_contract_strkey, normalize_tx_hash,
    validate_contract_id,
};
use crate::runner::{CommandOutput, CommandRunner, CommandSpec, ProcessCommandRunner};
use crate::types::{
    ContractPolicy, ContractReleaseReceipt, DeployOptions, InvokeOptions, SimulationResult,
    TxFinalStatus, TxOutcome, WasmSource,
};

const DEFAULT_STELLAR_BIN: &str = "stellar";
const MAX_MANIFEST_ARG_LEN: usize = 4096;

/// Adapter wrapping the `stellar` CLI with explicit network binding and fail-closed parsing.
#[derive(Debug, Clone)]
pub struct StellarClient<R = ProcessCommandRunner> {
    config: NetworkConfig,
    stellar_bin: String,
    runner: R,
}

impl StellarClient<ProcessCommandRunner> {
    /// Creates a [`StellarClient`] for `network` using the default `stellar` CLI binary.
    pub fn new(network: StellarNetwork) -> Self {
        Self {
            config: NetworkConfig::new(network),
            stellar_bin: DEFAULT_STELLAR_BIN.to_owned(),
            runner: ProcessCommandRunner::new(),
        }
    }

    /// Creates a [`StellarClient`] using an explicit [`NetworkConfig`] and default process runner.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError`] if `config` fails non-mainnet or passphrase validation.
    pub fn from_config(config: NetworkConfig) -> Result<Self, StellarError> {
        Self::with_runner(config, ProcessCommandRunner::new())
    }
}

impl<R: CommandRunner> StellarClient<R> {
    /// Creates a [`StellarClient`] with a custom [`CommandRunner`] (for deterministic tests).
    ///
    /// # Errors
    ///
    /// Returns [`StellarError`] if `config` fails non-mainnet or passphrase validation.
    pub fn with_runner(config: NetworkConfig, runner: R) -> Result<Self, StellarError> {
        config.validate()?;
        Ok(Self {
            config,
            stellar_bin: DEFAULT_STELLAR_BIN.to_owned(),
            runner,
        })
    }

    /// Overrides the `stellar` executable name or path used for CLI invocations.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError::InvalidInput`] if `program` is empty or starts with `-`.
    pub fn with_stellar_bin(mut self, program: impl Into<String>) -> Result<Self, StellarError> {
        let bin = program.into();
        let trimmed = bin.trim();
        if trimmed.is_empty() || trimmed.starts_with('-') {
            return Err(StellarError::InvalidInput(
                "stellar binary path must be non-empty and must not start with '-'".to_owned(),
            ));
        }
        trimmed.clone_into(&mut self.stellar_bin);
        Ok(self)
    }

    /// Returns the configured [`NetworkConfig`].
    pub fn config(&self) -> &NetworkConfig {
        &self.config
    }

    /// Uploads a compiled contract `.wasm` binary via `stellar contract upload` and returns its
    /// 32-byte SHA-256 WASM hash.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError`] if the path is invalid, the CLI fails, or stdout is not a
    /// valid 32-byte hex digest.
    pub fn upload_wasm(
        &self,
        wasm_path: &Path,
        source_account: &SourceAccount,
        inclusion_fee_stroops: Option<u64>,
    ) -> Result<Digest32, StellarError> {
        self.config.validate()?;
        let path_str = validate_path_arg(wasm_path, "wasm_path")?;

        let mut args = vec![
            "contract".to_owned(),
            "upload".to_owned(),
            "--wasm".to_owned(),
            path_str.to_owned(),
            "--source-account".to_owned(),
            source_account.as_str().to_owned(),
        ];
        self.push_rpc_flags(&mut args);
        if let Some(fee) = inclusion_fee_stroops {
            args.push("--inclusion-fee".to_owned());
            args.push(fee.to_string());
        }

        let output = self.run_cli("contract upload", args, None)?;
        ensure_exit_zero("contract upload", &output)?;
        parse_digest32_hex(&output.stdout, "contract upload stdout")
    }

    /// Deploys a Soroban contract via `stellar contract deploy` and returns its `C...` contract ID.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError`] if arguments are invalid, CLI execution fails, or stdout is not
    /// a valid `C...` contract address.
    pub fn deploy_contract(
        &self,
        wasm: WasmSource<'_>,
        source_account: &SourceAccount,
        constructor_args: &[&str],
        options: &DeployOptions,
    ) -> Result<String, StellarError> {
        self.config.validate()?;

        let mut args = vec!["contract".to_owned(), "deploy".to_owned()];
        match wasm {
            WasmSource::Path(path) => {
                let path_str = validate_path_arg(path, "wasm_path")?;
                args.push("--wasm".to_owned());
                args.push(path_str.to_owned());
            }
            WasmSource::Hash(digest) => {
                args.push("--wasm-hash".to_owned());
                args.push(hex::encode(digest.0));
            }
        }
        args.push("--source-account".to_owned());
        args.push(source_account.as_str().to_owned());
        self.push_rpc_flags(&mut args);

        if let Some(salt) = options.salt {
            args.push("--salt".to_owned());
            args.push(hex::encode(salt));
        }
        if let Some(alias) = options.alias.as_deref() {
            let clean = validate_safe_token(alias, "alias")?;
            args.push("--alias".to_owned());
            args.push(clean.to_owned());
        }
        if let Some(fee) = options.inclusion_fee_stroops {
            args.push("--inclusion-fee".to_owned());
            args.push(fee.to_string());
        }
        if !constructor_args.is_empty() {
            args.push("--".to_owned());
            for arg in constructor_args {
                args.push((*arg).to_owned());
            }
        }

        let output = self.run_cli("contract deploy", args, None)?;
        ensure_exit_zero("contract deploy", &output)?;
        let contract_id = output.stdout.trim();
        if !is_contract_strkey(contract_id) {
            return Err(StellarError::UnexpectedOutput {
                context: "contract deploy stdout".to_owned(),
                details: format!("expected 56-character C... contract ID, got `{contract_id}`"),
            });
        }
        Ok(contract_id.to_owned())
    }

    /// Simulates `approve_and_execute` without submitting via `stellar contract invoke --send=no --cost`.
    ///
    /// Contract or host execution failures return `Ok(SimulationResult)` with
    /// `expected_success: false` and `raw_error: Some(...)`. Network, transport, or malformed CLI
    /// failures fail closed with `Err(StellarError)`.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError`] if inputs are invalid, RPC/CLI transport fails, or simulation
    /// output cannot be interpreted safely.
    pub fn simulate_approve_and_execute(
        &self,
        contract_id: &str,
        source_account: &SourceAccount,
        manifest_bytes: &[u8],
        classical_sig: &[u8; ED25519_SIG_LEN],
        pq_sig: &[u8; MLDSA65_SIG_LEN],
        options: &InvokeOptions,
    ) -> Result<SimulationResult, StellarError> {
        let args = self.build_approve_and_execute_args(
            contract_id,
            source_account,
            ReleaseCallPayload {
                manifest_bytes,
                classical_sig,
                pq_sig,
            },
            InvokeMode::Simulate,
            options,
        )?;
        let output = self.run_cli("contract invoke (simulate)", args, None)?;
        parse_simulation_output("contract invoke (simulate)", &output)
    }

    /// Simulates a base64-encoded transaction envelope XDR via `stellar tx simulate` on stdin.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError`] if `tx_xdr` is invalid, CLI transport fails, or output is
    /// unparseable.
    pub fn simulate_tx_envelope(
        &self,
        tx_xdr: &str,
        source_account: &SourceAccount,
        instruction_leeway: Option<u64>,
    ) -> Result<SimulationResult, StellarError> {
        self.config.validate()?;
        let trimmed_xdr = tx_xdr.trim();
        if trimmed_xdr.is_empty() || trimmed_xdr.starts_with('-') {
            return Err(StellarError::InvalidInput(
                "tx_xdr must be a non-empty base64 envelope XDR".to_owned(),
            ));
        }
        let mut args = vec![
            "tx".to_owned(),
            "simulate".to_owned(),
            "--source-account".to_owned(),
            source_account.as_str().to_owned(),
        ];
        self.push_rpc_flags(&mut args);
        if let Some(leeway) = instruction_leeway {
            args.push("--instruction-leeway".to_owned());
            args.push(leeway.to_string());
        }

        let output = self.run_cli("tx simulate", args, Some(trimmed_xdr))?;
        parse_simulation_output("tx simulate", &output)
    }

    /// Submits `approve_and_execute` via `stellar contract invoke --send=yes` and verifies the
    /// final on-ledger outcome and observed contract WASM hash.
    ///
    /// Fail-closed: if no verifiable transaction hash is produced, or if the transaction remains
    /// pending or encounters an RPC error, this returns `Err(...)`. If the transaction is
    /// finalized on-chain with `FAILED` status, returns `Ok(TxOutcome)` with
    /// `final_status: TxFinalStatus::Failed`.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError`] if inputs are invalid, submission fails prior to tx creation,
    /// the transaction remains pending, or ledger verification fails.
    pub fn submit_approve_and_execute(
        &self,
        contract_id: &str,
        source_account: &SourceAccount,
        manifest_bytes: &[u8],
        classical_sig: &[u8; ED25519_SIG_LEN],
        pq_sig: &[u8; MLDSA65_SIG_LEN],
        options: &InvokeOptions,
    ) -> Result<TxOutcome, StellarError> {
        let valid_contract_id = validate_contract_id(contract_id)?;
        let args = self.build_approve_and_execute_args(
            valid_contract_id,
            source_account,
            ReleaseCallPayload {
                manifest_bytes,
                classical_sig,
                pq_sig,
            },
            InvokeMode::Submit,
            options,
        )?;
        let output = self.run_cli("contract invoke (submit)", args, None)?;
        let maybe_hash = extract_tx_hash(&output);

        if output.status_code != Some(0) {
            if let Some(tx_hash) = maybe_hash {
                let mut outcome = self.fetch_tx_outcome(&tx_hash, Some(valid_contract_id))?;
                // Never allow a failed CLI invocation to report Success.
                if outcome.final_status == TxFinalStatus::Success {
                    return Err(StellarError::UnexpectedOutput {
                        context: "contract invoke (submit)".to_owned(),
                        details: format!(
                            "CLI exited {:?} despite fetched SUCCESS for {tx_hash}",
                            output.status_code
                        ),
                    });
                }
                outcome.final_status = TxFinalStatus::Failed;
                return Ok(outcome);
            }
            return Err(StellarError::CliFailed {
                command: "contract invoke (submit)".to_owned(),
                exit_code: output.status_code,
                message: summarize_cli_error(&output),
            });
        }

        if has_cli_error_marker(&output.stderr) {
            return Err(StellarError::CliFailed {
                command: "contract invoke (submit)".to_owned(),
                exit_code: output.status_code,
                message: summarize_cli_error(&output),
            });
        }

        let tx_hash = maybe_hash.ok_or(StellarError::MissingTransactionHash)?;
        self.fetch_tx_outcome(&tx_hash, Some(valid_contract_id))
    }

    /// Fetches the finalized outcome and events for `tx_hash` via `stellar tx fetch result` and
    /// `stellar tx fetch events`, optionally inspecting the contract's current WASM hash.
    ///
    /// Fail-closed: `NOT_FOUND` or `PENDING` transactions return [`StellarError::TransactionPending`].
    ///
    /// # Errors
    ///
    /// Returns [`StellarError`] if `tx_hash` is invalid, RPC fails, the transaction is pending,
    /// or the JSON response is incomplete or malformed.
    pub fn fetch_tx_outcome(
        &self,
        tx_hash: &str,
        contract_id_for_wasm_check: Option<&str>,
    ) -> Result<TxOutcome, StellarError> {
        self.config.validate()?;
        let clean_hash = normalize_tx_hash(tx_hash)?;
        let validated_contract = contract_id_for_wasm_check
            .map(validate_contract_id)
            .transpose()?;

        let mut result_args = vec![
            "tx".to_owned(),
            "fetch".to_owned(),
            "result".to_owned(),
            "--hash".to_owned(),
            clean_hash.clone(),
            "--output".to_owned(),
            "json".to_owned(),
        ];
        self.push_rpc_flags(&mut result_args);
        let result_output = self.run_cli("tx fetch result", result_args, None)?;
        ensure_exit_zero("tx fetch result", &result_output)?;
        let (final_status, ledger) = parse_tx_result_json(&clean_hash, &result_output.stdout)?;

        let mut events_args = vec![
            "tx".to_owned(),
            "fetch".to_owned(),
            "events".to_owned(),
            "--hash".to_owned(),
            clean_hash.clone(),
            "--output".to_owned(),
            "json".to_owned(),
        ];
        self.push_rpc_flags(&mut events_args);
        let events_output = self.run_cli("tx fetch events", events_args, None)?;
        ensure_exit_zero("tx fetch events", &events_output)?;
        let events = parse_tx_events_json(&events_output.stdout)?;

        let observed_wasm_hash = match validated_contract {
            Some(cid) => Some(self.fetch_contract_wasm_hash(cid)?),
            None => None,
        };

        Ok(TxOutcome {
            tx_hash: clean_hash,
            ledger,
            final_status,
            events,
            observed_wasm_hash,
        })
    }

    /// Polls [`Self::fetch_tx_outcome`] up to `max_attempts` while the transaction is pending.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError::TransactionTimeout`] if still pending after `max_attempts`, or any
    /// underlying RPC/parse error immediately.
    pub fn poll_tx_outcome(
        &self,
        tx_hash: &str,
        contract_id_for_wasm_check: Option<&str>,
        max_attempts: u32,
        poll_interval: Duration,
    ) -> Result<TxOutcome, StellarError> {
        let clean_hash = normalize_tx_hash(tx_hash)?;
        let attempts = max_attempts.max(1);
        for attempt in 1..=attempts {
            match self.fetch_tx_outcome(&clean_hash, contract_id_for_wasm_check) {
                Ok(outcome) => return Ok(outcome),
                Err(StellarError::TransactionPending { .. }) if attempt < attempts => {
                    if !poll_interval.is_zero() {
                        std::thread::sleep(poll_interval);
                    }
                }
                Err(StellarError::TransactionPending { .. }) => {
                    return Err(StellarError::TransactionTimeout {
                        tx_hash: clean_hash,
                        attempts,
                    });
                }
                Err(other) => return Err(other),
            }
        }
        Err(StellarError::TransactionTimeout {
            tx_hash: clean_hash,
            attempts,
        })
    }

    /// Queries the live SHA-256 WASM hash of a deployed contract via `stellar contract info hash`.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError`] if `contract_id` is invalid, the CLI fails, or stdout is not a
    /// valid 32-byte hex digest.
    pub fn fetch_contract_wasm_hash(&self, contract_id: &str) -> Result<Digest32, StellarError> {
        self.config.validate()?;
        let valid_id = validate_contract_id(contract_id)?;

        let mut args = vec![
            "contract".to_owned(),
            "info".to_owned(),
            "hash".to_owned(),
            "--contract-id".to_owned(),
            valid_id.to_owned(),
        ];
        self.push_rpc_flags(&mut args);

        let output = self.run_cli("contract info hash", args, None)?;
        ensure_exit_zero("contract info hash", &output)?;
        parse_digest32_hex(&output.stdout, "contract info hash stdout")
    }

    /// Queries the on-chain [`ContractPolicy`] via read-only simulation (`--send=no`) of `policy()`.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError`] if the contract is uninitialized, the CLI fails, or the JSON
    /// policy response fails structural validation.
    pub fn query_policy(
        &self,
        contract_id: &str,
        source_account: &SourceAccount,
    ) -> Result<ContractPolicy, StellarError> {
        self.config.validate()?;
        let valid_id = validate_contract_id(contract_id)?;

        let mut args = vec![
            "contract".to_owned(),
            "invoke".to_owned(),
            "--contract-id".to_owned(),
            valid_id.to_owned(),
            "--source-account".to_owned(),
            source_account.as_str().to_owned(),
            "--send".to_owned(),
            "no".to_owned(),
        ];
        self.push_rpc_flags(&mut args);
        args.push("--".to_owned());
        args.push("policy".to_owned());

        let output = self.run_cli("contract invoke (policy)", args, None)?;
        ensure_exit_zero("contract invoke (policy)", &output)?;
        parse_policy_json(&output.stdout)
    }

    /// Queries a stored [`ContractReleaseReceipt`] via read-only simulation (`--send=no`) of
    /// `release_receipt(--release-seq <seq>)`.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError`] if the CLI fails or the returned JSON is malformed.
    pub fn query_release_receipt(
        &self,
        contract_id: &str,
        source_account: &SourceAccount,
        release_seq: u64,
    ) -> Result<Option<ContractReleaseReceipt>, StellarError> {
        self.config.validate()?;
        let valid_id = validate_contract_id(contract_id)?;

        let mut args = vec![
            "contract".to_owned(),
            "invoke".to_owned(),
            "--contract-id".to_owned(),
            valid_id.to_owned(),
            "--source-account".to_owned(),
            source_account.as_str().to_owned(),
            "--send".to_owned(),
            "no".to_owned(),
        ];
        self.push_rpc_flags(&mut args);
        args.extend([
            "--".to_owned(),
            "release_receipt".to_owned(),
            "--release-seq".to_owned(),
            release_seq.to_string(),
        ]);

        let output = self.run_cli("contract invoke (release_receipt)", args, None)?;
        ensure_exit_zero("contract invoke (release_receipt)", &output)?;
        parse_release_receipt_json(&output.stdout)
    }

    fn build_approve_and_execute_args(
        &self,
        contract_id: &str,
        source_account: &SourceAccount,
        payload: ReleaseCallPayload<'_>,
        mode: InvokeMode,
        options: &InvokeOptions,
    ) -> Result<Vec<String>, StellarError> {
        self.config.validate()?;
        let valid_id = validate_contract_id(contract_id)?;
        if payload.manifest_bytes.is_empty() || payload.manifest_bytes.len() > MAX_MANIFEST_ARG_LEN
        {
            return Err(StellarError::InvalidInput(format!(
                "manifest_bytes length must be 1..={MAX_MANIFEST_ARG_LEN}, got {}",
                payload.manifest_bytes.len()
            )));
        }

        let mut args = vec![
            "contract".to_owned(),
            "invoke".to_owned(),
            "--contract-id".to_owned(),
            valid_id.to_owned(),
            "--source-account".to_owned(),
            source_account.as_str().to_owned(),
            "--send".to_owned(),
            match mode {
                InvokeMode::Simulate => "no".to_owned(),
                InvokeMode::Submit => "yes".to_owned(),
            },
        ];
        if matches!(mode, InvokeMode::Simulate) {
            args.push("--cost".to_owned());
        }
        self.push_rpc_flags(&mut args);
        if let Some(leeway) = options.instruction_leeway {
            args.push("--instruction-leeway".to_owned());
            args.push(leeway.to_string());
        }
        if let Some(fee) = options.inclusion_fee_stroops {
            args.push("--inclusion-fee".to_owned());
            args.push(fee.to_string());
        }
        if let Some(resource_fee) = options.resource_fee_stroops {
            args.push("--resource-fee".to_owned());
            args.push(resource_fee.to_string());
        }

        args.extend([
            "--".to_owned(),
            "approve_and_execute".to_owned(),
            "--manifest".to_owned(),
            hex::encode(payload.manifest_bytes),
            "--classical-sig".to_owned(),
            hex::encode(payload.classical_sig),
            "--pq-sig".to_owned(),
            hex::encode(payload.pq_sig.as_slice()),
        ]);
        Ok(args)
    }

    fn push_rpc_flags(&self, args: &mut Vec<String>) {
        args.push("--rpc-url".to_owned());
        args.push(self.config.rpc_url.clone());
        args.push("--network-passphrase".to_owned());
        args.push(self.config.network_passphrase.clone());
        args.push("--no-cache".to_owned());
    }

    fn run_cli(
        &self,
        command_label: &str,
        args: Vec<String>,
        stdin: Option<&str>,
    ) -> Result<CommandOutput, StellarError> {
        let mut spec = CommandSpec::new(self.stellar_bin.clone(), args);
        if let Some(input) = stdin {
            spec = spec.with_stdin(input);
        }
        let output = self.runner.run(&spec)?;
        let _ = command_label;
        Ok(output)
    }
}

#[derive(Debug, Clone, Copy)]
enum InvokeMode {
    Simulate,
    Submit,
}

#[derive(Clone, Copy)]
struct ReleaseCallPayload<'a> {
    manifest_bytes: &'a [u8],
    classical_sig: &'a [u8; ED25519_SIG_LEN],
    pq_sig: &'a [u8; MLDSA65_SIG_LEN],
}

fn validate_path_arg<'a>(path: &'a Path, field: &str) -> Result<&'a str, StellarError> {
    let s = path
        .to_str()
        .ok_or_else(|| StellarError::InvalidInput(format!("{field} is not valid UTF-8")))?;
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err(StellarError::InvalidInput(format!(
            "{field} must not be empty"
        )));
    }
    if trimmed.starts_with('-') {
        return Err(StellarError::InvalidInput(format!(
            "{field} must not start with '-'"
        )));
    }
    Ok(trimmed)
}

fn validate_safe_token<'a>(raw: &'a str, field: &str) -> Result<&'a str, StellarError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(StellarError::InvalidInput(format!(
            "{field} must be non-empty, contain no whitespace, and not start with '-'"
        )));
    }
    Ok(trimmed)
}

fn ensure_exit_zero(command: &str, output: &CommandOutput) -> Result<(), StellarError> {
    if output.status_code != Some(0) {
        return Err(StellarError::CliFailed {
            command: command.to_owned(),
            exit_code: output.status_code,
            message: summarize_cli_error(output),
        });
    }
    if has_cli_error_marker(&output.stderr) {
        return Err(StellarError::CliFailed {
            command: command.to_owned(),
            exit_code: output.status_code,
            message: summarize_cli_error(output),
        });
    }
    Ok(())
}

fn has_cli_error_marker(stderr: &str) -> bool {
    stderr.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("❌ error:") || trimmed.starts_with("error:")
    })
}

fn summarize_cli_error(output: &CommandOutput) -> String {
    let filtered_stderr: Vec<&str> = output
        .stderr
        .lines()
        .map(str::trim)
        .filter(|line| {
            !line.is_empty()
                && !line.starts_with("⚠️")
                && !line.starts_with("+[settings]")
                && !line.starts_with("+dotenv_parent_resolution")
        })
        .collect();
    if !filtered_stderr.is_empty() {
        return filtered_stderr.join(" | ");
    }
    let stdout = output.stdout.trim();
    if !stdout.is_empty() {
        return stdout.to_owned();
    }
    "command exited with failure and no error output".to_owned()
}

fn parse_digest32_hex(raw: &str, context: &str) -> Result<Digest32, StellarError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StellarError::UnexpectedOutput {
            context: context.to_owned(),
            details: "empty output where 32-byte hex digest was expected".to_owned(),
        });
    }
    let bytes = hex::decode(trimmed).map_err(|source| StellarError::Hex {
        context: context.to_owned(),
        source,
    })?;
    let len = bytes.len();
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| StellarError::UnexpectedOutput {
            context: context.to_owned(),
            details: format!("expected 32-byte hex digest, got {len} bytes"),
        })?;
    Ok(Digest32(arr))
}

fn parse_simulation_output(
    command: &str,
    output: &CommandOutput,
) -> Result<SimulationResult, StellarError> {
    let trimmed_stdout = output.stdout.trim();
    if trimmed_stdout.starts_with('{')
        && let Ok(json) = serde_json::from_str::<Value>(trimmed_stdout)
    {
        return parse_simulation_json(command, &json, output);
    }

    let combined = format!("{}\n{}", output.stderr, output.stdout);
    let cpu_insns = extract_metric_u64(&combined, &["cpuinsns", "cpu instructions", "cpu_insns"]);
    let mem_bytes = extract_metric_u64(&combined, &["membytes", "memory bytes", "mem_bytes"]);
    let min_fee_stroops = extract_metric_u64(
        &combined,
        &[
            "minresourcefee",
            "min resource fee",
            "resource fee",
            "min_fee_stroops",
        ],
    );
    let diagnostic_events = extract_diagnostic_lines(&combined);

    let failed = output.status_code != Some(0) || has_cli_error_marker(&output.stderr);
    if !failed {
        return Ok(SimulationResult {
            cpu_insns,
            mem_bytes,
            min_fee_stroops,
            expected_success: true,
            raw_error: None,
            diagnostic_events,
        });
    }

    let summary = summarize_cli_error(output);
    if is_transport_or_cli_error(&summary) || !is_simulation_contract_error(&summary) {
        return Err(StellarError::CliFailed {
            command: command.to_owned(),
            exit_code: output.status_code,
            message: summary,
        });
    }

    Ok(SimulationResult {
        cpu_insns,
        mem_bytes,
        min_fee_stroops,
        expected_success: false,
        raw_error: Some(summary),
        diagnostic_events,
    })
}

fn parse_simulation_json(
    command: &str,
    json: &Value,
    output: &CommandOutput,
) -> Result<SimulationResult, StellarError> {
    let cost = json.get("cost");
    let cpu_insns = cost
        .and_then(|c| c.get("cpuInsns").or_else(|| c.get("cpu_insns")))
        .or_else(|| json.get("cpuInsns").or_else(|| json.get("cpu_insns")))
        .and_then(value_to_u64)
        .unwrap_or(0);
    let mem_bytes = cost
        .and_then(|c| c.get("memBytes").or_else(|| c.get("mem_bytes")))
        .or_else(|| json.get("memBytes").or_else(|| json.get("mem_bytes")))
        .and_then(value_to_u64)
        .unwrap_or(0);
    let min_fee_stroops = json
        .get("minResourceFee")
        .or_else(|| json.get("min_resource_fee"))
        .or_else(|| json.get("min_fee_stroops"))
        .and_then(value_to_u64)
        .unwrap_or(0);

    let diagnostic_events = json
        .get("events")
        .or_else(|| json.get("diagnosticEvents"))
        .or_else(|| json.get("diagnostic_events"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .map(|item| match item {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .collect()
        })
        .unwrap_or_default();

    let json_error = json.get("error").and_then(|v| match v {
        Value::Null => None,
        Value::String(s) if s.trim().is_empty() => None,
        Value::String(s) => Some(s.clone()),
        other => Some(other.to_string()),
    });

    if let Some(err_msg) = json_error {
        return Ok(SimulationResult {
            cpu_insns,
            mem_bytes,
            min_fee_stroops,
            expected_success: false,
            raw_error: Some(err_msg),
            diagnostic_events,
        });
    }

    if output.status_code != Some(0) || has_cli_error_marker(&output.stderr) {
        let summary = summarize_cli_error(output);
        if is_transport_or_cli_error(&summary) || !is_simulation_contract_error(&summary) {
            return Err(StellarError::CliFailed {
                command: command.to_owned(),
                exit_code: output.status_code,
                message: summary,
            });
        }
        return Ok(SimulationResult {
            cpu_insns,
            mem_bytes,
            min_fee_stroops,
            expected_success: false,
            raw_error: Some(summary),
            diagnostic_events,
        });
    }

    Ok(SimulationResult {
        cpu_insns,
        mem_bytes,
        min_fee_stroops,
        expected_success: true,
        raw_error: None,
        diagnostic_events,
    })
}

fn is_transport_or_cli_error(summary: &str) -> bool {
    let lower = summary.to_ascii_lowercase();
    [
        "client error",
        "connection refused",
        "timed out",
        "dns",
        "error sending request",
        "unexpected argument",
        "unrecognized subcommand",
        "no such file",
        "no such identity",
        "account not found",
        "http status",
        "failed to lookup",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn is_simulation_contract_error(summary: &str) -> bool {
    let lower = summary.to_ascii_lowercase();
    [
        "hosterror",
        "host error",
        "error(contract",
        "error(crypto",
        "error(wasm_vm",
        "error(budget",
        "error(auth",
        "trapped",
        "simulation failed",
        "contract error",
        "vm call",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn extract_metric_u64(text: &str, labels: &[&str]) -> u64 {
    for line in text.lines() {
        let lower = line.to_ascii_lowercase();
        if labels.iter().any(|label| lower.contains(label))
            && let Some(val) = parse_last_integer_token(line)
        {
            return val;
        }
    }
    0
}

fn parse_last_integer_token(line: &str) -> Option<u64> {
    for token in line.split_whitespace().rev() {
        let cleaned: String = token
            .trim_matches(|ch: char| ch == ',' || ch == '.' || ch == ':' || ch == ';')
            .chars()
            .filter(|ch| *ch != ',' && *ch != '_')
            .collect();
        if !cleaned.is_empty()
            && cleaned.bytes().all(|b| b.is_ascii_digit())
            && let Ok(val) = cleaned.parse::<u64>()
        {
            return Some(val);
        }
    }
    None
}

fn extract_diagnostic_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            lower.contains("event") || lower.starts_with("diagnostic")
        })
        .map(str::to_owned)
        .collect()
}

fn extract_tx_hash(output: &CommandOutput) -> Option<String> {
    let combined = format!("{}\n{}", output.stdout, output.stderr);
    for line in combined.lines() {
        let lower = line.to_ascii_lowercase();
        if let Some(idx) = lower.find("/tx/")
            && let Some(hash) = extract_leading_hex_64(&line[idx + 4..])
        {
            return Some(hash);
        }
        if (lower.contains("transaction hash")
            || lower.contains("signing transaction")
            || lower.contains("tx_hash")
            || lower.contains("\"hash\""))
            && let Some(hash) = find_any_hex_64(line)
        {
            return Some(hash);
        }
    }
    let stdout_trimmed = output.stdout.trim();
    if let Ok(json) = serde_json::from_str::<Value>(stdout_trimmed)
        && let Some(hash_str) = json
            .get("tx_hash")
            .or_else(|| json.get("hash"))
            .and_then(Value::as_str)
        && let Ok(normalized) = normalize_tx_hash(hash_str)
    {
        return Some(normalized);
    }
    if stdout_trimmed.len() == 64 && stdout_trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return normalize_tx_hash(stdout_trimmed).ok();
    }
    None
}

fn extract_leading_hex_64(slice: &str) -> Option<String> {
    let candidate: String = slice
        .chars()
        .take_while(char::is_ascii_hexdigit)
        .take(64)
        .collect();
    if candidate.len() == 64 {
        normalize_tx_hash(&candidate).ok()
    } else {
        None
    }
}

fn find_any_hex_64(line: &str) -> Option<String> {
    for token in line.split(|ch: char| !ch.is_ascii_hexdigit()) {
        if token.len() == 64
            && let Ok(hash) = normalize_tx_hash(token)
        {
            return Some(hash);
        }
    }
    None
}

fn parse_tx_result_json(
    tx_hash: &str,
    stdout: &str,
) -> Result<(TxFinalStatus, Option<u32>), StellarError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(StellarError::UnexpectedOutput {
            context: "tx fetch result".to_owned(),
            details: "empty JSON response".to_owned(),
        });
    }
    let json: Value = serde_json::from_str(trimmed).map_err(|source| StellarError::Json {
        context: "tx fetch result".to_owned(),
        source,
    })?;

    let status_str = json.get("status").and_then(Value::as_str).ok_or_else(|| {
        StellarError::UnexpectedOutput {
            context: "tx fetch result".to_owned(),
            details: "missing string `status` field".to_owned(),
        }
    })?;

    let ledger = json
        .get("ledger")
        .or_else(|| json.get("ledgerSeq"))
        .or_else(|| json.get("ledger_seq"))
        .and_then(value_to_u64)
        .map(u32::try_from)
        .transpose()
        .map_err(|_| StellarError::UnexpectedOutput {
            context: "tx fetch result".to_owned(),
            details: "ledger sequence overflows u32".to_owned(),
        })?;

    match status_str.trim().to_ascii_uppercase().as_str() {
        "NOT_FOUND" | "PENDING" => Err(StellarError::TransactionPending {
            tx_hash: tx_hash.to_owned(),
        }),
        "SUCCESS" => {
            if ledger.is_none() {
                return Err(StellarError::UnexpectedOutput {
                    context: "tx fetch result".to_owned(),
                    details: "SUCCESS transaction is missing confirmed ledger sequence".to_owned(),
                });
            }
            Ok((TxFinalStatus::Success, ledger))
        }
        "FAILED" => Ok((TxFinalStatus::Failed, ledger)),
        other => Err(StellarError::UnexpectedOutput {
            context: "tx fetch result".to_owned(),
            details: format!("unknown transaction status `{other}`"),
        }),
    }
}

fn parse_tx_events_json(stdout: &str) -> Result<Vec<String>, StellarError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let json: Value = serde_json::from_str(trimmed).map_err(|source| StellarError::Json {
        context: "tx fetch events".to_owned(),
        source,
    })?;
    let items = match &json {
        Value::Array(arr) => arr.as_slice(),
        Value::Object(map) => {
            if let Some(Value::Array(arr)) = map.get("events") {
                arr.as_slice()
            } else if let Some(Value::Array(arr)) = map.get("diagnosticEvents") {
                arr.as_slice()
            } else {
                return Err(StellarError::UnexpectedOutput {
                    context: "tx fetch events".to_owned(),
                    details: "expected JSON array or object with `events` array".to_owned(),
                });
            }
        }
        _ => {
            return Err(StellarError::UnexpectedOutput {
                context: "tx fetch events".to_owned(),
                details: "unexpected JSON root type for transaction events".to_owned(),
            });
        }
    };
    Ok(items
        .iter()
        .map(|item| match item {
            Value::String(s) => s.clone(),
            other => other.to_string(),
        })
        .collect())
}

fn parse_policy_json(stdout: &str) -> Result<ContractPolicy, StellarError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Err(StellarError::UnexpectedOutput {
            context: "query_policy".to_owned(),
            details: "empty or null policy output".to_owned(),
        });
    }
    let raw: Value = serde_json::from_str(trimmed).map_err(|source| StellarError::Json {
        context: "query_policy".to_owned(),
        source,
    })?;
    let inner = unwrap_ok_variant(raw, "query_policy")?;
    let policy: ContractPolicy =
        serde_json::from_value(inner).map_err(|source| StellarError::Json {
            context: "query_policy".to_owned(),
            source,
        })?;
    policy.validate()?;
    Ok(policy)
}

fn parse_release_receipt_json(
    stdout: &str,
) -> Result<Option<ContractReleaseReceipt>, StellarError> {
    let trimmed = stdout.trim();
    if trimmed.is_empty() {
        return Err(StellarError::UnexpectedOutput {
            context: "query_release_receipt".to_owned(),
            details: "empty output where JSON Option<ReleaseReceipt> was expected".to_owned(),
        });
    }
    if trimmed == "null" || trimmed == "\"None\"" {
        return Ok(None);
    }
    let raw: Value = serde_json::from_str(trimmed).map_err(|source| StellarError::Json {
        context: "query_release_receipt".to_owned(),
        source,
    })?;
    if raw.is_null() {
        return Ok(None);
    }
    let unwrapped = if let Some(some_val) = raw.get("Some") {
        some_val.clone()
    } else {
        raw
    };
    let receipt: ContractReleaseReceipt =
        serde_json::from_value(unwrapped).map_err(|source| StellarError::Json {
            context: "query_release_receipt".to_owned(),
            source,
        })?;
    Ok(Some(receipt))
}

fn unwrap_ok_variant(value: Value, context: &str) -> Result<Value, StellarError> {
    if let Some(err_val) = value.get("Err") {
        return Err(StellarError::UnexpectedOutput {
            context: context.to_owned(),
            details: format!("contract returned error variant: {err_val}"),
        });
    }
    if let Some(ok_val) = value.get("Ok") {
        return Ok(ok_val.clone());
    }
    Ok(value)
}

fn value_to_u64(value: &Value) -> Option<u64> {
    match value {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => s.trim().parse::<u64>().ok(),
        _ => None,
    }
}
