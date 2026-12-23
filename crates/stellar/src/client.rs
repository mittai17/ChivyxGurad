//! High-level Stellar CLI adapter and fail-closed output parsers.

use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

use chivyxgurad_protocol::{Digest32, ED25519_SIG_LEN, MLDSA65_SIG_LEN};
use serde_json::Value;

use crate::error::StellarError;
use crate::event_index::{EventPage, EventStart, IndexedEvent};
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
const EVENT_PAGE_LIMIT: usize = 20;

fn valid_cursor(cursor: &str) -> bool {
    !cursor.is_empty() && cursor.len() <= 128 && cursor.bytes().all(|byte| byte.is_ascii_graphic())
}

fn invalid_event(details: &str) -> StellarError {
    StellarError::UnexpectedOutput {
        context: "getEvents".into(),
        details: details.into(),
    }
}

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

    /// Reads one page of contract events, checking each unique transaction for final success.
    /// A pending or invalid transaction aborts the entire page; the caller must not advance.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError`] for invalid scope or cursor, RPC failures, malformed events,
    /// or transactions that could not be confirmed in the event ledger.
    pub fn index_event_page(
        &self,
        contract: &str,
        start: EventStart<'_>,
    ) -> Result<EventPage, StellarError> {
        self.config.validate()?;
        let contract = validate_contract_id(contract)?;
        let mut params = serde_json::json!({
            "filters":[{"type":"contract","contractIds":[contract]}],
            "pagination":{"limit":EVENT_PAGE_LIMIT},
        });
        match start {
            EventStart::Ledger(n) if n != 0 => params["startLedger"] = n.into(),
            EventStart::Cursor(cursor) if valid_cursor(cursor) => {
                params["pagination"]["cursor"] = cursor.into();
            }
            _ => {
                return Err(StellarError::InvalidInput(
                    "invalid event start position".into(),
                ));
            }
        }
        let mut result = self.rpc("getEvents", &params)?;
        let cursor = result["cursor"]
            .as_str()
            .filter(|s| valid_cursor(s))
            .ok_or_else(|| invalid_event("missing or malformed response cursor"))?
            .to_owned();
        let ledger_field = |field: &str| {
            result[field]
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| *n > 0)
                .ok_or_else(|| invalid_event("missing or invalid ledger bound"))
        };
        let oldest_ledger = ledger_field("oldestLedger")?;
        let latest_ledger = ledger_field("latestLedger")?;
        if oldest_ledger > latest_ledger
            || matches!(start, EventStart::Ledger(n) if n < oldest_ledger || n > latest_ledger)
        {
            return Err(invalid_event("requested ledger is outside RPC retention"));
        }
        let items = result["events"].take();
        let events = items
            .as_array()
            .filter(|events| events.len() <= EVENT_PAGE_LIMIT)
            .ok_or_else(|| invalid_event("missing or oversized events page"))?;
        let mut indexed: Vec<IndexedEvent> = Vec::with_capacity(events.len());
        let mut finalized = BTreeMap::new();
        for item in events {
            if item["type"] != "contract" {
                return Err(invalid_event("unexpected event type"));
            }
            let event: IndexedEvent =
                serde_json::from_value(item.clone()).map_err(|source| StellarError::Json {
                    context: "getEvents".into(),
                    source,
                })?;
            if event.contract_id != contract
                || !(oldest_ledger..=latest_ledger).contains(&event.ledger)
                || matches!(start, EventStart::Ledger(n) if event.ledger < n)
                || !valid_cursor(&event.id)
                || event.topic.len() > 4
                || event.topic.iter().any(|s| s.len() > 1024)
                || event.value.len() > 64 * 1024
                || normalize_tx_hash(&event.tx_hash)? != event.tx_hash
            {
                return Err(invalid_event("invalid or out-of-scope event"));
            }
            if let Some(previous) = indexed.last() {
                if previous == &event {
                    continue;
                }
                if previous.id >= event.id {
                    return Err(invalid_event("event IDs are inconsistent or out of order"));
                }
            }
            let ledger = if let Some(&ledger) = finalized.get(&event.tx_hash) {
                ledger
            } else {
                let ledger = self.indexed_tx_ledger(&event.tx_hash)?;
                finalized.insert(event.tx_hash.clone(), ledger);
                ledger
            };
            if Some(event.ledger) != ledger {
                return Err(invalid_event(
                    "event ledger differs from final transaction ledger",
                ));
            }
            indexed.push(event);
        }
        Ok(EventPage {
            network: self.config.network,
            rpc_url: self.config.rpc_url.clone(),
            contract_id: contract.into(),
            oldest_ledger,
            latest_ledger,
            cursor,
            events: indexed,
        })
    }

    fn indexed_tx_ledger(&self, tx_hash: &str) -> Result<Option<u32>, StellarError> {
        let params = serde_json::json!({"hash":tx_hash});
        for attempt in 1..=3 {
            let result = self.rpc("getTransaction", &params)?;
            match parse_tx_result_json(tx_hash, &result) {
                Ok((TxFinalStatus::Success, ledger)) => return Ok(ledger),
                Ok(_) => return Err(invalid_event("event references a failed transaction")),
                Err(StellarError::TransactionPending { .. }) if attempt < 3 => {
                    std::thread::sleep(Duration::from_millis(150 * attempt));
                }
                Err(error) => return Err(error),
            }
        }
        Err(invalid_event("transaction finalization unconfirmed"))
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
        let mut args = self.upload_args(wasm_path, source_account)?;
        if let Some(fee) = inclusion_fee_stroops {
            args.push("--inclusion-fee".to_owned());
            args.push(fee.to_string());
        }

        let output = self.run_cli("contract upload", args, None)?;
        ensure_exit_zero("contract upload", &output)?;
        parse_digest32_hex(&output.stdout, "contract upload stdout")
    }

    fn upload_args(
        &self,
        path: &Path,
        source: &SourceAccount,
    ) -> Result<Vec<String>, StellarError> {
        self.config.validate()?;
        let mut args = [
            "contract",
            "upload",
            "--wasm",
            validate_path_arg(path, "wasm_path")?,
            "--source-account",
            source.as_str(),
            "--optimize=false",
        ]
        .map(str::to_owned)
        .to_vec();
        self.push_rpc_flags(&mut args);
        Ok(args)
    }

    fn build_upload_envelope(
        &self,
        path: &Path,
        source: &SourceAccount,
    ) -> Result<String, StellarError> {
        let mut args = self.upload_args(path, source)?;
        args.push("--build-only".into());
        let output = self.run_cli("contract upload (build)", args, None)?;
        ensure_exit_zero("contract upload (build)", &output)?;
        clean_envelope_output(&output.stdout, "contract upload (build) stdout")
    }

    /// Builds an unsigned installation envelope and requests a network fee estimate.
    ///
    /// # Errors
    /// Fails if the build or simulation response is unusable.
    pub fn simulate_upload(
        &self,
        path: &Path,
        source: &SourceAccount,
    ) -> Result<SimulationResult, StellarError> {
        let unsigned = self.build_upload_envelope(path, source)?;
        self.simulate_tx_envelope(&unsigned, source, None)
    }

    /// Simulates, signs and sends the exact bytes, recording the transaction hash
    /// before broadcast. The caller must poll for finality and check installed bytes.
    ///
    /// # Errors
    /// Fails before broadcast for invalid inputs or simulation/signing errors.
    /// A failure after recording can occur; reconcile the journal before retrying.
    pub fn submit_upload(
        &self,
        path: &Path,
        source: &SourceAccount,
        record: impl FnOnce(&str) -> Result<(), StellarError>,
    ) -> Result<String, StellarError> {
        let unsigned = self.build_upload_envelope(path, source)?;
        let signed = self.assemble_and_sign_envelope(&unsigned, source, None)?;
        self.hash_record_and_send(&signed, record)
    }

    fn assemble_and_sign_envelope(
        &self,
        unsigned_xdr: &str,
        source: &SourceAccount,
        instruction_leeway: Option<u64>,
    ) -> Result<String, StellarError> {
        let mut simulate_args = vec![
            "tx".to_owned(),
            "simulate".to_owned(),
            "--source-account".to_owned(),
            source.as_str().to_owned(),
        ];
        self.push_rpc_flags(&mut simulate_args);
        if let Some(leeway) = instruction_leeway {
            simulate_args.push("--instruction-leeway".to_owned());
            simulate_args.push(leeway.to_string());
        }
        let simulated = self.run_cli("tx simulate", simulate_args, Some(unsigned_xdr))?;
        ensure_exit_zero("tx simulate", &simulated)?;
        let assembled = clean_envelope_output(&simulated.stdout, "tx simulate stdout")?;

        let mut sign_args = vec![
            "tx".to_owned(),
            "sign".to_owned(),
            "--sign-with-key".to_owned(),
            source.as_str().to_owned(),
        ];
        self.push_rpc_flags(&mut sign_args);
        let signed_output = self.run_cli("tx sign", sign_args, Some(&assembled))?;
        ensure_exit_zero("tx sign", &signed_output)?;
        clean_envelope_output(&signed_output.stdout, "tx sign stdout")
    }

    fn hash_record_and_send(
        &self,
        signed_xdr: &str,
        record: impl FnOnce(&str) -> Result<(), StellarError>,
    ) -> Result<String, StellarError> {
        let mut hash_args = vec!["tx".to_owned(), "hash".to_owned()];
        self.push_rpc_flags(&mut hash_args);
        let hashed = self.run_cli("tx hash", hash_args, Some(signed_xdr))?;
        ensure_exit_zero("tx hash", &hashed)?;
        let tx_hash = normalize_tx_hash(hashed.stdout.trim())?;
        record(&tx_hash)?;

        let mut send_args = vec!["tx".to_owned(), "send".to_owned()];
        self.push_rpc_flags(&mut send_args);
        // A nonzero exit can follow broadcast (e.g. confirmed failure); the caller polls.
        let _sent = self.run_cli("tx send", send_args, Some(signed_xdr))?;
        Ok(tx_hash)
    }

    /// Fetches WASM by content hash to a caller-provided private temporary path.
    ///
    /// # Errors
    /// Fails for invalid inputs, existing destinations or unsuccessful downloads.
    pub fn fetch_wasm(&self, hash: Digest32, path: &Path) -> Result<(), StellarError> {
        self.config.validate()?;
        if !matches!(path.symlink_metadata(),Err(e) if e.kind()==std::io::ErrorKind::NotFound) {
            return Err(StellarError::InvalidInput(
                "fetch destination unavailable".into(),
            ));
        }
        let mut args = vec![
            "contract".into(),
            "fetch".into(),
            "--wasm-hash".into(),
            hex::encode(hash.0),
            "--out-file".into(),
            validate_path_arg(path, "out_file")?.into(),
        ];
        self.push_rpc_flags(&mut args);
        ensure_exit_zero(
            "contract fetch",
            &self.run_cli("contract fetch", args, None)?,
        )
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
        let sim = parse_simulation_output("contract invoke (simulate)", &output)?;
        if !sim.is_success() || sim.min_fee_stroops > 0 {
            return Ok(sim);
        }
        // CLI 30 can print only resource counts for a void invocation.
        // Request a fee for the same unsigned invocation from the RPC.
        let args = self.build_approve_and_execute_args(
            contract_id,
            source_account,
            ReleaseCallPayload {
                manifest_bytes,
                classical_sig,
                pq_sig,
            },
            InvokeMode::Build,
            options,
        )?;
        let built = self.run_cli("contract invoke (build only)", args, None)?;
        ensure_exit_zero("contract invoke (build only)", &built)?;
        self.simulate_tx_envelope(&built.stdout, source_account, options.instruction_leeway)
    }

    /// Simulates an unsigned base64 envelope via RPC. Its source is already in the envelope.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError`] if `tx_xdr` is invalid, CLI transport fails, or output is
    /// unparseable.
    pub fn simulate_tx_envelope(
        &self,
        tx_xdr: &str,
        _source_account: &SourceAccount,
        instruction_leeway: Option<u64>,
    ) -> Result<SimulationResult, StellarError> {
        self.config.validate()?;
        let trimmed_xdr = tx_xdr.trim();
        if trimmed_xdr.is_empty() || trimmed_xdr.starts_with('-') {
            return Err(StellarError::InvalidInput(
                "tx_xdr must be a non-empty base64 envelope XDR".to_owned(),
            ));
        }
        let mut params = serde_json::json!({"transaction":trimmed_xdr});
        if let Some(leeway) = instruction_leeway {
            params["resourceConfig"] = serde_json::json!({"instructionLeeway":u32::try_from(leeway).map_err(|_|StellarError::InvalidInput("instruction leeway exceeds u32".into()))?});
        }
        let result = self.rpc("simulateTransaction", &params)?;
        if result["error"].is_null()
            && !result["results"].as_array().is_some_and(|r| {
                r.len() == 1 && r[0]["xdr"].as_str().is_some_and(|v| !v.is_empty())
            })
        {
            return Err(StellarError::UnexpectedOutput {
                context: "simulateTransaction".into(),
                details: "missing or ambiguous invocation result".into(),
            });
        }
        if result.get("restorePreamble").is_some_and(|v| !v.is_null()) {
            return Err(StellarError::UnexpectedOutput {
                context: "simulateTransaction".into(),
                details: "restore required".into(),
            });
        }
        parse_simulation_json("simulateTransaction", &result, None)
    }

    /// Builds, simulates, signs and submits `approve_and_execute`, then verifies the final
    /// on-ledger outcome and observed contract WASM hash.
    ///
    /// Fail-closed: if the transaction hash cannot be computed or recorded, nothing is sent.
    /// If the transaction remains pending or encounters an RPC error, this returns `Err(...)`.
    /// If the transaction is finalized on-chain with `FAILED` status, returns `Ok(TxOutcome)`
    /// with `final_status: TxFinalStatus::Failed`.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError`] if inputs are invalid, simulation/signing fails before
    /// submission, the transaction remains pending, or ledger verification fails.
    pub fn submit_approve_and_execute(
        &self,
        contract_id: &str,
        source_account: &SourceAccount,
        manifest_bytes: &[u8],
        classical_sig: &[u8; ED25519_SIG_LEN],
        pq_sig: &[u8; MLDSA65_SIG_LEN],
        options: &InvokeOptions,
    ) -> Result<TxOutcome, StellarError> {
        self.submit_recording_hash(
            contract_id,
            source_account,
            manifest_bytes,
            classical_sig,
            pq_sig,
            options,
            |_| Ok(()),
        )
    }

    /// Submits once, recording the observed transaction ID before any status RPC.
    ///
    /// # Errors
    /// As for [`Self::submit_approve_and_execute`]. A recording error can occur
    /// after broadcast; reconcile the hash before considering another submission.
    #[expect(
        clippy::too_many_arguments,
        reason = "preserve the existing submission API plus a hash recorder"
    )]
    pub fn submit_recording_hash(
        &self,
        contract_id: &str,
        source_account: &SourceAccount,
        manifest_bytes: &[u8],
        classical_sig: &[u8; ED25519_SIG_LEN],
        pq_sig: &[u8; MLDSA65_SIG_LEN],
        options: &InvokeOptions,
        record: impl FnOnce(&str) -> Result<(), StellarError>,
    ) -> Result<TxOutcome, StellarError> {
        if options.resource_fee_stroops.is_some() {
            return Err(StellarError::InvalidInput(
                "resource_fee_stroops is not supported by two-step submission".to_owned(),
            ));
        }
        let valid_contract_id = validate_contract_id(contract_id)?;
        let args = self.build_approve_and_execute_args(
            valid_contract_id,
            source_account,
            ReleaseCallPayload {
                manifest_bytes,
                classical_sig,
                pq_sig,
            },
            InvokeMode::Build,
            options,
        )?;
        let output = self.run_cli("contract invoke (build only)", args, None)?;
        ensure_exit_zero("contract invoke (build only)", &output)?;
        let unsigned =
            clean_envelope_output(&output.stdout, "contract invoke (build only) stdout")?;
        let signed =
            self.assemble_and_sign_envelope(&unsigned, source_account, options.instruction_leeway)?;
        let tx_hash = self.hash_record_and_send(&signed, record)?;
        self.fetch_tx_outcome(&tx_hash, Some(contract_id))
    }

    /// Fetches the finalized outcome and events for `tx_hash` via RPC `getTransaction` and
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

        let result = self.rpc("getTransaction", &serde_json::json!({"hash":clean_hash}))?;
        let (final_status, ledger) = parse_tx_result_json(&clean_hash, &result)?;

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

    /// Reads the latest closed ledger sequence for expiry checks.
    ///
    /// # Errors
    /// Returns an error on transport failure or an absent, zero or invalid sequence.
    pub fn latest_ledger(&self) -> Result<u32, StellarError> {
        self.config.validate()?;
        let mut args = ["ledger", "latest", "--output", "json"]
            .map(str::to_owned)
            .to_vec();
        self.push_rpc_flags(&mut args);
        let output = self.run_cli("ledger latest", args, None)?;
        ensure_exit_zero("ledger latest", &output)?;
        let value: Value =
            serde_json::from_str(&output.stdout).map_err(|source| StellarError::Json {
                context: "ledger latest".into(),
                source,
            })?;
        value
            .get("sequence")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| *n > 0)
            .ok_or_else(|| StellarError::UnexpectedOutput {
                context: "ledger latest".into(),
                details: "invalid sequence".into(),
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
        ];
        let flags: &[&str] = match mode {
            InvokeMode::Build => &["--build-only"],
            InvokeMode::Simulate => &["--send", "no", "--cost"],
        };
        args.extend(flags.iter().copied().map(str::to_owned));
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

    fn rpc(&self, method: &str, params: &Value) -> Result<Value, StellarError> {
        let request = serde_json::json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
        let mut args = vec![
            "--disable",
            "--silent",
            "--show-error",
            "--fail",
            "--globoff",
            "--max-time",
            "30",
            "--max-filesize",
            "8388608",
            "--header",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
        ];
        if matches!(method, "getEvents" | "getTransaction") {
            args.extend(["--retry", "2", "--retry-max-time", "8"]);
        }
        args.extend(["--url", self.config.rpc_url.as_str()]);
        let spec = CommandSpec::new("curl", args.into_iter().map(str::to_owned).collect())
            .with_stdin(request.to_string());
        let output = self.runner.run(&spec)?;
        ensure_exit_zero(method, &output)?;
        let mut reply: Value =
            serde_json::from_str(&output.stdout).map_err(|source| StellarError::Json {
                context: method.into(),
                source,
            })?;
        if reply["jsonrpc"] != "2.0"
            || reply["id"] != 1
            || reply.get("error").is_some()
            || !reply["result"].is_object()
        {
            return Err(StellarError::UnexpectedOutput {
                context: method.into(),
                details: "RPC error or invalid response envelope".into(),
            });
        }
        Ok(reply["result"].take())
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
    Build,
    Simulate,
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

fn clean_envelope_output(raw: &str, context: &str) -> Result<String, StellarError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('-')
        || trimmed.chars().any(char::is_whitespace)
        || trimmed.chars().any(char::is_control)
    {
        return Err(StellarError::UnexpectedOutput {
            context: context.to_owned(),
            details: "expected one base64 transaction envelope".to_owned(),
        });
    }
    Ok(trimmed.to_owned())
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
    if trimmed_stdout.starts_with('{') {
        let json =
            serde_json::from_str::<Value>(trimmed_stdout).map_err(|source| StellarError::Json {
                context: command.into(),
                source,
            })?;
        return parse_simulation_json(command, &json, Some(output));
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
        if !matches!(trimmed_stdout, "null" | "") {
            return Err(StellarError::UnexpectedOutput {
                context: command.into(),
                details: "expected a void contract result".into(),
            });
        }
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
    output: Option<&CommandOutput>,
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

    if let Some(output) = output
        && (output.status_code != Some(0) || has_cli_error_marker(&output.stderr))
    {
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

    if min_fee_stroops == 0
        || json.get("status").is_some_and(|s| s != "SUCCESS")
        || json.get("success").is_some_and(|v| v != true)
        || json.get("expected_success").is_some_and(|v| v != true)
    {
        return Err(StellarError::UnexpectedOutput {
            context: command.into(),
            details: "missing fee or unconfirmed simulation".into(),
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

fn parse_tx_result_json(
    tx_hash: &str,
    json: &Value,
) -> Result<(TxFinalStatus, Option<u32>), StellarError> {
    if json.get("txHash").is_some_and(|v| v != tx_hash) {
        return Err(StellarError::UnexpectedOutput {
            context: "getTransaction".to_owned(),
            details: "transaction hash mismatch".to_owned(),
        });
    }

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
            if ledger.is_none_or(|n| n == 0) {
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
            if let Some(Value::Array(groups)) = map.get("contract_events") {
                let mut events = Vec::new();
                for group in groups {
                    let entries =
                        group
                            .as_array()
                            .ok_or_else(|| StellarError::UnexpectedOutput {
                                context: "tx fetch events".into(),
                                details: "malformed operation events".into(),
                            })?;
                    events.extend(entries.iter().map(Value::to_string));
                }
                return Ok(events);
            } else if let Some(Value::Array(arr)) = map.get("events") {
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
    if inner.get("reviewer_pubkeys").is_some() != inner.get("reviewer_threshold").is_some() {
        return Err(StellarError::UnexpectedOutput {
            context: "query_policy".into(),
            details: "partial reviewer policy fields".into(),
        });
    }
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
