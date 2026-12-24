use super::{Output, summary, write_new};
use anyhow::{Context, Result, ensure};
use chivyxgurad_crypto::{compute_network_id, sha256};
use chivyxgurad_evidence::{
    PolicyPublic, ReceiptRecord, ReleasePacket, ReleaseStatus,
    metadata::METADATA_SCHEMA_VERSION,
    packet::{FILE_RECEIPT, FILE_SUBMISSION},
};
use chivyxgurad_protocol::{Digest32, SignerRole};
use chivyxgurad_runner::read_wasm_bounded;
use chivyxgurad_stellar::{
    CommandOutput, CommandRunner, CommandSpec, InvokeOptions, NetworkConfig, ProcessCommandRunner,
    SourceAccount, StellarClient, StellarError, StellarNetwork, TxOutcome,
};
use chivyxgurad_verifier::{verify_packet_offline, verify_packet_with_receipt};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, IsTerminal, Write},
    path::Path,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};
use stellar_strkey::Contract;

const NET: StellarNetwork = StellarNetwork::Testnet;
const TATUM_TESTNET: &str = "https://stellar-testnet-soroban.gateway.tatum.io";

#[derive(Clone, Copy, Debug, Default, clap::ValueEnum)]
pub(super) enum RpcProvider {
    #[default]
    Sdf,
    Tatum,
}

// A Stellar CLI command can make several upstream requests. Space commands
// farther apart than direct RPC calls on the public, rate-limited endpoint.
static NEXT_PUBLIC_REQUEST: Mutex<Option<Instant>> = Mutex::new(None);

#[derive(Debug)]
struct LiveRunner(RpcProvider);

impl CommandRunner for LiveRunner {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, StellarError> {
        if matches!(self.0, RpcProvider::Tatum) && spec.args.iter().any(|arg| arg == TATUM_TESTNET)
        {
            let mut next = NEXT_PUBLIC_REQUEST.lock().expect("public RPC pacing lock");
            if let Some(instant) = *next {
                thread::sleep(instant.saturating_duration_since(Instant::now()));
            }
            *next = Some(
                Instant::now() + Duration::from_secs(if spec.program == "curl" { 13 } else { 60 }),
            );
        }
        ProcessCommandRunner::new().run(spec)
    }
}

#[derive(Debug, clap::Args)]
pub(super) struct Scope {
    #[arg(long,value_parser=["testnet"])]
    pub(super) network: String,
    /// Owned self-upgrading contract ID.
    #[arg(long)]
    pub(super) target: String,
    /// Stellar CLI identity name.
    #[arg(long)]
    pub(super) source: SourceAccount,
    /// Select an explicit Stellar Testnet RPC provider.
    #[arg(long, value_enum, default_value_t)]
    pub(super) rpc_provider: RpcProvider,
}

#[derive(Clone, Copy)]
pub(super) enum Mode {
    Simulate,
    Execute,
}

fn validate_scope(packet: &ReleasePacket) -> Result<()> {
    let policy = packet.policy_public.as_ref().context("missing policy")?;
    let m = packet.manifest;
    let id = format!("{}", Contract(m.target_contract_id.0));
    ensure!(
        m.operation == chivyxgurad_protocol::OperationKind::ContractUpgrade
            && policy.reviewer_threshold == 0
            && m.network_id == compute_network_id(NET.network_passphrase())
            && m.gate_contract_id == m.target_contract_id
            && policy.target_contract_strkey.as_deref() == Some(&id)
            && policy.gate_contract_strkey.as_deref() == Some(&id)
            && m.classical_role == SignerRole::Maintainer
            && m.pq_role == SignerRole::SecurityReviewer,
        "expected a Testnet self-upgrade with pinned roles and target"
    );
    Ok(())
}

fn record_hash(file: &mut File, hash: &str) -> Result<(), StellarError> {
    writeln!(file, "{hash}")
        .and_then(|()| file.sync_all())
        .map_err(|_| StellarError::UnexpectedOutput {
            context: "submission".into(),
            details: format!("cannot save {hash}; reconcile before retry"),
        })
}

impl Scope {
    fn client(&self) -> Result<StellarClient<LiveRunner>> {
        let config = match self.rpc_provider {
            RpcProvider::Sdf => NetworkConfig::new(NET),
            RpcProvider::Tatum => NetworkConfig::with_rpc_url(NET, TATUM_TESTNET)?,
        };
        Ok(StellarClient::with_runner(
            config,
            LiveRunner(self.rpc_provider),
        )?)
    }

    pub(super) fn fetch_wasm(&self, hash: Digest32) -> Result<Vec<u8>> {
        let temp = tempfile::tempdir()?;
        let path = temp.path().join("contract.wasm");
        self.client()?.fetch_wasm(hash, &path)?;
        let bytes = read_wasm_bounded(&path)?;
        ensure!(
            sha256(&bytes) == hash,
            "downloaded code does not match the ledger hash"
        );
        Ok(bytes)
    }

    pub(super) fn check_current(&self, packet: &ReleasePacket) -> Result<()> {
        validate_scope(packet)?;
        ensure!(
            self.client()?.latest_ledger()? < packet.manifest.expires_at_ledger,
            "proposal has expired"
        );
        ensure!(
            packet.policy_public.as_ref() == Some(&self.policy()?),
            "current Testnet policy differs from packet"
        );
        Ok(())
    }

    fn confirm(&self, preview: &Value, packet: &ReleasePacket, dir: &Path) -> Result<()> {
        ensure!(io::stdin().is_terminal(), "interactive approval required");
        writeln!(
            io::stderr(),
            "{preview:#}\nType the Testnet target ID to submit:"
        )?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        ensure!(answer.trim() == self.target, "submission cancelled");
        self.check_current(packet)?;
        ensure!(
            ReleasePacket::read_from_dir(dir)? == *packet,
            "release changed after simulation"
        );
        Ok(())
    }

    pub(super) fn upload(&self, dir: &Path) -> Result<Output> {
        let packet = ReleasePacket::read_from_dir(dir)?;
        let report = verify_packet_offline(dir)?;
        if report.overall_status != ReleaseStatus::Ready {
            return Ok(summary(&report));
        }
        self.check_current(&packet)?;
        let candidate = packet.candidate_wasm.as_deref().context("missing WASM")?;
        let hash = packet.manifest.new_wasm_hash;
        ensure!(
            sha256(candidate) == hash,
            "candidate digest differs from approval"
        );
        let client = self.client()?;
        let journal = dir.join("upload.txt");
        if !journal.try_exists()? {
            // Installing a content-addressed WASM that is already present is a no-op.
            if let Ok(installed) = self.fetch_wasm(hash) {
                ensure!(
                    installed == candidate,
                    "installed WASM differs from approved candidate"
                );
                return Ok((
                    0,
                    json!({"status":"Installed","already_installed":true,"sha256":hex::encode(hash.0)}),
                ));
            }
        }
        let tx_hash = if journal.try_exists()? {
            let bytes = chivyxgurad_evidence::packet::read_bounded_file(&journal, 66)?;
            std::str::from_utf8(&bytes)?.trim().to_owned()
        } else {
            let tmp = tempfile::tempdir()?;
            let path = tmp.path().join("candidate.wasm");
            write_new(&path, candidate)?;
            let sim = client.simulate_upload(&path, &self.source)?;
            let preview = json!({"operation":"install WASM","network":self.network,"target":self.target,"source":self.source.as_str(),
                "current":hex::encode(packet.manifest.expected_prev_wasm_hash.0),"proposed":hex::encode(hash.0),"simulation":sim});
            if !sim.is_success() || sim.min_fee_stroops == 0 {
                return Ok((3, preview));
            }
            self.confirm(&preview, &packet, dir)?;
            let mut file = File::create_new(&journal)?;
            client.submit_upload(&path, &self.source, |id| record_hash(&mut file, id))?
        };
        let tx = client.poll_tx_outcome(&tx_hash, None, 10, Duration::from_secs(2))?;
        if !tx.is_confirmed_success() {
            return Ok((3, json!({"status":"Failed","tx":tx_hash})));
        }
        ensure!(
            self.fetch_wasm(hash)? == candidate,
            "installed WASM differs from approved candidate"
        );
        Ok((
            0,
            json!({"status":"Installed","tx":tx_hash,"ledger":tx.ledger,"sha256":hex::encode(hash.0)}),
        ))
    }

    pub(super) fn policy(&self) -> Result<PolicyPublic> {
        let id = Contract::from_string(&self.target)
            .map_err(|_| anyhow::anyhow!("invalid contract ID"))?
            .0;
        let client = self.client()?;
        let p = client.query_policy(&self.target, &self.source)?;
        ensure!(
            p.gate_contract_id.0 == id
                && p.target_contract_id.0 == id
                && !p.frozen
                && client.fetch_contract_wasm_hash(&self.target)? == p.current_wasm_hash,
            "target, executable or freeze mismatch"
        );
        let policy = PolicyPublic {
            schema_version: METADATA_SCHEMA_VERSION,
            network_id: compute_network_id(NET.network_passphrase()).0,
            network_passphrase: Some(NET.network_passphrase().into()),
            gate_contract_id: id,
            target_contract_id: id,
            gate_contract_strkey: Some(self.target.clone()),
            target_contract_strkey: Some(self.target.clone()),
            classical_pubkey: p.classical_pubkey,
            classical_key_id: p.classical_key_id.0,
            classical_role: SignerRole::try_from(u8::try_from(p.classical_role)?)?,
            pq_pubkey: p.pq_pubkey.as_slice().try_into()?,
            pq_key_id: p.pq_key_id.0,
            pq_role: SignerRole::try_from(u8::try_from(p.pq_role)?)?,
            policy_epoch: p.policy_epoch,
            last_release_seq: p.last_release_seq,
            current_wasm_hash: p.current_wasm_hash.0,
            current_version: p.current_version,
            frozen: p.frozen,
            reviewer_pubkeys: p.reviewer_pubkeys,
            reviewer_threshold: p.reviewer_threshold,
        };
        policy.validate_key_ids()?;
        Ok(policy)
    }

    pub(super) fn invoke(&self, dir: &Path, mode: Mode) -> Result<Output> {
        let packet = ReleasePacket::read_from_dir(dir)?;
        self.check_current(&packet)?;
        let report = verify_packet_offline(dir)?;
        if report.overall_status != ReleaseStatus::Ready {
            return Ok(summary(&report));
        }
        ensure!(
            ReleasePacket::read_from_dir(dir)? == packet,
            "packet changed during verification"
        );
        let ed = packet
            .classical_signature
            .as_ref()
            .context("missing Ed25519 signature")?;
        let pq = packet
            .pq_signature
            .as_ref()
            .context("missing ML-DSA-65 signature")?;
        let client = self.client()?;
        let opts = InvokeOptions::default();
        let sim = client.simulate_approve_and_execute(
            &self.target,
            &self.source,
            &packet.manifest_bytes,
            ed,
            pq,
            &opts,
        )?;
        let preview = json!({"network":self.network,"target":self.target,"source":self.source.as_str(),
            "current":hex::encode(packet.manifest.expected_prev_wasm_hash.0),"proposed":hex::encode(packet.manifest.new_wasm_hash.0),"simulation":sim});
        if !sim.is_success() {
            return Ok((3, preview));
        }
        ensure!(sim.min_fee_stroops > 0, "missing fee estimate");
        if matches!(mode, Mode::Simulate) {
            return Ok((0, preview));
        }
        self.confirm(&preview, &packet, dir)?;
        let mut record = File::create_new(dir.join(FILE_SUBMISSION))
            .context("reconcile previous submission before retrying")?;
        let result = client.submit_recording_hash(
            &self.target,
            &self.source,
            &packet.manifest_bytes,
            ed,
            pq,
            &opts,
            |hash| record_hash(&mut record, hash),
        );
        let tx = match result {
            Ok(tx) => tx,
            Err(StellarError::TransactionPending { tx_hash }) => {
                client.poll_tx_outcome(&tx_hash, Some(&self.target), 10, Duration::from_secs(2))?
            }
            Err(e) => return Err(e.into()),
        };
        if !tx.is_confirmed_success() {
            writeln!(record, "FAILED")?;
            record.sync_all()?;
        }
        self.finish(dir, &tx, Some(&dir.join(FILE_RECEIPT)))
    }

    pub(super) fn reconcile(
        &self,
        dir: &Path,
        hash: &str,
        receipt_path: Option<&Path>,
    ) -> Result<Output> {
        let packet = ReleasePacket::read_from_dir(dir)?;
        validate_scope(&packet)?;
        ensure!(
            format!("{}", Contract(packet.manifest.target_contract_id.0)) == self.target,
            "wrong target"
        );
        let tx =
            self.client()?
                .poll_tx_outcome(hash, Some(&self.target), 10, Duration::from_secs(2))?;
        self.finish(dir, &tx, receipt_path)
    }

    fn finish(&self, dir: &Path, tx: &TxOutcome, receipt_path: Option<&Path>) -> Result<Output> {
        if !tx.is_confirmed_success() {
            return Ok((3, json!({"status":"Failed","tx":tx.tx_hash})));
        }
        let packet = ReleasePacket::read_from_dir(dir)?;
        validate_scope(&packet)?;
        let m = packet.manifest;
        let client = self.client()?;
        let Some(r) = client.query_release_receipt(&self.target, &self.source, m.release_seq)?
        else {
            return Ok((
                5,
                json!({"status":"Incomplete","tx":tx.tx_hash,"error":"missing release receipt"}),
            ));
        };
        let mut expected = packet.policy_public.clone().context("missing policy")?;
        expected.current_wasm_hash = m.new_wasm_hash.0;
        expected.current_version = m.target_version;
        expected.last_release_seq = m.release_seq;
        ensure!(
            self.policy()? == expected
                && tx.ledger == Some(r.executed_at_ledger)
                && r.executed_at_ledger <= m.expires_at_ledger
                && r.manifest_digest == sha256(&packet.manifest_bytes)
                && r.report_hash == m.report_hash
                && r.new_wasm_hash == m.new_wasm_hash
                && r.target_version == m.target_version
                && r.policy_epoch == m.policy_epoch
                && r.release_seq == m.release_seq,
            "receipt or policy mismatch for {}",
            tx.tx_hash
        );
        let report = verify_packet_with_receipt(dir, Some(tx))?;
        ensure!(
            report.is_verified && ReleasePacket::read_from_dir(dir)? == packet,
            "packet verification failed for {}: {}",
            tx.tx_hash,
            report.ledger_receipt.detail,
        );
        if let Some(path) = receipt_path {
            let receipt = ReceiptRecord {
                schema_version: METADATA_SCHEMA_VERSION,
                network: "testnet".into(),
                network_id: m.network_id.0,
                tx_hash: tx.tx_hash.clone(),
                ledger: r.executed_at_ledger,
                status: ReleaseStatus::Executed,
                manifest_digest: r.manifest_digest.0,
                new_wasm_hash: r.new_wasm_hash.0,
                report_hash: r.report_hash.0,
                release_seq: r.release_seq,
                policy_epoch: r.policy_epoch,
                target_version: r.target_version,
                observed_wasm_hash: Some(r.new_wasm_hash.0),
            };
            write_new(path, &receipt.to_canonical_json()?)?;
        }
        let (code, mut value) = summary(&report);
        value["tx"] = json!(tx.tx_hash);
        Ok((code, value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_rpc_provider_keeps_testnet_scope() -> Result<()> {
        let mut scope = Scope {
            network: "testnet".into(),
            target: String::new(),
            source: "fixture".parse()?,
            rpc_provider: RpcProvider::default(),
        };
        let default = scope.client()?;
        ensure!(
            default.config().rpc_url == NET.default_rpc_url(),
            "default RPC changed"
        );
        scope.rpc_provider = RpcProvider::Tatum;
        let alternate = scope.client()?;
        ensure!(
            alternate.config().rpc_url == TATUM_TESTNET
                && alternate.config().network == NET
                && alternate.config().network_passphrase == NET.network_passphrase(),
            "alternate RPC changed Testnet scope"
        );
        Ok(())
    }
}
