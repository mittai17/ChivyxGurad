//! Deterministic offline unit and integration tests for `chivyxgurad-stellar`.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use chivyxgurad_protocol::{
    ContractId32, Digest32, ED25519_SIG_LEN, EvidenceVerdict, KeyId, MLDSA65_PUBKEY_LEN,
    MLDSA65_SIG_LEN, NetworkId32, OperationKind, ReleaseManifestV1, SignerRole,
};
use chivyxgurad_stellar::event_index::EventStart;
use chivyxgurad_stellar::{
    CommandOutput, CommandRunner, CommandSpec, DeployOptions, InvokeOptions, NetworkConfig,
    ProcessCommandRunner, SourceAccount, StellarClient, StellarError, StellarNetwork,
    TxFinalStatus, WasmSource,
};

const VALID_CONTRACT_ID: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
const VALID_PUBLIC_ACCOUNT: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
const SAMPLE_TX_HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SAMPLE_WASM_HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn index_page_resumes_and_only_emits_finalized_events() {
    let event = serde_json::json!({
        "type":"contract", "contractId":VALID_CONTRACT_ID, "id":"0000000000000123456-0000000001",
        "ledger":123, "txHash":SAMPLE_TX_HASH, "topic":["AAAADwAAAANmZWUA"], "value":"AAAACgAAAAAAAAAA"
    });
    let cursor = "0000000000000123456-0000000001";
    let page_json = serde_json::json!({
        "oldestLedger":120,"latestLedger":124,"cursor":cursor,"events":[&event,&event]
    });
    let second_page = serde_json::json!({
        "oldestLedger":120,"latestLedger":125,"cursor":"0000000000000123457-0000000000","events":[]
    });
    let runner = std::sync::Arc::new(ScriptedRunner::new(vec![
        ScriptedRunner::rpc(&page_json.to_string()),
        ScriptedRunner::rpc(r#"{"status":"NOT_FOUND"}"#),
        ScriptedRunner::rpc(r#"{"status":"SUCCESS","ledger":123}"#),
        ScriptedRunner::rpc(&second_page.to_string()),
    ]));
    let client = StellarClient::with_runner(
        NetworkConfig::new(StellarNetwork::Testnet),
        ArcRunner(std::sync::Arc::clone(&runner)),
    )
    .expect("scripted client");
    let first = client
        .index_event_page(VALID_CONTRACT_ID, EventStart::Ledger(121))
        .expect("confirmed page");
    assert_eq!(first.events.len(), 1);
    assert_eq!(first.cursor, cursor);
    let next = client
        .index_event_page(VALID_CONTRACT_ID, EventStart::Cursor(&first.cursor))
        .expect("confirmed continuation");
    assert!(next.events.is_empty(), "expected empty continuation");
    let calls = runner.take_recorded();
    let parse = |i: usize| {
        serde_json::from_str::<serde_json::Value>(calls[i].stdin.as_deref().expect("RPC body"))
            .expect("RPC JSON")
    };
    assert_eq!(parse(0)["params"]["startLedger"], 121);
    assert_eq!(parse(3)["params"]["pagination"]["cursor"], cursor);
    assert!(
        parse(3)["params"].get("startLedger").is_none(),
        "cursor and ledger mixed"
    );

    for status in [
        r#"{"status":"FAILED","ledger":123}"#,
        r#"{"status":"SUCCESS","ledger":124}"#,
    ] {
        let client = StellarClient::with_runner(
            NetworkConfig::new(StellarNetwork::Testnet),
            ScriptedRunner::new(vec![
                ScriptedRunner::rpc(&page_json.to_string()),
                ScriptedRunner::rpc(status),
            ]),
        )
        .expect("bad event client");
        assert!(
            client
                .index_event_page(VALID_CONTRACT_ID, EventStart::Ledger(121))
                .is_err(),
            "mismatched or failed transaction advanced the cursor"
        );
    }
}

#[derive(Debug)]
struct ScriptedRunner {
    recorded: Mutex<Vec<CommandSpec>>,
    responses: Mutex<VecDeque<Result<CommandOutput, StellarError>>>,
}

impl ScriptedRunner {
    fn rpc(result: &str) -> CommandOutput {
        Self::ok(
            &format!(r#"{{"jsonrpc":"2.0","id":1,"result":{result}}}"#),
            "",
        )
    }
    fn new(responses: Vec<CommandOutput>) -> Self {
        Self {
            recorded: Mutex::new(Vec::new()),
            responses: Mutex::new(responses.into_iter().map(Ok).collect()),
        }
    }

    fn ok(stdout: &str, stderr: &str) -> CommandOutput {
        CommandOutput {
            status_code: Some(0),
            stdout: stdout.to_owned(),
            stderr: stderr.to_owned(),
        }
    }

    fn exit(code: i32, stdout: &str, stderr: &str) -> CommandOutput {
        CommandOutput {
            status_code: Some(code),
            stdout: stdout.to_owned(),
            stderr: stderr.to_owned(),
        }
    }

    fn take_recorded(&self) -> Vec<CommandSpec> {
        self.recorded.lock().expect("recorded lock").clone()
    }
}

#[derive(Debug)]
struct ArcRunner(std::sync::Arc<ScriptedRunner>);

impl CommandRunner for ArcRunner {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, StellarError> {
        self.0.run(spec)
    }
}

impl CommandRunner for ScriptedRunner {
    fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, StellarError> {
        self.recorded
            .lock()
            .expect("recorded lock")
            .push(spec.clone());
        self.responses
            .lock()
            .expect("responses lock")
            .pop_front()
            .expect("scripted response available for command")
    }
}

fn sample_manifest() -> ReleaseManifestV1 {
    ReleaseManifestV1 {
        operation: OperationKind::ContractUpgrade,
        network_id: NetworkId32([0x11; 32]),
        gate_contract_id: ContractId32([0x22; 32]),
        target_contract_id: ContractId32([0x33; 32]),
        expected_prev_wasm_hash: Digest32([0x44; 32]),
        new_wasm_hash: Digest32([0x55; 32]),
        target_version: 2,
        report_hash: Digest32([0x66; 32]),
        build_commitment: Digest32([0x77; 32]),
        verdict: EvidenceVerdict::Passed,
        policy_epoch: 1,
        release_seq: 1,
        expires_at_ledger: 999_999,
        classical_key_id: KeyId([0x88; 32]),
        pq_key_id: KeyId([0x99; 32]),
        classical_role: SignerRole::Maintainer,
        pq_role: SignerRole::SecurityReviewer,
    }
}

fn sample_source() -> SourceAccount {
    SourceAccount::try_new("chivyxgurad-testnet-deployer").expect("valid CLI alias")
}

#[test]
fn network_defaults_and_strict_non_mainnet_validation() {
    assert_eq!(
        StellarNetwork::Testnet.default_rpc_url(),
        "https://soroban-testnet.stellar.org/",
        "testnet RPC URL mismatch"
    );
    assert_eq!(
        StellarNetwork::Testnet.network_passphrase(),
        "Test SDF Network ; September 2015",
        "testnet passphrase mismatch"
    );
    assert_eq!(
        StellarNetwork::Standalone.default_rpc_url(),
        "http://localhost:8000/rpc",
        "standalone RPC URL mismatch"
    );
    assert_eq!(
        StellarNetwork::Standalone.network_passphrase(),
        "Standalone Network ; February 2017",
        "standalone passphrase mismatch"
    );
    assert_eq!(
        StellarNetwork::Futurenet.default_rpc_url(),
        "https://rpc-futurenet.stellar.org/",
        "futurenet RPC URL mismatch"
    );
    assert_eq!(
        StellarNetwork::Futurenet.network_passphrase(),
        "Test SDF Future Network ; October 2022",
        "futurenet passphrase mismatch"
    );

    assert_eq!(
        "testnet".parse::<StellarNetwork>().expect("parse testnet"),
        StellarNetwork::Testnet,
        "parse testnet"
    );
    assert_eq!(
        "local".parse::<StellarNetwork>().expect("parse local"),
        StellarNetwork::Standalone,
        "parse local alias"
    );
    assert_eq!(
        "FUTURENET"
            .parse::<StellarNetwork>()
            .expect("parse futurenet"),
        StellarNetwork::Futurenet,
        "parse futurenet case-insensitive"
    );

    for bad in ["mainnet", "pubnet", "public", "", "unknown-net"] {
        let parsed = bad.parse::<StellarNetwork>();
        assert!(
            matches!(parsed, Err(StellarError::UnsupportedNetwork(_))),
            "expected UnsupportedNetwork for `{bad}`, got {parsed:?}"
        );
    }

    let bad_url =
        NetworkConfig::with_rpc_url(StellarNetwork::Testnet, "https://mainnet.stellar.org");
    assert!(
        matches!(bad_url, Err(StellarError::UnsupportedNetwork(_))),
        "mainnet RPC override must be rejected"
    );

    let bad_scheme = NetworkConfig::with_rpc_url(StellarNetwork::Testnet, "ftp://soroban.invalid");
    assert!(
        matches!(bad_scheme, Err(StellarError::InvalidNetworkConfig(_))),
        "non-http RPC scheme must be rejected"
    );

    let tampered = NetworkConfig {
        network: StellarNetwork::Testnet,
        rpc_url: StellarNetwork::Testnet.default_rpc_url().to_owned(),
        network_passphrase: "Public Global Stellar Network ; September 2015".to_owned(),
    };
    let client_res = StellarClient::with_runner(tampered, ScriptedRunner::new(Vec::new()));
    assert!(
        matches!(client_res, Err(StellarError::UnsupportedNetwork(_))),
        "mainnet passphrase must fail closed"
    );
}

#[test]
fn rejects_secret_keys_seed_phrases_and_flag_injection() {
    let fake_seed = "SAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert_eq!(fake_seed.len(), 56, "test seed must be 56 chars");
    let err = SourceAccount::try_new(fake_seed).expect_err("secret seed must be rejected");
    assert!(
        matches!(err, StellarError::RejectedSecretInput),
        "expected RejectedSecretInput, got {err:?}"
    );
    assert!(
        !err.to_string().contains("SAAA"),
        "error message must never echo secret material"
    );

    let mnemonic = SourceAccount::try_new("kite urban test phrase words");
    assert!(
        matches!(mnemonic, Err(StellarError::RejectedSecretInput)),
        "mnemonic seed phrase must be rejected"
    );

    let flag_like = SourceAccount::try_new("--source-account");
    assert!(
        matches!(flag_like, Err(StellarError::InvalidSourceAccount(_))),
        "flag-like identity must be rejected"
    );

    let g_addr = SourceAccount::try_new(VALID_PUBLIC_ACCOUNT);
    assert!(g_addr.is_ok(), "G... public address should be accepted");

    let client = StellarClient::with_runner(
        NetworkConfig::new(StellarNetwork::Testnet),
        ScriptedRunner::new(Vec::new()),
    )
    .expect("valid testnet client");
    let secret_contract_err = client
        .fetch_contract_wasm_hash(fake_seed)
        .expect_err("secret seed in contract_id must fail");
    assert!(
        matches!(secret_contract_err, StellarError::RejectedSecretInput),
        "expected RejectedSecretInput for contract_id, got {secret_contract_err:?}"
    );
}

#[test]
fn upload_wasm_constructs_cli_args_and_parses_digest() {
    let runner = ScriptedRunner::new(vec![ScriptedRunner::ok(
        &format!("{SAMPLE_WASM_HASH}\n"),
        "⚠️  settings.dotenv_parent_resolution is not set\n",
    )]);
    let client = StellarClient::with_runner(NetworkConfig::new(StellarNetwork::Testnet), runner)
        .expect("client");

    let digest = client
        .upload_wasm(
            Path::new("target/wasm32v1-none/release/demo_target.wasm"),
            &sample_source(),
            Some(250),
        )
        .expect("upload succeeds");
    assert_eq!(
        hex::encode(digest.0),
        SAMPLE_WASM_HASH,
        "parsed wasm digest mismatch"
    );
}

#[test]
fn upload_wasm_fails_closed_on_malformed_stdout() {
    let runner = ScriptedRunner::new(vec![ScriptedRunner::ok("not-a-hash\n", "")]);
    let client = StellarClient::with_runner(NetworkConfig::new(StellarNetwork::Standalone), runner)
        .expect("client");

    let err = client
        .upload_wasm(Path::new("demo.wasm"), &sample_source(), None)
        .expect_err("invalid hash output must fail closed");
    assert!(
        matches!(err, StellarError::Hex { .. }),
        "expected Hex error, got {err:?}"
    );
}

#[test]
fn deploy_contract_verifies_args_and_contract_id() {
    let runner = ScriptedRunner::new(vec![ScriptedRunner::ok(
        &format!("{VALID_CONTRACT_ID}\n"),
        "",
    )]);
    let client = StellarClient::with_runner(NetworkConfig::new(StellarNetwork::Futurenet), runner)
        .expect("client");
    let options = DeployOptions {
        salt: Some([0xAB; 32]),
        alias: Some("demo-target".to_owned()),
        inclusion_fee_stroops: Some(500),
    };

    let deployed = client
        .deploy_contract(
            WasmSource::Hash(Digest32([0xAA; 32])),
            &sample_source(),
            &["--admin", "alice"],
            &options,
        )
        .expect("deploy succeeds");
    assert_eq!(deployed, VALID_CONTRACT_ID, "deployed contract ID mismatch");
}

#[test]
fn deploy_contract_rejects_invalid_contract_id_output() {
    let runner = ScriptedRunner::new(vec![ScriptedRunner::ok("INVALID_ID\n", "")]);
    let client = StellarClient::with_runner(NetworkConfig::new(StellarNetwork::Testnet), runner)
        .expect("client");

    let err = client
        .deploy_contract(
            WasmSource::Path(Path::new("demo.wasm")),
            &sample_source(),
            &[],
            &DeployOptions::default(),
        )
        .expect_err("invalid contract ID must fail closed");
    assert!(
        matches!(err, StellarError::UnexpectedOutput { .. }),
        "expected UnexpectedOutput, got {err:?}"
    );
}

#[test]
fn simulate_approve_and_execute_parses_cli_cost_and_contract_rejection() {
    let manifest_bytes = sample_manifest().encode_bytes();
    let classical_sig = [0x12; ED25519_SIG_LEN];
    let pq_sig = [0x34; MLDSA65_SIG_LEN];

    let runner = ScriptedRunner::new(vec![
        ScriptedRunner::ok(
            "null\n",
            "CPU Instructions: 12,345,678\nMemory Bytes: 987,654\nMin Resource Fee: 42000\nDiagnostic Event: auth ok\n",
        ),
        ScriptedRunner::exit(
            1,
            "",
            "CPU Instructions: 1,500,000\nMemory Bytes: 120,000\n❌ error: HostError: Error(Contract, #9)\nDiagnostic Event: rejected stale seq\n",
        ),
        ScriptedRunner::exit(1, "", "❌ error: client error (Connect)\n"),
    ]);
    let client = StellarClient::with_runner(NetworkConfig::new(StellarNetwork::Testnet), runner)
        .expect("client");

    let ok_sim = client
        .simulate_approve_and_execute(
            VALID_CONTRACT_ID,
            &sample_source(),
            &manifest_bytes,
            &classical_sig,
            &pq_sig,
            &InvokeOptions {
                instruction_leeway: Some(10_000),
                inclusion_fee_stroops: Some(200),
                resource_fee_stroops: None,
            },
        )
        .expect("simulation call completes");
    assert!(ok_sim.is_success(), "simulation should succeed");
    assert_eq!(ok_sim.cpu_insns, 12_345_678, "cpu_insns mismatch");
    assert_eq!(ok_sim.mem_bytes, 987_654, "mem_bytes mismatch");
    assert_eq!(ok_sim.min_fee_stroops, 42_000, "min_fee_stroops mismatch");
    assert_eq!(
        ok_sim.diagnostic_events,
        vec!["Diagnostic Event: auth ok".to_owned()],
        "diagnostic events mismatch"
    );

    let rejected_sim = client
        .simulate_approve_and_execute(
            VALID_CONTRACT_ID,
            &sample_source(),
            &manifest_bytes,
            &classical_sig,
            &pq_sig,
            &InvokeOptions::default(),
        )
        .expect("contract rejection returns SimulationResult");
    assert!(
        !rejected_sim.expected_success && !rejected_sim.is_success(),
        "rejected simulation must mark expected_success=false"
    );
    assert!(
        rejected_sim
            .raw_error
            .as_deref()
            .is_some_and(|msg| msg.contains("Error(Contract, #9)")),
        "raw_error should retain contract error"
    );

    let rpc_err = client
        .simulate_approve_and_execute(
            VALID_CONTRACT_ID,
            &sample_source(),
            &manifest_bytes,
            &classical_sig,
            &pq_sig,
            &InvokeOptions::default(),
        )
        .expect_err("RPC connect failure must fail closed with Err");
    assert!(
        matches!(rpc_err, StellarError::CliFailed { .. }),
        "expected CliFailed on RPC connect failure, got {rpc_err:?}"
    );
}

#[test]
fn ambiguous_simulation_output_is_never_success() {
    for text in [
        "",
        "not json",
        "{",
        "{}",
        r#"{"status":"PENDING","minResourceFee":200}"#,
        r#"{"success":false,"minResourceFee":200}"#,
    ] {
        let runner = ScriptedRunner::new(vec![ScriptedRunner::rpc(text)]);
        let client =
            StellarClient::with_runner(NetworkConfig::new(StellarNetwork::Testnet), runner)
                .expect("client");
        assert!(
            client
                .simulate_tx_envelope("AAAAAQ==", &sample_source(), None)
                .is_err(),
            "accepted {text}"
        );
    }
}

#[test]
fn simulate_tx_envelope_parses_json_response() {
    let sim_json = serde_json::json!({
        "results":[{"xdr":"AAAAAQ=="}],
        "cost": { "cpuInsns": "990011", "memBytes": "220044" },
        "minResourceFee": "18500",
        "events": ["event-a", "event-b"]
    })
    .to_string();

    let runner = ScriptedRunner::new(vec![ScriptedRunner::rpc(&sim_json)]);
    let client = StellarClient::with_runner(NetworkConfig::new(StellarNetwork::Testnet), runner)
        .expect("client");

    let sim = client
        .simulate_tx_envelope("AAAAAQ==", &sample_source(), Some(5000))
        .expect("tx simulate JSON parses");
    assert!(sim.is_success(), "JSON simulation should succeed");
    assert_eq!(sim.cpu_insns, 990_011, "cpu_insns mismatch");
    assert_eq!(sim.mem_bytes, 220_044, "mem_bytes mismatch");
    assert_eq!(sim.min_fee_stroops, 18_500, "min_fee_stroops mismatch");
    assert_eq!(sim.diagnostic_events.len(), 2, "events count mismatch");
}

#[test]
fn missing_cost_uses_unsigned_build_and_rpc_without_broadcast() {
    let runner = std::sync::Arc::new(ScriptedRunner::new(vec![
        ScriptedRunner::ok("null", "CPU used: 32000"),
        ScriptedRunner::ok("AAAAAQ==", ""),
        ScriptedRunner::rpc(r#"{"results":[{"xdr":"AAAAAQ=="}],"minResourceFee":"4500"}"#),
    ]));
    let client = StellarClient::with_runner(
        NetworkConfig::new(StellarNetwork::Testnet),
        ArcRunner(std::sync::Arc::clone(&runner)),
    )
    .expect("client");
    let result = client
        .simulate_approve_and_execute(
            VALID_CONTRACT_ID,
            &sample_source(),
            &sample_manifest().encode_bytes(),
            &[0; ED25519_SIG_LEN],
            &[0; MLDSA65_SIG_LEN],
            &InvokeOptions::default(),
        )
        .expect("fee");
    assert_eq!(result.min_fee_stroops, 4500);
    let commands = runner.take_recorded();
    assert!(
        commands[1].args.iter().any(|s| s == "--build-only"),
        "unsigned build"
    );
    assert!(
        commands
            .iter()
            .all(|cmd| !cmd.args.iter().any(|s| s == "yes")),
        "no broadcast"
    );
    let request: serde_json::Value =
        serde_json::from_str(commands[2].stdin.as_deref().expect("body")).expect("json");
    assert_eq!(request["method"], "simulateTransaction");
    assert_eq!(request["params"]["transaction"], "AAAAAQ==");
}

#[test]
fn ledger_sequence_rejects_ambiguous_or_unusable_expiry_inputs() {
    let runner = ScriptedRunner::new(
        [
            "{}",
            r#"{"sequence":0}"#,
            r#"{"sequence":4294967296}"#,
            r#"{"sequence":4242}"#,
        ]
        .map(|s| ScriptedRunner::ok(s, ""))
        .into(),
    );
    let client = StellarClient::with_runner(NetworkConfig::new(StellarNetwork::Testnet), runner)
        .expect("client");
    for _ in 0..3 {
        assert!(
            client.latest_ledger().is_err(),
            "invalid ledger must fail closed"
        );
    }
    assert_eq!(client.latest_ledger().expect("valid ledger"), 4242);
}

#[test]
fn hash_is_recorded_even_when_confirmation_is_unavailable() {
    let runner = ScriptedRunner::new(vec![
        ScriptedRunner::ok("AAAAAQ==", ""),
        ScriptedRunner::ok("AAAAAg==", ""),
        ScriptedRunner::ok("AAAAAw==", ""),
        ScriptedRunner::ok(&format!("{SAMPLE_TX_HASH}\n"), ""),
        ScriptedRunner::ok("", ""),
        ScriptedRunner::rpc(r#"{"status":"PENDING"}"#),
    ]);
    let client = StellarClient::with_runner(NetworkConfig::new(StellarNetwork::Testnet), runner)
        .expect("client");
    let mut recorded = None;
    let result = client.submit_recording_hash(
        VALID_CONTRACT_ID,
        &sample_source(),
        &sample_manifest().encode_bytes(),
        &[0; ED25519_SIG_LEN],
        &[0; MLDSA65_SIG_LEN],
        &InvokeOptions::default(),
        |hash| {
            recorded = Some(hash.to_owned());
            Ok(())
        },
    );
    assert!(
        matches!(result, Err(StellarError::TransactionPending { .. })),
        "pending is not success"
    );
    assert_eq!(recorded.as_deref(), Some(SAMPLE_TX_HASH));
}

#[test]
fn submit_approve_and_execute_verifies_ledger_and_observed_wasm_hash() {
    let manifest_bytes = sample_manifest().encode_bytes();
    let classical_sig = [0xAA; ED25519_SIG_LEN];
    let pq_sig = [0xBB; MLDSA65_SIG_LEN];

    let runner = ScriptedRunner::new(vec![
        // 1. stellar contract invoke --build-only
        ScriptedRunner::ok("AAAAAQ==", ""),
        // 2. stellar tx simulate
        ScriptedRunner::ok("AAAAAg==", ""),
        // 3. stellar tx sign
        ScriptedRunner::ok("AAAAAw==", ""),
        // 4. stellar tx hash
        ScriptedRunner::ok(&format!("{SAMPLE_TX_HASH}\n"), ""),
        // 5. stellar tx send
        ScriptedRunner::ok("", ""),
        // 6. getTransaction
        ScriptedRunner::rpc(r#"{"status":"SUCCESS","ledger":543210}"#),
        // 7. stellar tx fetch events --output json
        ScriptedRunner::ok(r#"{"contract_events":[[{"topic":"upgrade","seq":1}]]}"#, ""),
        // 8. stellar contract info hash
        ScriptedRunner::ok(&format!("{SAMPLE_WASM_HASH}\n"), ""),
    ]);
    let client = StellarClient::with_runner(NetworkConfig::new(StellarNetwork::Testnet), runner)
        .expect("client");

    let outcome = client
        .submit_approve_and_execute(
            VALID_CONTRACT_ID,
            &sample_source(),
            &manifest_bytes,
            &classical_sig,
            &pq_sig,
            &InvokeOptions::default(),
        )
        .expect("submitted tx outcome succeeds");

    assert!(outcome.is_confirmed_success(), "must confirm success");
    assert_eq!(outcome.tx_hash, SAMPLE_TX_HASH, "tx_hash mismatch");
    assert_eq!(outcome.ledger, Some(543_210), "ledger mismatch");
    assert_eq!(
        outcome.final_status,
        TxFinalStatus::Success,
        "status mismatch"
    );
    assert_eq!(outcome.events.len(), 1, "events mismatch");
    assert_eq!(
        outcome.observed_wasm_hash.map(|d| hex::encode(d.0)),
        Some(SAMPLE_WASM_HASH.to_owned()),
        "observed wasm hash mismatch"
    );
}

#[test]
fn submit_fails_closed_when_tx_hash_missing_and_records_confirmed_failure() {
    let manifest_bytes = sample_manifest().encode_bytes();
    let classical_sig = [0xAA; ED25519_SIG_LEN];
    let pq_sig = [0xBB; MLDSA65_SIG_LEN];

    let runner = ScriptedRunner::new(vec![
        // Missing tx hash despite exit 0 -> must fail closed before broadcast!
        ScriptedRunner::ok("AAAAAQ==", ""),
        ScriptedRunner::ok("AAAAAg==", ""),
        ScriptedRunner::ok("AAAAAw==", ""),
        ScriptedRunner::ok("not-a-hash\n", ""),
        // Second submission: tx send exits nonzero after broadcast; caller polls.
        ScriptedRunner::ok("AAAAAQ==", ""),
        ScriptedRunner::ok("AAAAAg==", ""),
        ScriptedRunner::ok("AAAAAw==", ""),
        ScriptedRunner::ok(&format!("{SAMPLE_TX_HASH}\n"), ""),
        ScriptedRunner::exit(1, "", "❌ error: Error(Contract, #9)\n"),
        ScriptedRunner::rpc(r#"{"status":"FAILED","ledger":543211}"#),
        ScriptedRunner::ok("[]", ""),
        ScriptedRunner::ok(&format!("{SAMPLE_WASM_HASH}\n"), ""),
    ]);
    let client = StellarClient::with_runner(NetworkConfig::new(StellarNetwork::Testnet), runner)
        .expect("client");

    let missing_err = client
        .submit_approve_and_execute(
            VALID_CONTRACT_ID,
            &sample_source(),
            &manifest_bytes,
            &classical_sig,
            &pq_sig,
            &InvokeOptions::default(),
        )
        .expect_err("missing tx hash must fail closed");
    assert!(
        matches!(missing_err, StellarError::Hex { .. }),
        "expected Hex error, got {missing_err:?}"
    );

    let failed_outcome = client
        .submit_approve_and_execute(
            VALID_CONTRACT_ID,
            &sample_source(),
            &manifest_bytes,
            &classical_sig,
            &pq_sig,
            &InvokeOptions::default(),
        )
        .expect("on-chain FAILED tx returns TxOutcome");
    assert_eq!(
        failed_outcome.final_status,
        TxFinalStatus::Failed,
        "status must be Failed"
    );
    assert!(
        !failed_outcome.is_confirmed_success(),
        "failed outcome must not report confirmed success"
    );
    assert_eq!(failed_outcome.ledger, Some(543_211), "ledger mismatch");
}

#[test]
fn fetch_and_poll_tx_outcome_fail_closed_on_pending_or_missing_ledger() {
    let runner = ScriptedRunner::new(vec![
        // Attempt 1: NOT_FOUND -> pending
        ScriptedRunner::rpc(r#"{"status":"NOT_FOUND"}"#),
        // Attempt 2: still PENDING -> timeout after 2 attempts
        ScriptedRunner::rpc(r#"{"status":"PENDING"}"#),
        // SUCCESS without ledger -> must fail closed!
        ScriptedRunner::rpc(r#"{"status":"SUCCESS"}"#),
    ]);
    let client = StellarClient::with_runner(NetworkConfig::new(StellarNetwork::Testnet), runner)
        .expect("client");

    let timeout_err = client
        .poll_tx_outcome(SAMPLE_TX_HASH, None, 2, Duration::ZERO)
        .expect_err("pending tx must fail closed on timeout");
    assert!(
        matches!(
            timeout_err,
            StellarError::TransactionTimeout { attempts: 2, .. }
        ),
        "expected TransactionTimeout, got {timeout_err:?}"
    );

    let missing_ledger_err = client
        .fetch_tx_outcome(SAMPLE_TX_HASH, None)
        .expect_err("SUCCESS without ledger must fail closed");
    assert!(
        matches!(missing_ledger_err, StellarError::UnexpectedOutput { .. }),
        "expected UnexpectedOutput, got {missing_ledger_err:?}"
    );
}

#[test]
fn query_policy_and_release_receipt_parse_and_validate() {
    let pq_hex = hex::encode(vec![0x7E; MLDSA65_PUBKEY_LEN]);
    let policy_json = serde_json::json!({
        "gate_contract_id": "11".repeat(32),
        "target_contract_id": "22".repeat(32),
        "classical_pubkey": "33".repeat(32),
        "classical_key_id": "44".repeat(32),
        "classical_role": 1,
        "pq_pubkey": pq_hex,
        "pq_key_id": "55".repeat(32),
        "pq_role": 2,
        "policy_epoch": "1",
        "last_release_seq": "4",
        "current_wasm_hash": SAMPLE_WASM_HASH,
        "current_version": 2,
        "frozen": false
    })
    .to_string();

    let receipt_json = serde_json::json!({
        "Some": {
            "release_seq": "5",
            "policy_epoch": 1,
            "manifest_digest": "66".repeat(32),
            "new_wasm_hash": "77".repeat(32),
            "report_hash": "88".repeat(32),
            "target_version": 3,
            "executed_at_ledger": 777_001
        }
    })
    .to_string();

    let runner = ScriptedRunner::new(vec![
        ScriptedRunner::ok(&policy_json, ""),
        ScriptedRunner::ok("null\n", ""),
        ScriptedRunner::ok(&receipt_json, ""),
    ]);
    let client = StellarClient::with_runner(NetworkConfig::new(StellarNetwork::Testnet), runner)
        .expect("client");

    let policy = client
        .query_policy(VALID_CONTRACT_ID, &sample_source())
        .expect("policy parses");
    assert_eq!(policy.policy_epoch, 1, "policy_epoch mismatch");
    assert_eq!(policy.last_release_seq, 4, "last_release_seq mismatch");
    assert_eq!(
        policy.pq_pubkey.len(),
        MLDSA65_PUBKEY_LEN,
        "pq_pubkey length mismatch"
    );
    assert!(!policy.frozen, "frozen mismatch");

    let none_receipt = client
        .query_release_receipt(VALID_CONTRACT_ID, &sample_source(), 99)
        .expect("null receipt returns None");
    assert!(none_receipt.is_none(), "expected None for missing receipt");

    let some_receipt = client
        .query_release_receipt(VALID_CONTRACT_ID, &sample_source(), 5)
        .expect("wrapped receipt parses")
        .expect("receipt present");
    assert_eq!(some_receipt.release_seq, 5, "release_seq mismatch");
    assert_eq!(
        some_receipt.executed_at_ledger, 777_001,
        "executed_at_ledger mismatch"
    );
}

#[test]
fn query_policy_rejects_bad_pq_length_and_invalid_role() {
    let bad_pq_json = serde_json::json!({
        "gate_contract_id": "11".repeat(32),
        "target_contract_id": "22".repeat(32),
        "classical_pubkey": "33".repeat(32),
        "classical_key_id": "44".repeat(32),
        "classical_role": 1,
        "pq_pubkey": "aa".repeat(32),
        "pq_key_id": "55".repeat(32),
        "pq_role": 2,
        "policy_epoch": 1,
        "last_release_seq": 0,
        "current_wasm_hash": SAMPLE_WASM_HASH,
        "current_version": 1,
        "frozen": false
    })
    .to_string();

    let bad_role_json = serde_json::json!({
        "gate_contract_id": "11".repeat(32),
        "target_contract_id": "22".repeat(32),
        "classical_pubkey": "33".repeat(32),
        "classical_key_id": "44".repeat(32),
        "classical_role": 99,
        "pq_pubkey": hex::encode(vec![0x01; MLDSA65_PUBKEY_LEN]),
        "pq_key_id": "55".repeat(32),
        "pq_role": 2,
        "policy_epoch": 1,
        "last_release_seq": 0,
        "current_wasm_hash": SAMPLE_WASM_HASH,
        "current_version": 1,
        "frozen": false
    })
    .to_string();

    let runner = ScriptedRunner::new(vec![
        ScriptedRunner::ok(&bad_pq_json, ""),
        ScriptedRunner::ok(&bad_role_json, ""),
    ]);
    let client = StellarClient::with_runner(NetworkConfig::new(StellarNetwork::Testnet), runner)
        .expect("client");

    let err_len = client
        .query_policy(VALID_CONTRACT_ID, &sample_source())
        .expect_err("wrong pq_pubkey len must fail");
    assert!(
        matches!(err_len, StellarError::Json { .. }),
        "expected Json error for bad pq_pubkey len, got {err_len:?}"
    );

    let err_role = client
        .query_policy(VALID_CONTRACT_ID, &sample_source())
        .expect_err("invalid role code must fail");
    assert!(
        matches!(err_role, StellarError::UnexpectedOutput { .. }),
        "expected UnexpectedOutput for bad role, got {err_role:?}"
    );
}

#[test]
fn verifies_upload_and_deploy_cli_argument_construction() {
    let shared_runner = std::sync::Arc::new(ScriptedRunner::new(vec![
        ScriptedRunner::ok(&format!("{SAMPLE_WASM_HASH}\n"), ""),
        ScriptedRunner::ok(&format!("{VALID_CONTRACT_ID}\n"), ""),
    ]));

    let client = StellarClient::with_runner(
        NetworkConfig::new(StellarNetwork::Testnet),
        ArcRunner(std::sync::Arc::clone(&shared_runner)),
    )
    .expect("client");

    let _ = client
        .upload_wasm(Path::new("target/demo.wasm"), &sample_source(), Some(100))
        .expect("upload");
    let _ = client
        .deploy_contract(
            WasmSource::Path(Path::new("target/demo.wasm")),
            &sample_source(),
            &["--admin", "alice"],
            &DeployOptions::default(),
        )
        .expect("deploy");

    let specs = shared_runner.take_recorded();
    assert_eq!(specs.len(), 2, "expected 2 recorded commands");
    assert_eq!(specs[0].program, "stellar", "program must be stellar");
    assert_eq!(
        specs[0].args,
        vec![
            "contract",
            "upload",
            "--wasm",
            "target/demo.wasm",
            "--source-account",
            "chivyxgurad-testnet-deployer",
            "--optimize=false",
            "--rpc-url",
            "https://soroban-testnet.stellar.org/",
            "--network-passphrase",
            "Test SDF Network ; September 2015",
            "--no-cache",
            "--inclusion-fee",
            "100",
        ],
        "upload_wasm CLI flags mismatch"
    );
    assert_eq!(
        specs[1].args,
        vec![
            "contract",
            "deploy",
            "--wasm",
            "target/demo.wasm",
            "--source-account",
            "chivyxgurad-testnet-deployer",
            "--rpc-url",
            "https://soroban-testnet.stellar.org/",
            "--network-passphrase",
            "Test SDF Network ; September 2015",
            "--no-cache",
            "--",
            "--admin",
            "alice",
        ],
        "deploy_contract CLI flags mismatch"
    );
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one test asserts the complete two-step invoke command transcript"
)]
fn verifies_invoke_cli_argument_construction() {
    let manifest_bytes = sample_manifest().encode_bytes();
    let classical_sig = [0x01; ED25519_SIG_LEN];
    let pq_sig = [0x02; MLDSA65_SIG_LEN];
    let shared_runner = std::sync::Arc::new(ScriptedRunner::new(vec![
        ScriptedRunner::ok("null\n", "Min Resource Fee: 42000"),
        ScriptedRunner::ok("AAAAAQ==", ""),
        ScriptedRunner::ok("AAAAAg==", ""),
        ScriptedRunner::ok("AAAAAw==", ""),
        ScriptedRunner::ok(&format!("{SAMPLE_TX_HASH}\n"), ""),
        ScriptedRunner::ok("", ""),
        ScriptedRunner::rpc(r#"{"status":"SUCCESS","ledger":42}"#),
        ScriptedRunner::ok("[]", ""),
        ScriptedRunner::ok(&format!("{SAMPLE_WASM_HASH}\n"), ""),
    ]));

    let client = StellarClient::with_runner(
        NetworkConfig::new(StellarNetwork::Testnet),
        ArcRunner(std::sync::Arc::clone(&shared_runner)),
    )
    .expect("client");

    let _ = client
        .simulate_approve_and_execute(
            VALID_CONTRACT_ID,
            &sample_source(),
            &manifest_bytes,
            &classical_sig,
            &pq_sig,
            &InvokeOptions::default(),
        )
        .expect("simulate");
    let _ = client
        .submit_approve_and_execute(
            VALID_CONTRACT_ID,
            &sample_source(),
            &manifest_bytes,
            &classical_sig,
            &pq_sig,
            &InvokeOptions::default(),
        )
        .expect("submit");

    let specs = shared_runner.take_recorded();
    assert_eq!(specs.len(), 9, "expected 9 recorded commands");
    assert_eq!(
        specs[0].args[..14],
        [
            "contract",
            "invoke",
            "--contract-id",
            VALID_CONTRACT_ID,
            "--source-account",
            "chivyxgurad-testnet-deployer",
            "--send",
            "no",
            "--cost",
            "--rpc-url",
            "https://soroban-testnet.stellar.org/",
            "--network-passphrase",
            "Test SDF Network ; September 2015",
            "--no-cache",
        ],
        "simulate_approve_and_execute prefix flags mismatch"
    );
    assert_eq!(
        specs[0].args[14..18],
        [
            "--",
            "approve_and_execute",
            "--manifest",
            &hex::encode(manifest_bytes)
        ],
        "simulate_approve_and_execute manifest args mismatch"
    );
    assert_eq!(
        specs[1].args[..11],
        [
            "contract",
            "invoke",
            "--contract-id",
            VALID_CONTRACT_ID,
            "--source-account",
            "chivyxgurad-testnet-deployer",
            "--build-only",
            "--rpc-url",
            "https://soroban-testnet.stellar.org/",
            "--network-passphrase",
            "Test SDF Network ; September 2015",
        ],
        "submit build-only flags mismatch"
    );
    assert!(
        specs.iter().all(|cmd| !cmd
            .args
            .iter()
            .any(|s| s == "yes" && cmd.args.iter().any(|t| t == "--send"))),
        "two-step submission must not broadcast via contract invoke"
    );
    assert_eq!(
        specs[2].args[..5],
        [
            "tx",
            "simulate",
            "--source-account",
            "chivyxgurad-testnet-deployer",
            "--rpc-url"
        ]
    );
    assert_eq!(specs[2].stdin.as_deref(), Some("AAAAAQ=="));
    assert_eq!(
        specs[3].args[..5],
        [
            "tx",
            "sign",
            "--sign-with-key",
            "chivyxgurad-testnet-deployer",
            "--rpc-url"
        ]
    );
    assert_eq!(specs[3].stdin.as_deref(), Some("AAAAAg=="));
    assert_eq!(specs[4].args[..3], ["tx", "hash", "--rpc-url"]);
    assert_eq!(specs[4].stdin.as_deref(), Some("AAAAAw=="));
    assert_eq!(specs[5].args[..3], ["tx", "send", "--rpc-url"]);
    assert_eq!(specs[5].stdin.as_deref(), Some("AAAAAw=="));
}

#[test]
fn simulate_and_submit_upload_build_then_record_hash_before_broadcast() {
    let sim_json = serde_json::json!({
        "results": [{"xdr": "AAAAAQ=="}],
        "cost": {"cpuInsns": "1200", "memBytes": "3400"},
        "minResourceFee": "9200"
    })
    .to_string();
    let runner = std::sync::Arc::new(ScriptedRunner::new(vec![
        // simulate_upload: build envelope + RPC simulateTransaction
        ScriptedRunner::ok("AAAAAQ==", ""),
        ScriptedRunner::rpc(&sim_json),
        // submit_upload: build, tx simulate, tx sign, tx hash, tx send
        ScriptedRunner::ok("AAAAAQ==", ""),
        ScriptedRunner::ok("AAAAAg==", ""),
        ScriptedRunner::ok("AAAAAw==", ""),
        ScriptedRunner::ok(&format!("{SAMPLE_TX_HASH}\n"), ""),
        ScriptedRunner::exit(1, "", "❌ error: simulated failure after broadcast\n"),
    ]));
    let client = StellarClient::with_runner(
        NetworkConfig::new(StellarNetwork::Testnet),
        ArcRunner(std::sync::Arc::clone(&runner)),
    )
    .expect("client");

    let sim = client
        .simulate_upload(Path::new("candidate.wasm"), &sample_source())
        .expect("upload simulation succeeds");
    assert!(sim.is_success(), "simulation must succeed");
    assert_eq!(sim.min_fee_stroops, 9_200, "fee mismatch");

    let mut recorded = None;
    let hash = client
        .submit_upload(Path::new("candidate.wasm"), &sample_source(), |tx_hash| {
            recorded = Some(tx_hash.to_owned());
            Ok(())
        })
        .expect("hash is returned even when tx send exits nonzero");
    assert_eq!(hash, SAMPLE_TX_HASH, "submitted hash mismatch");
    assert_eq!(recorded.as_deref(), Some(SAMPLE_TX_HASH));

    let specs = runner.take_recorded();
    assert_eq!(specs.len(), 7, "expected 7 recorded commands");
    assert_eq!(
        specs[0].args[..7],
        [
            "contract",
            "upload",
            "--wasm",
            "candidate.wasm",
            "--source-account",
            "chivyxgurad-testnet-deployer",
            "--optimize=false",
        ],
        "upload build flags mismatch"
    );
    assert!(specs[0].args.iter().any(|a| a == "--build-only"));
    let request: serde_json::Value =
        serde_json::from_str(specs[1].stdin.as_deref().expect("RPC body")).expect("JSON");
    assert_eq!(request["method"], "simulateTransaction");
    assert_eq!(request["params"]["transaction"], "AAAAAQ==");
    assert_eq!(
        specs[4].args[..4],
        [
            "tx",
            "sign",
            "--sign-with-key",
            "chivyxgurad-testnet-deployer"
        ]
    );
    assert_eq!(specs[4].stdin.as_deref(), Some("AAAAAg=="));
    assert_eq!(specs[5].args[..3], ["tx", "hash", "--rpc-url"]);
    assert_eq!(specs[5].stdin.as_deref(), Some("AAAAAw=="));
    assert_eq!(specs[6].args[..3], ["tx", "send", "--rpc-url"]);
    assert_eq!(specs[6].stdin.as_deref(), Some("AAAAAw=="));
}

#[test]
fn record_failure_prevents_broadcast_for_upload_and_invoke() {
    let manifest_bytes = sample_manifest().encode_bytes();
    let classical_sig = [0xAA; ED25519_SIG_LEN];
    let pq_sig = [0xBB; MLDSA65_SIG_LEN];
    let runner = std::sync::Arc::new(ScriptedRunner::new(vec![
        // invoke: build, tx simulate, tx sign, tx hash
        ScriptedRunner::ok("AAAAAQ==", ""),
        ScriptedRunner::ok("AAAAAg==", ""),
        ScriptedRunner::ok("AAAAAw==", ""),
        ScriptedRunner::ok(&format!("{SAMPLE_TX_HASH}\n"), ""),
        // upload: build, tx simulate, tx sign, tx hash
        ScriptedRunner::ok("AAAAAQ==", ""),
        ScriptedRunner::ok("AAAAAg==", ""),
        ScriptedRunner::ok("AAAAAw==", ""),
        ScriptedRunner::ok(&format!("{SAMPLE_TX_HASH}\n"), ""),
    ]));
    let client = StellarClient::with_runner(
        NetworkConfig::new(StellarNetwork::Testnet),
        ArcRunner(std::sync::Arc::clone(&runner)),
    )
    .expect("client");

    let invoke_err = client
        .submit_recording_hash(
            VALID_CONTRACT_ID,
            &sample_source(),
            &manifest_bytes,
            &classical_sig,
            &pq_sig,
            &InvokeOptions::default(),
            |_| {
                Err(StellarError::InvalidInput(
                    "journal write failed".to_owned(),
                ))
            },
        )
        .expect_err("journal failure must stop submission");
    assert!(matches!(invoke_err, StellarError::InvalidInput(_)));

    let upload_err = client
        .submit_upload(Path::new("candidate.wasm"), &sample_source(), |_| {
            Err(StellarError::InvalidInput(
                "journal write failed".to_owned(),
            ))
        })
        .expect_err("journal failure must stop upload submission");
    assert!(matches!(upload_err, StellarError::InvalidInput(_)));

    let specs = runner.take_recorded();
    assert_eq!(
        specs.len(),
        8,
        "no tx send command may run after record failure"
    );
    assert!(
        specs
            .iter()
            .all(|spec| !(spec.args.first().map(String::as_str) == Some("tx")
                && spec.args.get(1).map(String::as_str) == Some("send"))),
        "broadcast ran despite journal failure"
    );
}

#[test]
fn fetch_wasm_requests_hash_to_new_file_and_rejects_existing_destination() {
    let runner = std::sync::Arc::new(ScriptedRunner::new(vec![
        ScriptedRunner::ok("", ""),
        ScriptedRunner::exit(1, "", "❌ error: missing wasm\n"),
    ]));
    let client = StellarClient::with_runner(
        NetworkConfig::new(StellarNetwork::Testnet),
        ArcRunner(std::sync::Arc::clone(&runner)),
    )
    .expect("client");
    let destination = Path::new("/nonexistent/chivyxgurad-fetch-test.wasm");
    client
        .fetch_wasm(Digest32([0xAB; 32]), destination)
        .expect("fetch succeeds");
    assert!(
        client
            .fetch_wasm(Digest32([0xAB; 32]), Path::new("Cargo.toml"))
            .is_err(),
        "existing destination must fail closed"
    );
    let failed = client
        .fetch_wasm(Digest32([0xAB; 32]), destination)
        .expect_err("CLI failure must fail closed");
    assert!(matches!(failed, StellarError::CliFailed { .. }));

    let specs = runner.take_recorded();
    assert_eq!(specs.len(), 2, "existing destination must not run the CLI");
    let hash_hex = "ab".repeat(32);
    assert_eq!(
        specs[0].args[..8],
        [
            "contract",
            "fetch",
            "--wasm-hash",
            &hash_hex,
            "--out-file",
            "/nonexistent/chivyxgurad-fetch-test.wasm",
            "--rpc-url",
            "https://soroban-testnet.stellar.org/",
        ],
        "fetch CLI flags mismatch"
    );
}

#[test]
fn verifies_query_and_fetch_cli_argument_construction() {
    let pq_hex = hex::encode(vec![0x7E; MLDSA65_PUBKEY_LEN]);
    let policy_json = serde_json::json!({
        "gate_contract_id": "11".repeat(32),
        "target_contract_id": "22".repeat(32),
        "classical_pubkey": "33".repeat(32),
        "classical_key_id": "44".repeat(32),
        "classical_role": 1,
        "pq_pubkey": pq_hex,
        "pq_key_id": "55".repeat(32),
        "pq_role": 2,
        "policy_epoch": 1,
        "last_release_seq": 0,
        "current_wasm_hash": SAMPLE_WASM_HASH,
        "current_version": 1,
        "frozen": false
    })
    .to_string();

    let shared_runner = std::sync::Arc::new(ScriptedRunner::new(vec![
        ScriptedRunner::rpc(r#"{"status":"FAILED","ledger":43}"#),
        ScriptedRunner::ok("[]", ""),
        ScriptedRunner::ok(&format!("{SAMPLE_WASM_HASH}\n"), ""),
        ScriptedRunner::ok(&policy_json, ""),
        ScriptedRunner::ok("null\n", ""),
    ]));

    let client = StellarClient::with_runner(
        NetworkConfig::new(StellarNetwork::Testnet),
        ArcRunner(std::sync::Arc::clone(&shared_runner)),
    )
    .expect("client");

    let _ = client
        .fetch_tx_outcome(SAMPLE_TX_HASH, None)
        .expect("fetch_tx_outcome");
    let _ = client
        .fetch_contract_wasm_hash(VALID_CONTRACT_ID)
        .expect("fetch_contract_wasm_hash");
    let _ = client
        .query_policy(VALID_CONTRACT_ID, &sample_source())
        .expect("query_policy");
    let _ = client
        .query_release_receipt(VALID_CONTRACT_ID, &sample_source(), 7)
        .expect("query_release_receipt");

    let specs = shared_runner.take_recorded();
    assert_eq!(specs.len(), 5, "expected 5 recorded commands");
    assert_eq!(specs[0].program, "curl");
    assert_eq!(
        specs[0].args.last().map(String::as_str),
        Some("https://soroban-testnet.stellar.org/")
    );
    let request: serde_json::Value =
        serde_json::from_str(specs[0].stdin.as_deref().expect("RPC body")).expect("JSON");
    assert_eq!(request["method"], "getTransaction");
    assert_eq!(request["params"]["hash"], SAMPLE_TX_HASH);
    assert_eq!(
        specs[1].args[..7],
        [
            "tx",
            "fetch",
            "events",
            "--hash",
            SAMPLE_TX_HASH,
            "--output",
            "json",
        ],
        "fetch_tx_outcome events CLI flags mismatch"
    );
    assert_eq!(
        specs[2].args[..5],
        [
            "contract",
            "info",
            "hash",
            "--contract-id",
            VALID_CONTRACT_ID
        ],
        "fetch_contract_wasm_hash CLI flags mismatch"
    );
    assert_eq!(
        specs[3].args[13..],
        ["--", "policy"],
        "query_policy invocation suffix mismatch"
    );
    assert_eq!(
        specs[4].args[13..],
        ["--", "release_receipt", "--release-seq", "7"],
        "query_release_receipt invocation suffix mismatch"
    );
}

#[test]
fn process_command_runner_enforces_timeout_and_reads_output() {
    let runner = ProcessCommandRunner::with_timeout(Duration::from_millis(80));
    let timeout_err = runner
        .run(&CommandSpec::new(
            "sh",
            vec!["-c".to_owned(), "sleep 2".to_owned()],
        ))
        .expect_err("sleeping process must time out");
    assert!(
        matches!(timeout_err, StellarError::CommandTimeout { .. }),
        "expected CommandTimeout, got {timeout_err:?}"
    );

    let ok_runner = ProcessCommandRunner::with_timeout(Duration::from_secs(2));
    let out = ok_runner
        .run(&CommandSpec::new("cat", Vec::new()).with_stdin("hello-xdr"))
        .expect("cat echoes stdin");
    assert_eq!(out.status_code, Some(0), "cat status code");
    assert_eq!(out.stdout, "hello-xdr", "cat stdout");
}
