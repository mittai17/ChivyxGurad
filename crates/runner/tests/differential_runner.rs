//! Integration tests exercising `chivyxgurad-runner` against real compiled Soroban WASMs.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;

use chivyxgurad_crypto::{Ed25519SigningKey, MlDsa65SigningKey, sha256};
use chivyxgurad_evidence::{EvidenceError, MAX_WASM_BYTES, ScenarioStatus};
use chivyxgurad_protocol::{
    ContractId32, Digest32, EvidenceVerdict, NetworkId32, OperationKind, ReleaseManifestV1,
    SignerRole,
};
use chivyxgurad_runner::{
    ProtocolAlignment, RunnerConfig, RunnerError, ScenarioSpec, SuiteSpec, compare_wasms,
    inspect_wasm, read_wasm_bounded, run_differential_suite, run_differential_suite_bytes,
};
use proptest::prelude::*;
use soroban_sdk::{
    Address, Bytes, BytesN, Env, Executable, IntoVal, Map, Symbol, TryFromVal, Val,
    testutils::{Address as _, EnvTestConfig, Ledger as _, MockAuth, MockAuthInvoke},
    xdr::{ContractId, Hash, Limits, ReadXdr, ScAddress, ScVal, ToXdr},
};

struct CompiledDemoWasms {
    v1: PathBuf,
    buggy_v2: PathBuf,
    corrected_v2: PathBuf,
    corrected_v3: PathBuf,
}

fn compiled_demo_wasms() -> &'static CompiledDemoWasms {
    static WASMS: OnceLock<CompiledDemoWasms> = OnceLock::new();
    WASMS.get_or_init(|| {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir
            .join("../..")
            .canonicalize()
            .expect("canonicalize workspace root");
        let tmp_root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("demo-target-wasms");

        let buggy_dir = tmp_root.join("buggy-v2");
        let corrected_dir = tmp_root.join("corrected-v2");
        let v1_dir = tmp_root.join("v1");

        // Build buggy-v2 and corrected-v2 first, then default V1 last so target/wasm32v1-none/release/
        // remains at the default V1 artifact.
        let buggy_v2 = build_demo_wasm(&workspace_root, &buggy_dir, Some("buggy-v2"));
        let corrected_v2 = build_demo_wasm(&workspace_root, &corrected_dir, Some("corrected-v2"));
        let corrected_v3 = build_demo_wasm(
            &workspace_root,
            &tmp_root.join("corrected-v3"),
            Some("corrected-v3"),
        );
        let v1 = build_demo_wasm(&workspace_root, &v1_dir, None);

        CompiledDemoWasms {
            v1,
            buggy_v2,
            corrected_v2,
            corrected_v3,
        }
    })
}

fn fixture_contract_id(env: &Env, address: &Address) -> ContractId32 {
    let bytes = address.to_xdr(env);
    let mut raw = vec![0; usize::try_from(bytes.len()).expect("address length fits")];
    bytes.copy_into_slice(&mut raw);
    let ScVal::Address(ScAddress::Contract(ContractId(Hash(id)))) =
        ScVal::from_xdr(&raw, Limits::len(raw.len())).expect("decode registered fixture address")
    else {
        panic!("registered fixture must have a contract address");
    };
    ContractId32(id)
}

fn increment_as_caller(env: &Env, target: &Address, caller: &Address) -> u64 {
    env.mock_auths(&[MockAuth {
        address: caller,
        invoke: &MockAuthInvoke {
            contract: target,
            fn_name: "increment",
            args: (caller.clone(),).into_val(env),
            sub_invokes: &[],
        },
    }]);
    let result = env.invoke_contract(
        target,
        &Symbol::new(env, "increment"),
        (caller.clone(),).into_val(env),
    );
    env.set_auths(&[]);
    result
}

fn approve_fixture_upgrade(
    env: &Env,
    target: &Address,
    manifest: &ReleaseManifestV1,
    ed: &Ed25519SigningKey,
    pq: &MlDsa65SigningKey,
) -> Digest32 {
    let bytes = manifest.encode_bytes();
    let raw = Bytes::from_slice(env, &bytes);
    let classical = BytesN::from_array(env, &ed.sign(&bytes));
    let valid_pq = pq.sign(&bytes).expect("real PQ signature");
    let mut invalid_pq = valid_pq;
    invalid_pq[0] ^= 1;
    let entry = Symbol::new(env, "approve_and_execute");
    let invalid = (
        raw.clone(),
        classical.clone(),
        BytesN::from_array(env, &invalid_pq),
    )
        .into_val(env);
    assert!(
        env.try_invoke_contract::<(), soroban_sdk::Error>(target, &entry, invalid)
            .is_err(),
        "release {} accepted a corrupted PQ signature",
        manifest.release_seq,
    );
    assert_eq!(
        target.executable(),
        Some(Executable::Wasm(BytesN::from_array(
            env,
            &manifest.expected_prev_wasm_hash.0
        ))),
        "failed approval changed the executable",
    );
    assert_eq!(
        receipt(env, target, manifest.release_seq),
        None,
        "failed approval recorded a receipt"
    );
    let valid = (raw, classical, BytesN::from_array(env, &valid_pq)).into_val(env);
    env.invoke_contract::<()>(target, &entry, valid);
    sha256(&bytes)
}

#[test]
fn same_contract_preserves_state_and_guard_across_two_hybrid_signed_upgrades() {
    let wasms = compiled_demo_wasms();
    let baseline = read_wasm_bounded(&wasms.v1).expect("read baseline");
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.ledger().set_sequence_number(100);
    let target = env.register(baseline.as_slice(), ());
    let id = fixture_contract_id(&env, &target);
    let ed = Ed25519SigningKey::from_seed_bytes([0x81; 32]);
    let pq = MlDsa65SigningKey::from_seed_bytes([0x97; 32]);
    let mut previous = sha256(&baseline);
    env.invoke_contract::<()>(
        &target,
        &Symbol::new(&env, "initialize"),
        (
            BytesN::from_array(&env, &ed.verifying_key_bytes()),
            BytesN::from_array(&env, &pq.verifying_key_bytes()),
            BytesN::from_array(&env, &previous.0),
            1_u32,
        )
            .into_val(&env),
    );
    let caller = Address::generate(&env);
    assert_eq!(increment_as_caller(&env, &target, &caller), 1);
    let mut receipts = Vec::new();
    for (seq, version, path) in [
        (1_u64, 2_u32, &wasms.corrected_v2),
        (2, 3, &wasms.corrected_v3),
    ] {
        let candidate = read_wasm_bounded(path).expect("read candidate");
        let next = sha256(&candidate);
        let installed = env
            .deployer()
            .upload_contract_wasm(Bytes::from_slice(&env, &candidate));
        assert_eq!(installed.to_array(), next.0);
        let manifest = ReleaseManifestV1 {
            operation: OperationKind::ContractUpgrade,
            network_id: NetworkId32(env.ledger().network_id().to_array()),
            gate_contract_id: id,
            target_contract_id: id,
            expected_prev_wasm_hash: previous,
            new_wasm_hash: next,
            target_version: version,
            report_hash: sha256(b"local repeated-upgrade test fixture"),
            build_commitment: Digest32::zero(),
            verdict: EvidenceVerdict::Passed,
            policy_epoch: 1,
            release_seq: seq,
            expires_at_ledger: 500,
            classical_key_id: ed.key_id(),
            pq_key_id: pq.key_id(),
            classical_role: SignerRole::Maintainer,
            pq_role: SignerRole::SecurityReviewer,
        };
        let expected_digest = approve_fixture_upgrade(&env, &target, &manifest, &ed, &pq);
        assert_eq!(target.executable(), Some(Executable::Wasm(installed)));
        let no_args = soroban_sdk::Vec::new(&env);
        let actual_version: u32 =
            env.invoke_contract(&target, &Symbol::new(&env, "version"), no_args.clone());
        let actual_counter: u64 =
            env.invoke_contract(&target, &Symbol::new(&env, "counter"), no_args);
        assert_eq!(actual_version, version);
        assert_eq!(actual_counter, seq);
        let record = receipt(&env, &target, seq).expect("authorized release recorded");
        let digest: BytesN<32> = BytesN::try_from_val(
            &env,
            &record
                .get(Symbol::new(&env, "manifest_digest"))
                .expect("digest"),
        )
        .expect("receipt digest bytes");
        assert_eq!(digest.to_array(), expected_digest.0);
        receipts.push((seq, record));
        assert_eq!(increment_as_caller(&env, &target, &caller), seq + 1);
        previous = next;
    }
    for (seq, expected) in receipts {
        assert_eq!(
            receipt(&env, &target, seq),
            Some(expected),
            "earlier receipt changed"
        );
    }
    assert!(
        env.try_invoke_contract::<u64, soroban_sdk::Error>(
            &target,
            &Symbol::new(&env, "increment"),
            (caller,).into_val(&env),
        )
        .is_err(),
        "latest fixture lost counter authorization"
    );
}

fn receipt(env: &Env, target: &Address, seq: u64) -> Option<Map<Symbol, Val>> {
    env.invoke_contract(
        target,
        &Symbol::new(env, "release_receipt"),
        (seq,).into_val(env),
    )
}

fn build_demo_wasm(workspace_root: &Path, out_dir: &Path, feature: Option<&str>) -> PathBuf {
    fs::create_dir_all(out_dir).expect("create temp wasm out dir");
    let mut cmd = Command::new("stellar");
    cmd.current_dir(workspace_root).args([
        "contract",
        "build",
        "--package",
        "chivyxgurad-demo-target",
        "--locked",
        "--out-dir",
    ]);
    cmd.arg(out_dir);
    if let Some(feat) = feature {
        cmd.args(["--features", feat]);
    }
    let output = cmd.output().expect("execute stellar contract build");
    assert!(
        output.status.success(),
        "stellar contract build failed (feature={feature:?}):\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let wasm_path = out_dir.join("chivyxgurad_demo_target.wasm");
    assert!(
        wasm_path.is_file(),
        "expected compiled WASM at {}",
        wasm_path.display()
    );
    wasm_path
}

#[test]
fn wasm_inspection_and_comparison_extract_protocol_30_metadata_and_spec() {
    let wasms = compiled_demo_wasms();
    let v1_bytes = read_wasm_bounded(&wasms.v1).expect("read v1 wasm");
    let buggy_bytes = read_wasm_bounded(&wasms.buggy_v2).expect("read buggy-v2 wasm");
    let corrected_bytes = read_wasm_bounded(&wasms.corrected_v2).expect("read corrected-v2 wasm");

    let v1_summary = inspect_wasm(&v1_bytes).expect("inspect v1");
    assert_eq!(v1_summary.size_bytes, v1_bytes.len());
    assert_eq!(v1_summary.sha256, sha256(&v1_bytes));
    assert_eq!(v1_summary.wasm_version, 1);
    assert_eq!(v1_summary.protocol_version, Some(30));

    for expected_fn in [
        "initialize",
        "increment",
        "version",
        "counter",
        "policy",
        "release_receipt",
        "approve_and_execute",
    ] {
        assert!(
            v1_summary.exports.contains_key(expected_fn),
            "missing export {expected_fn}"
        );
        assert!(
            v1_summary.spec_functions.contains_key(expected_fn),
            "missing contractspecv0 entry for {expected_fn}"
        );
    }

    let buggy_cmp = compare_wasms(&v1_bytes, &buggy_bytes).expect("compare v1 vs buggy-v2");
    assert_eq!(buggy_cmp.protocol_alignment, ProtocolAlignment::Matched(30));
    assert_eq!(buggy_cmp.removed_exports, Vec::<String>::new());
    assert_eq!(buggy_cmp.changed_spec_functions, Vec::<String>::new());
    assert_ne!(buggy_cmp.baseline.sha256, buggy_cmp.candidate.sha256);

    let corrected_cmp =
        compare_wasms(&v1_bytes, &corrected_bytes).expect("compare v1 vs corrected-v2");
    assert_eq!(
        corrected_cmp.protocol_alignment,
        ProtocolAlignment::Matched(30)
    );
    assert_eq!(corrected_cmp.removed_spec_functions, Vec::<String>::new());
    assert_eq!(corrected_cmp.changed_spec_functions, Vec::<String>::new());
}

#[test]
fn differential_suite_detects_buggy_v2_regression_and_fails_closed() {
    let wasms = compiled_demo_wasms();
    let config = RunnerConfig::new(&wasms.v1, &wasms.buggy_v2).with_labels("v1", "buggy-v2");

    let report = run_differential_suite(&config).expect("run buggy-v2 suite");
    assert_eq!(report.verdict, EvidenceVerdict::Failed);
    assert_eq!(report.baseline_label, "v1");
    assert_eq!(report.candidate_label, "buggy-v2");

    let v1_bytes = fs::read(&wasms.v1).expect("read v1 bytes");
    let buggy_bytes = fs::read(&wasms.buggy_v2).expect("read buggy bytes");
    assert_eq!(report.baseline_wasm_hash, sha256(&v1_bytes).0);
    assert_eq!(report.candidate_wasm_hash, sha256(&buggy_bytes).0);

    let auth_scenario = report
        .scenarios
        .iter()
        .find(|s| s.id == "increment_requires_caller_auth")
        .expect("auth scenario present");
    assert_eq!(
        auth_scenario.status,
        ScenarioStatus::Fail,
        "buggy-v2 must fail increment_requires_caller_auth: {auth_scenario:?}"
    );

    let delta_scenario = report
        .scenarios
        .iter()
        .find(|s| s.id == "increment_delta_invariant")
        .expect("delta scenario present");
    assert_eq!(
        delta_scenario.status,
        ScenarioStatus::Fail,
        "buggy-v2 must fail increment_delta_invariant: {delta_scenario:?}"
    );

    let upgrade_scenario = report
        .scenarios
        .iter()
        .find(|s| s.id == "upgrade_v1_to_candidate_preserves_state")
        .expect("upgrade scenario present");
    assert_eq!(
        upgrade_scenario.status,
        ScenarioStatus::Fail,
        "post-upgrade buggy-v2 increment must fail invariant: {upgrade_scenario:?}"
    );

    let negative_auth = report
        .scenarios
        .iter()
        .find(|s| s.id == "negative_upgrade_auth_rejected")
        .expect("negative upgrade scenario present");
    assert_eq!(negative_auth.status, ScenarioStatus::Pass);
}

#[test]
fn differential_suite_passes_corrected_v2_preserves_state_and_is_deterministic() {
    let wasms = compiled_demo_wasms();
    let config =
        RunnerConfig::new(&wasms.v1, &wasms.corrected_v2).with_labels("v1", "corrected-v2");

    let report_a = run_differential_suite(&config).expect("run corrected-v2 suite (run 1)");
    let report_b = run_differential_suite(&config).expect("run corrected-v2 suite (run 2)");

    assert_eq!(report_a.verdict, EvidenceVerdict::Passed);
    assert_eq!(report_a.scenarios.len(), 9);
    for scenario in &report_a.scenarios {
        assert_eq!(
            scenario.status,
            ScenarioStatus::Pass,
            "scenario {} failed: {:?}",
            scenario.id,
            scenario.detail
        );
    }

    assert_eq!(report_a, report_b);
    let json_a = report_a.to_canonical_json().expect("canonical json A");
    let json_b = report_b.to_canonical_json().expect("canonical json B");
    assert_eq!(json_a, json_b);

    let hash_a = report_a.compute_report_hash().expect("report_hash A");
    let hash_b = report_b.compute_report_hash().expect("report_hash B");
    assert_eq!(hash_a, hash_b);
    assert_eq!(hash_a, sha256(&json_a));
    assert_eq!(report_a.suite_hash, config.suite.compute_suite_hash().0);

    // Identical V1 -> V1 upgrade must fail monotonic version transition.
    let same_config = RunnerConfig::new(&wasms.v1, &wasms.v1).with_labels("v1", "v1");
    let same_report = run_differential_suite(&same_config).expect("run identical v1 suite");
    assert_eq!(same_report.verdict, EvidenceVerdict::Failed);
}

fn policy_storage_corpus() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../../fixtures/regression/policy-storage.json"
    ))
    .expect("valid policy-storage corpus")
}

#[test]
fn policy_storage_layouts_match_checked_in_corpus() {
    let wasm = read_wasm_bounded(&compiled_demo_wasms().v1).expect("read fixture");
    let ed = Ed25519SigningKey::from_seed_bytes([0x81; 32]);
    let pq = MlDsa65SigningKey::from_seed_bytes([0x97; 32]);
    let corpus = policy_storage_corpus();
    for case in corpus["layouts"].as_array().expect("storage layout cases") {
        let name = case["name"].as_str().expect("case name");
        let env = Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        });
        let target = env.register(wasm.as_slice(), ());
        let args = (
            BytesN::from_array(&env, &ed.verifying_key_bytes()),
            BytesN::from_array(&env, &pq.verifying_key_bytes()),
            BytesN::from_array(&env, &sha256(&wasm).0),
            1_u32,
        )
            .into_val(&env);
        env.invoke_contract::<()>(&target, &Symbol::new(&env, "initialize"), args);
        let policy = Symbol::new(&env, "policy");
        let no_args = soroban_sdk::Vec::new(&env);
        let current: Map<Symbol, Val> = env.invoke_contract(&target, &policy, no_args.clone());
        let storage_key = soroban_sdk::vec![&env, Symbol::new(&env, "Policy")];
        let mut fixture = current.clone();
        for field in case["omit"].as_array().expect("field list") {
            let field = Symbol::new(&env, field.as_str().expect("field name"));
            assert_eq!(
                fixture.remove(field),
                Some(()),
                "{name}: field should exist"
            );
        }
        env.as_contract(&target, || {
            env.storage().instance().set(&storage_key, &fixture);
        });

        let result = env
            .try_invoke_contract::<Map<Symbol, Val>, soroban_sdk::Error>(&target, &policy, no_args);
        if case["accepted"].as_bool().expect("expected outcome") {
            assert_eq!(
                result.expect("accepted layout").expect("decoded policy"),
                current,
                "{name}"
            );
        } else {
            assert!(result.is_err(), "{name}: partial storage must not decode");
        }
        let after: Option<Map<Symbol, Val>> =
            env.as_contract(&target, || env.storage().instance().get(&storage_key));
        assert_eq!(
            after,
            Some(fixture),
            "{name}: read-only policy lookup changed storage"
        );
    }
}

#[test]
fn migration_corpus_covers_counter_boundaries() {
    let wasms = compiled_demo_wasms();
    let mut suite = SuiteSpec::default_demo_target();
    let counts: Vec<u8> =
        serde_json::from_value(policy_storage_corpus()["migration_counter_values"].clone())
            .expect("counter fixtures");
    suite.scenarios = counts
        .into_iter()
        .map(ScenarioSpec::storage_state_upgrade)
        .collect();
    let config = RunnerConfig::new(&wasms.v1, &wasms.corrected_v2).with_suite(suite);
    let report = run_differential_suite(&config).expect("run counter migration corpus");
    assert_eq!(
        report.verdict,
        EvidenceVerdict::Passed,
        "{:?}",
        report.scenarios
    );
    assert_eq!(report.scenarios.len(), 2);
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 12,
        rng_seed: proptest::test_runner::RngSeed::Fixed(30),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn generated_storage_state_survives_real_upgrade(
        increments in 0..=chivyxgurad_runner::spec::MAX_FIXTURE_INCREMENTS,
    ) {
        let wasms = compiled_demo_wasms();
        let mut suite = SuiteSpec::default_demo_target();
        suite.scenarios = vec![ScenarioSpec::storage_state_upgrade(increments)];
        let config = RunnerConfig::new(&wasms.v1, &wasms.corrected_v2).with_suite(suite);
        let report = run_differential_suite(&config).expect("execute generated storage fixture");
        prop_assert_eq!(report.verdict, EvidenceVerdict::Passed, "{:?}", report.scenarios);
    }
}

#[test]
fn runner_rejects_invalid_oversized_and_missing_inputs_fail_closed() {
    let wasms = compiled_demo_wasms();
    let v1_bytes = read_wasm_bounded(&wasms.v1).expect("read v1 wasm");

    assert!(matches!(
        inspect_wasm(&[]),
        Err(RunnerError::InvalidWasm { .. })
    ));
    assert!(matches!(
        inspect_wasm(b"not-a-wasm-binary"),
        Err(RunnerError::InvalidWasm { .. })
    ));

    let oversized = vec![0_u8; MAX_WASM_BYTES + 1];
    assert!(matches!(
        inspect_wasm(&oversized),
        Err(RunnerError::WasmTooLarge { .. })
    ));

    let missing_path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("does-not-exist.wasm");
    assert!(matches!(
        read_wasm_bounded(&missing_path),
        Err(RunnerError::MissingArtifact { .. })
    ));

    // Oversized file on disk is rejected by bounded read.
    let big_file = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("oversized-test.wasm");
    fs::write(&big_file, &oversized).expect("write oversized wasm");
    assert!(matches!(
        read_wasm_bounded(&big_file),
        Err(RunnerError::WasmTooLarge {
            max_bytes: MAX_WASM_BYTES,
            ..
        })
    ));
    let _ = fs::remove_file(&big_file);

    // Symlinks are rejected by bounded file read.
    #[cfg(unix)]
    {
        let link_path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("symlink-test.wasm");
        let _ = fs::remove_file(&link_path);
        std::os::unix::fs::symlink(&wasms.v1, &link_path).expect("create symlink");
        assert!(matches!(
            read_wasm_bounded(&link_path),
            Err(RunnerError::Evidence(
                EvidenceError::InsecureFileType { .. }
            ))
        ));
        let _ = fs::remove_file(&link_path);
    }

    // Empty suite / empty config fields fail closed.
    let mut empty_suite = SuiteSpec::default_demo_target();
    empty_suite.scenarios.clear();
    let cfg = RunnerConfig::new(&wasms.v1, &wasms.corrected_v2).with_suite(empty_suite);
    assert!(matches!(
        run_differential_suite_bytes(&cfg, &v1_bytes, &v1_bytes),
        Err(RunnerError::InvalidInput(_))
    ));

    let bad_label_cfg = RunnerConfig::new(&wasms.v1, &wasms.corrected_v2).with_labels(" ", "v2");
    assert!(matches!(
        run_differential_suite_bytes(&bad_label_cfg, &v1_bytes, &v1_bytes),
        Err(RunnerError::InvalidInput(_))
    ));

    // Minimal valid Protocol 30 WASM lacking demo-target exports must never report Passed.
    let minimal_p30_wasm: [u8; 40] = [
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x1e, 0x11, b'c', b'o', b'n', b't',
        b'r', b'a', b'c', b't', b'e', b'n', b'v', b'm', b'e', b't', b'a', b'v', b'0', 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x1e, 0x00, 0x00, 0x00, 0x00,
    ];
    let valid_cfg = RunnerConfig::new(&wasms.v1, &wasms.corrected_v2);
    let incomplete_report = run_differential_suite_bytes(&valid_cfg, &v1_bytes, &minimal_p30_wasm)
        .expect("minimal wasm executes without panic and reports non-pass verdict");
    assert_ne!(incomplete_report.verdict, EvidenceVerdict::Passed);
    assert_ne!(
        incomplete_report.verdict,
        EvidenceVerdict::PassedWithWarnings
    );
}
