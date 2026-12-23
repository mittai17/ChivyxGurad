//! Integration tests for independent release packet and receipt verification.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use chivyxgurad_crypto::{Ed25519SigningKey, MlDsa65SigningKey, compute_network_id, sha256};
use chivyxgurad_evidence::metadata::METADATA_SCHEMA_VERSION;
use chivyxgurad_evidence::metadata::{PolicyAuthorization, ReplacementKeys, ReviewerApproval};
use chivyxgurad_evidence::packet::{
    FILE_BUILD_INFO, FILE_CANDIDATE_WASM, FILE_CLASSICAL_SIG, FILE_MANIFEST_BIN,
    FILE_POLICY_PUBLIC, FILE_PQ_SIG, FILE_RECEIPT, FILE_REPORT_JSON,
};
use chivyxgurad_evidence::report::DIFF_REPORT_SCHEMA_VERSION;
use chivyxgurad_evidence::{
    BuildInfo, DiffReport, EvidenceError, PolicyPublic, ReceiptRecord, ReleasePacket,
    ReleaseStatus, ScenarioResult, ScenarioStatus,
};
use chivyxgurad_protocol::{
    ContractId32, Digest32, ED25519_PUBKEY_LEN, ED25519_SIG_LEN, EvidenceVerdict,
    MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, OperationKind, RELEASE_MANIFEST_V1_LEN, ReleaseManifestV1,
    SignerRole,
};
use chivyxgurad_stellar::{TxFinalStatus, TxOutcome};
use chivyxgurad_verifier::{
    CheckStatus, VerifierError, verify_packet_offline, verify_packet_with_policy_and_receipt,
    verify_packet_with_receipt,
};

struct TempPacketDir {
    path: PathBuf,
}

impl TempPacketDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after UNIX_EPOCH")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "chivyxgurad-verifier-test-{}-{}-{label}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&path).expect("create temp packet dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempPacketDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/test-vectors")
}

struct SyntheticFixture {
    ed_sk: Ed25519SigningKey,
    pq_sk: MlDsa65SigningKey,
    packet: ReleasePacket,
    wasm_hash: Digest32,
}

fn build_sample_report(
    prev_wasm: Digest32,
    wasm_hash: Digest32,
    verdict: EvidenceVerdict,
) -> (DiffReport, Vec<u8>) {
    let scenario_status = if verdict == EvidenceVerdict::Passed {
        ScenarioStatus::Pass
    } else {
        ScenarioStatus::Fail
    };

    let mut environment = BTreeMap::new();
    environment.insert("rustc".to_owned(), "1.99.1".to_owned());
    environment.insert("target".to_owned(), "wasm32v1-none".to_owned());

    let report = DiffReport {
        schema_version: DIFF_REPORT_SCHEMA_VERSION,
        runner_version: "0.1.0".to_owned(),
        suite_name: "demo-target-suite".to_owned(),
        suite_hash: sha256(b"suite-v1").0,
        baseline_wasm_hash: prev_wasm.0,
        candidate_wasm_hash: wasm_hash.0,
        baseline_label: "v1".to_owned(),
        candidate_label: "corrected-v2".to_owned(),
        verdict,
        scenarios: vec![ScenarioResult {
            id: "auth_required".to_owned(),
            description: "increment rejects unauthorized callers".to_owned(),
            expected: "AuthError".to_owned(),
            actual_baseline: "AuthError".to_owned(),
            actual_candidate: if verdict == EvidenceVerdict::Passed {
                "AuthError".to_owned()
            } else {
                "Ok(2)".to_owned()
            },
            status: scenario_status,
            detail: None,
        }],
        skipped_checks: Vec::new(),
        environment,
        generated_at_utc: "2026-12-22T00:00:00Z".to_owned(),
    };
    let report_bytes = report.to_canonical_json().expect("canonical report json");
    (report, report_bytes)
}

fn build_synthetic_fixture(label: &str, verdict: EvidenceVerdict) -> SyntheticFixture {
    let ed_sk = Ed25519SigningKey::from_seed_bytes(sha256(format!("{label}-ed").as_bytes()).0);
    let pq_sk = MlDsa65SigningKey::from_seed_bytes(sha256(format!("{label}-pq").as_bytes()).0);

    let wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x02];
    let wasm_hash = sha256(&wasm);
    let prev_wasm = sha256(b"v1-baseline-wasm");
    let (report, report_bytes) = build_sample_report(prev_wasm, wasm_hash, verdict);
    let report_hash = sha256(&report_bytes);

    let build_info = BuildInfo {
        schema_version: METADATA_SCHEMA_VERSION,
        git_commit: "0123456789abcdef".to_owned(),
        rustc_version: "1.99.1".to_owned(),
        stellar_cli_version: Some("30.1.0".to_owned()),
        cargo_lock_digest: sha256(b"cargo-lock").0,
        artifact_sha256: wasm_hash.0,
        target_triple: "wasm32v1-none".to_owned(),
        profile: "release".to_owned(),
    };
    let build_commitment = build_info.compute_commitment().expect("build commitment");

    let passphrase = "Test SDF Network ; September 2015";
    let network_id = compute_network_id(passphrase);
    let gate_id = ContractId32(sha256(b"gate-contract").0);
    let target_id = ContractId32(sha256(b"target-contract").0);

    let manifest = ReleaseManifestV1 {
        operation: OperationKind::ContractUpgrade,
        network_id,
        gate_contract_id: gate_id,
        target_contract_id: target_id,
        expected_prev_wasm_hash: prev_wasm,
        new_wasm_hash: wasm_hash,
        target_version: 2,
        report_hash,
        build_commitment,
        verdict,
        policy_epoch: 1,
        release_seq: 1,
        expires_at_ledger: 500_000,
        classical_key_id: ed_sk.key_id(),
        pq_key_id: pq_sk.key_id(),
        classical_role: SignerRole::Maintainer,
        pq_role: SignerRole::SecurityReviewer,
    };

    let manifest_bytes = manifest.encode_bytes();
    let classical_sig = ed_sk.sign(&manifest_bytes);
    let pq_sig = pq_sk.sign(&manifest_bytes).expect("ml-dsa-65 sign");

    let policy_public = PolicyPublic {
        schema_version: METADATA_SCHEMA_VERSION,
        network_id: network_id.0,
        network_passphrase: Some(passphrase.to_owned()),
        gate_contract_id: gate_id.0,
        gate_contract_strkey: None,
        target_contract_id: target_id.0,
        target_contract_strkey: None,
        classical_pubkey: ed_sk.verifying_key_bytes(),
        classical_key_id: ed_sk.key_id().0,
        classical_role: SignerRole::Maintainer,
        pq_pubkey: pq_sk.verifying_key_bytes(),
        pq_key_id: pq_sk.key_id().0,
        pq_role: SignerRole::SecurityReviewer,
        policy_epoch: 1,
        last_release_seq: 0,
        current_wasm_hash: prev_wasm.0,
        current_version: 1,
        frozen: false,
        reviewer_pubkeys: Vec::new(),
        reviewer_threshold: 0,
    };

    let mut packet = ReleasePacket::from_manifest(manifest);
    packet.report_bytes = Some(report_bytes);
    packet.report = Some(report);
    packet.candidate_wasm = Some(wasm);
    packet.classical_signature = Some(classical_sig);
    packet.pq_signature = Some(pq_sig);
    packet.policy_public = Some(policy_public);
    packet.build_info = Some(build_info);

    SyntheticFixture {
        ed_sk,
        pq_sk,
        packet,
        wasm_hash,
    }
}

fn matching_tx_outcome(fixture: &SyntheticFixture) -> TxOutcome {
    let manifest = &fixture.packet.manifest;
    let digest = hex::encode(sha256(&fixture.packet.manifest_bytes).0);
    TxOutcome {
        tx_hash: "ab".repeat(32),
        ledger: Some(123_456),
        final_status: TxFinalStatus::Success,
        events: vec![
            serde_json::json!({
                "contract_id": stellar_strkey::Contract(manifest.target_contract_id.0).to_string().as_str(),
                "type":"contract",
                "body":{"v0":{
                    "topics":[{"symbol":"release_executed"},{"u64":manifest.release_seq}],
                    "data":{"map":[{"key":{"symbol":"manifest_digest"},"val":{"bytes":digest}}]}
                }}
            })
            .to_string(),
        ],
        observed_wasm_hash: Some(fixture.wasm_hash),
    }
}

#[test]
fn golden_test_vectors_verify_signatures_and_policy_but_stay_incomplete_without_wasm_and_report() {
    let vec_dir = vectors_dir();
    let manifest_bytes = fs::read(vec_dir.join("golden_manifest.bin")).expect("golden manifest");
    let ed_pk: [u8; ED25519_PUBKEY_LEN] = fs::read(vec_dir.join("golden_ed25519_pk.bin"))
        .expect("golden ed pk")
        .try_into()
        .expect("ed pk len");
    let pq_pk: [u8; MLDSA65_PUBKEY_LEN] = fs::read(vec_dir.join("golden_mldsa65_pk.bin"))
        .expect("golden pq pk")
        .try_into()
        .expect("pq pk len");
    let ed_sig: [u8; ED25519_SIG_LEN] = fs::read(vec_dir.join("golden_classical_sig.bin"))
        .expect("golden ed sig")
        .try_into()
        .expect("ed sig len");
    let pq_sig: [u8; MLDSA65_SIG_LEN] = fs::read(vec_dir.join("golden_pq_sig.bin"))
        .expect("golden pq sig")
        .try_into()
        .expect("pq sig len");

    let manifest =
        ReleaseManifestV1::decode_bytes(&manifest_bytes).expect("decode golden manifest");
    let policy = PolicyPublic {
        schema_version: METADATA_SCHEMA_VERSION,
        network_id: manifest.network_id.0,
        network_passphrase: Some("Test SDF Network ; September 2015".to_owned()),
        gate_contract_id: manifest.gate_contract_id.0,
        gate_contract_strkey: None,
        target_contract_id: manifest.target_contract_id.0,
        target_contract_strkey: None,
        classical_pubkey: ed_pk,
        classical_key_id: manifest.classical_key_id.0,
        classical_role: manifest.classical_role,
        pq_pubkey: pq_pk,
        pq_key_id: manifest.pq_key_id.0,
        pq_role: manifest.pq_role,
        policy_epoch: manifest.policy_epoch,
        last_release_seq: manifest.release_seq - 1,
        current_wasm_hash: manifest.expected_prev_wasm_hash.0,
        current_version: manifest.target_version - 1,
        frozen: false,
        reviewer_pubkeys: Vec::new(),
        reviewer_threshold: 0,
    };

    let tmp = TempPacketDir::new("golden");
    fs::write(tmp.path().join(FILE_MANIFEST_BIN), &manifest_bytes).expect("write manifest");
    fs::write(tmp.path().join(FILE_CLASSICAL_SIG), ed_sig).expect("write ed sig");
    fs::write(tmp.path().join(FILE_PQ_SIG), pq_sig).expect("write pq sig");
    fs::write(
        tmp.path().join(FILE_POLICY_PUBLIC),
        policy.to_canonical_json().expect("policy json"),
    )
    .expect("write policy");

    let report = verify_packet_offline(tmp.path()).expect("verify golden offline");
    assert_eq!(report.manifest_decode.status, CheckStatus::Pass);
    assert_eq!(report.classical_signature.status, CheckStatus::Pass);
    assert_eq!(report.pq_signature.status, CheckStatus::Pass);
    assert_eq!(report.policy_binding.status, CheckStatus::Pass);
    assert_eq!(report.wasm_digest.status, CheckStatus::NotChecked);
    assert_eq!(report.report_digest.status, CheckStatus::NotChecked);
    assert_eq!(report.ledger_receipt.status, CheckStatus::NotChecked);
    assert_eq!(report.overall_status, ReleaseStatus::Incomplete);
    assert!(!report.is_verified);
}

#[test]
fn valid_synthetic_packet_is_ready_offline_and_verified_with_matching_tx_outcome() {
    let fixture = build_synthetic_fixture("valid-full", EvidenceVerdict::Passed);
    let tmp = TempPacketDir::new("valid-full");
    fixture
        .packet
        .write_to_dir(tmp.path())
        .expect("write synthetic packet");

    let offline = verify_packet_offline(tmp.path()).expect("offline verification");
    assert_eq!(offline.manifest_decode.status, CheckStatus::Pass);
    assert_eq!(offline.wasm_digest.status, CheckStatus::Pass);
    assert_eq!(offline.report_digest.status, CheckStatus::Pass);
    assert_eq!(offline.classical_signature.status, CheckStatus::Pass);
    assert_eq!(offline.pq_signature.status, CheckStatus::Pass);
    assert_eq!(offline.policy_binding.status, CheckStatus::Pass);
    assert_eq!(offline.ledger_receipt.status, CheckStatus::NotChecked);
    assert_eq!(offline.overall_status, ReleaseStatus::Ready);
    assert!(!offline.is_verified);
    assert!(offline.manifest.is_some());

    let no_receipt = verify_packet_with_receipt(tmp.path(), None).expect("with_receipt None");
    assert_eq!(no_receipt.overall_status, ReleaseStatus::Ready);
    assert!(!no_receipt.is_verified);

    let outcome = matching_tx_outcome(&fixture);
    let verified =
        verify_packet_with_receipt(tmp.path(), Some(&outcome)).expect("with matching TxOutcome");
    assert!(
        verified
            .checks()
            .iter()
            .all(|c| c.status == CheckStatus::Pass)
    );
    assert_eq!(verified.overall_status, ReleaseStatus::Verified);
    assert!(verified.is_verified);
}

#[test]
fn verifier_requires_transaction_bound_execution_evidence() {
    let fixture = build_synthetic_fixture("event-required", EvidenceVerdict::Passed);
    let tmp = TempPacketDir::new("event-required");
    fixture
        .packet
        .write_to_dir(tmp.path())
        .expect("write fixture");

    let mut no_event = matching_tx_outcome(&fixture);
    no_event.events.clear();
    let mut wrong_contract = matching_tx_outcome(&fixture);
    let mut event: serde_json::Value =
        serde_json::from_str(&wrong_contract.events[0]).expect("decode fixture event");
    event["contract_id"] = stellar_strkey::Contract([0x99; 32])
        .to_string()
        .as_str()
        .into();
    wrong_contract.events = vec![event.to_string()];
    let mut wrong_manifest = matching_tx_outcome(&fixture);
    let mut event: serde_json::Value =
        serde_json::from_str(&wrong_manifest.events[0]).expect("decode fixture event");
    event["body"]["v0"]["data"]["map"][0]["val"]["bytes"] = "00".repeat(32).into();
    wrong_manifest.events = vec![event.to_string()];
    let mut expired = matching_tx_outcome(&fixture);
    expired.ledger = Some(fixture.packet.manifest.expires_at_ledger + 1);
    for outcome in [no_event, wrong_contract, wrong_manifest, expired] {
        let report =
            verify_packet_with_receipt(tmp.path(), Some(&outcome)).expect("verify fixture");
        assert_eq!(
            report.ledger_receipt.status,
            CheckStatus::Fail,
            "{outcome:?}"
        );
        assert_eq!(report.overall_status, ReleaseStatus::Rejected);
        assert!(
            !report.is_verified,
            "missing execution evidence cannot verify"
        );
    }
}

#[test]
fn offline_packet_with_stored_verified_receipt_never_claims_verified() {
    let mut fixture = build_synthetic_fixture("stored-receipt", EvidenceVerdict::Passed);
    let manifest_digest = sha256(&fixture.packet.manifest_bytes);
    fixture.packet.receipt = Some(ReceiptRecord {
        schema_version: METADATA_SCHEMA_VERSION,
        network: "testnet".to_owned(),
        network_id: fixture.packet.manifest.network_id.0,
        tx_hash: "ab".repeat(32),
        ledger: 123_456,
        status: ReleaseStatus::Verified,
        manifest_digest: manifest_digest.0,
        new_wasm_hash: fixture.wasm_hash.0,
        report_hash: fixture.packet.manifest.report_hash.0,
        release_seq: 1,
        policy_epoch: 1,
        target_version: 2,
        observed_wasm_hash: Some(fixture.wasm_hash.0),
    });

    let tmp = TempPacketDir::new("stored-receipt");
    fixture
        .packet
        .write_to_dir(tmp.path())
        .expect("write packet");

    let offline = verify_packet_offline(tmp.path()).expect("offline verification");
    assert_eq!(offline.ledger_receipt.status, CheckStatus::NotChecked);
    assert_eq!(offline.overall_status, ReleaseStatus::Executed);
    assert!(!offline.is_verified);

    let outcome = matching_tx_outcome(&fixture);
    let verified =
        verify_packet_with_receipt(tmp.path(), Some(&outcome)).expect("live receipt verification");
    assert_eq!(verified.overall_status, ReleaseStatus::Verified);
    assert!(verified.is_verified);
}

#[test]
fn fail_closed_on_corrupted_truncated_and_missing_manifest() {
    let fixture = build_synthetic_fixture("bad-manifest", EvidenceVerdict::Passed);
    let tmp = TempPacketDir::new("bad-manifest");
    fixture
        .packet
        .write_to_dir(tmp.path())
        .expect("write packet");

    // Corrupted domain byte in manifest.bin.
    let mut bad_manifest = fixture.packet.manifest_bytes;
    bad_manifest[0] ^= 0xFF;
    fs::write(tmp.path().join(FILE_MANIFEST_BIN), bad_manifest).expect("overwrite manifest");
    let corrupted = verify_packet_offline(tmp.path()).expect("corrupted manifest report");
    assert_eq!(corrupted.manifest_decode.status, CheckStatus::Fail);
    assert!(corrupted.manifest.is_none());
    assert_eq!(corrupted.overall_status, ReleaseStatus::Rejected);
    assert!(!corrupted.is_verified);

    // Truncated manifest.bin (100 bytes instead of 340).
    fs::write(
        tmp.path().join(FILE_MANIFEST_BIN),
        &fixture.packet.manifest_bytes[..100],
    )
    .expect("truncate manifest");
    let truncated = verify_packet_offline(tmp.path()).expect("truncated manifest report");
    assert_eq!(truncated.manifest_decode.status, CheckStatus::Fail);
    assert!(truncated.manifest.is_none());
    assert_eq!(truncated.overall_status, ReleaseStatus::Rejected);
    assert!(!truncated.is_verified);

    // Missing manifest.bin.
    fs::remove_file(tmp.path().join(FILE_MANIFEST_BIN)).expect("remove manifest");
    let missing = verify_packet_offline(tmp.path()).expect("missing manifest report");
    assert_eq!(missing.manifest_decode.status, CheckStatus::Fail);
    assert!(missing.manifest.is_none());
    assert_eq!(missing.overall_status, ReleaseStatus::Incomplete);
    assert!(!missing.is_verified);
}

#[test]
fn fail_closed_on_flipped_wasm_byte() {
    let fixture = build_synthetic_fixture("tampered-wasm", EvidenceVerdict::Passed);
    let tmp = TempPacketDir::new("tampered-wasm");
    fixture
        .packet
        .write_to_dir(tmp.path())
        .expect("write packet");

    let outcome = matching_tx_outcome(&fixture);
    let mut wasm = fixture.packet.candidate_wasm.expect("wasm");
    wasm[0] ^= 0x01;
    fs::write(tmp.path().join(FILE_CANDIDATE_WASM), &wasm).expect("write tampered wasm");

    let report = verify_packet_with_receipt(tmp.path(), Some(&outcome)).expect("verify tampered");
    assert_eq!(report.wasm_digest.status, CheckStatus::Fail);
    assert_eq!(report.overall_status, ReleaseStatus::Rejected);
    assert!(!report.is_verified);
}

#[test]
fn signed_report_must_cover_the_approved_baseline_and_have_scenarios() {
    for case in ["wrong-baseline", "empty"] {
        let mut fixture = build_synthetic_fixture(case, EvidenceVerdict::Passed);
        let packet = &mut fixture.packet;
        let report = packet.report.as_mut().expect("fixture report");
        if case == "empty" {
            report.scenarios.clear();
        } else {
            report.baseline_wasm_hash[0] ^= 1;
        }
        packet.report_bytes = Some(report.to_canonical_json().expect("report"));
        packet.manifest.report_hash = report.compute_report_hash().expect("digest");
        packet.manifest_bytes = packet.manifest.encode_bytes();
        packet.classical_signature = Some(fixture.ed_sk.sign(&packet.manifest_bytes));
        packet.pq_signature = Some(fixture.pq_sk.sign(&packet.manifest_bytes).expect("sign"));
        let dir = TempPacketDir::new(case);
        packet.write_to_dir(dir.path()).expect("packet");
        let result = verify_packet_offline(dir.path()).expect("verification");
        assert_eq!(result.classical_signature.status, CheckStatus::Pass);
        assert_eq!(result.pq_signature.status, CheckStatus::Pass);
        assert_eq!(result.report_digest.status, CheckStatus::Fail);
        assert_eq!(result.overall_status, ReleaseStatus::Rejected);
    }
}

#[test]
fn fail_closed_on_tampered_report_json_variants() {
    let fixture = build_synthetic_fixture("tampered-report", EvidenceVerdict::Passed);
    let tmp = TempPacketDir::new("tampered-report");
    fixture
        .packet
        .write_to_dir(tmp.path())
        .expect("write packet");

    // 1. Tamper report.json by injecting an extra unknown JSON field (tests raw report_hash check).
    let raw = fs::read_to_string(tmp.path().join(FILE_REPORT_JSON)).expect("read report.json");
    let tampered_extra = raw.replacen("{\n", "{\n  \"injected_claim\": \"safe\",\n", 1);
    fs::write(tmp.path().join(FILE_REPORT_JSON), tampered_extra).expect("write extra field");
    let r1 = verify_packet_offline(tmp.path()).expect("verify extra field");
    assert_eq!(r1.report_digest.status, CheckStatus::Fail);
    assert_eq!(r1.overall_status, ReleaseStatus::Rejected);
    assert!(!r1.is_verified);

    // 2. Tamper report.json content with malformed JSON.
    fs::write(tmp.path().join(FILE_REPORT_JSON), b"{broken json").expect("write broken json");
    let r2 = verify_packet_offline(tmp.path()).expect("verify broken json");
    assert_eq!(r2.report_digest.status, CheckStatus::Fail);
    assert_eq!(r2.overall_status, ReleaseStatus::Rejected);
    assert!(!r2.is_verified);

    // 3. Re-sign a Failed DiffReport -> must report TestsFailed, never Ready or Verified.
    let failed_fixture = build_synthetic_fixture("failed-tests", EvidenceVerdict::Failed);
    let tmp_fail = TempPacketDir::new("failed-tests");
    failed_fixture
        .packet
        .write_to_dir(tmp_fail.path())
        .expect("write failed tests packet");
    let r3 =
        verify_packet_with_receipt(tmp_fail.path(), Some(&matching_tx_outcome(&failed_fixture)))
            .expect("verify failed tests packet");
    assert_eq!(r3.report_digest.status, CheckStatus::Fail);
    assert_eq!(r3.overall_status, ReleaseStatus::TestsFailed);
    assert!(!r3.is_verified);
}

#[test]
fn fail_closed_on_bad_classical_and_pq_signatures() {
    let fixture = build_synthetic_fixture("bad-sigs", EvidenceVerdict::Passed);
    let outcome = matching_tx_outcome(&fixture);

    // Bad Ed25519 signature byte.
    let tmp_ed = TempPacketDir::new("bad-ed-sig");
    fixture
        .packet
        .write_to_dir(tmp_ed.path())
        .expect("write packet");
    let mut bad_ed = fixture.packet.classical_signature.expect("ed sig");
    bad_ed[10] ^= 0x80;
    fs::write(tmp_ed.path().join(FILE_CLASSICAL_SIG), bad_ed).expect("write bad ed sig");
    let r_ed = verify_packet_with_receipt(tmp_ed.path(), Some(&outcome)).expect("verify bad ed");
    assert_eq!(r_ed.classical_signature.status, CheckStatus::Fail);
    assert_eq!(r_ed.pq_signature.status, CheckStatus::Pass);
    assert_eq!(r_ed.overall_status, ReleaseStatus::Rejected);
    assert!(!r_ed.is_verified);

    // Wrong length classical signature.
    fs::write(tmp_ed.path().join(FILE_CLASSICAL_SIG), &bad_ed[..63]).expect("short ed sig");
    let r_ed_len = verify_packet_offline(tmp_ed.path()).expect("verify short ed");
    assert_eq!(r_ed_len.classical_signature.status, CheckStatus::Fail);
    assert_eq!(r_ed_len.overall_status, ReleaseStatus::Rejected);
    assert!(!r_ed_len.is_verified);

    // Bad ML-DSA-65 signature byte.
    let tmp_pq = TempPacketDir::new("bad-pq-sig");
    fixture
        .packet
        .write_to_dir(tmp_pq.path())
        .expect("write packet");
    let mut bad_pq = fixture.packet.pq_signature.expect("pq sig");
    bad_pq[42] ^= 0x01;
    fs::write(tmp_pq.path().join(FILE_PQ_SIG), bad_pq).expect("write bad pq sig");
    let r_pq = verify_packet_with_receipt(tmp_pq.path(), Some(&outcome)).expect("verify bad pq");
    assert_eq!(r_pq.classical_signature.status, CheckStatus::Pass);
    assert_eq!(r_pq.pq_signature.status, CheckStatus::Fail);
    assert_eq!(r_pq.overall_status, ReleaseStatus::Rejected);
    assert!(!r_pq.is_verified);

    // Missing one signature -> AwaitingApprovals; missing both -> Draft.
    fs::remove_file(tmp_pq.path().join(FILE_PQ_SIG)).expect("remove pq sig");
    let awaiting = verify_packet_offline(tmp_pq.path()).expect("awaiting approvals");
    assert_eq!(awaiting.overall_status, ReleaseStatus::AwaitingApprovals);
    assert!(!awaiting.is_verified);

    fs::remove_file(tmp_pq.path().join(FILE_CLASSICAL_SIG)).expect("remove ed sig");
    let draft = verify_packet_offline(tmp_pq.path()).expect("draft");
    assert_eq!(draft.overall_status, ReleaseStatus::Draft);
    assert!(!draft.is_verified);
}

#[test]
fn fail_closed_on_policy_binding_and_key_id_mismatches() {
    let fixture = build_synthetic_fixture("bad-policy", EvidenceVerdict::Passed);
    let base_policy = fixture
        .packet
        .policy_public
        .as_ref()
        .expect("policy")
        .clone();
    let outcome = matching_tx_outcome(&fixture);

    // Helper to test mutated policy-public.json.
    let check_bad_policy = |label: &str, mutate: &dyn Fn(&mut PolicyPublic)| {
        let tmp = TempPacketDir::new(label);
        fixture
            .packet
            .write_to_dir(tmp.path())
            .expect("write packet");
        let mut p = base_policy.clone();
        mutate(&mut p);
        fs::write(
            tmp.path().join(FILE_POLICY_PUBLIC),
            p.to_canonical_json().expect("serialize policy"),
        )
        .expect("write mutated policy");
        let report = verify_packet_with_receipt(tmp.path(), Some(&outcome)).expect("verify");
        assert_eq!(
            report.policy_binding.status,
            CheckStatus::Fail,
            "case {label} must fail policy_binding"
        );
        assert_eq!(
            report.overall_status,
            ReleaseStatus::Rejected,
            "case {label} must reject"
        );
        assert!(!report.is_verified, "case {label} must not be verified");
    };

    check_bad_policy("gate-id", &|p| p.gate_contract_id[0] ^= 0x01);
    check_bad_policy("target-id", &|p| p.target_contract_id[0] ^= 0x01);
    check_bad_policy("network-id", &|p| p.network_id[0] ^= 0x01);
    check_bad_policy("policy-epoch", &|p| p.policy_epoch = 2);
    check_bad_policy("frozen", &|p| p.frozen = true);
    check_bad_policy("stale-seq", &|p| p.last_release_seq = 1);
    check_bad_policy("wrong-ed-key-id", &|p| p.classical_key_id[0] ^= 0x01);
    check_bad_policy("wrong-pq-key-id", &|p| p.pq_key_id[0] ^= 0x01);
    check_bad_policy("substituted-pubkey-pair", &|p| {
        let rogue = Ed25519SigningKey::from_seed_bytes([0x99; 32]);
        p.classical_pubkey = rogue.verifying_key_bytes();
        p.classical_key_id = rogue.key_id().0;
    });

    // Also test expected_policy mismatch in verify_packet_with_policy_and_receipt.
    let tmp_exp = TempPacketDir::new("expected-policy-mismatch");
    fixture
        .packet
        .write_to_dir(tmp_exp.path())
        .expect("write packet");
    let mut different_expected = base_policy;
    different_expected.policy_epoch = 99;
    let r_exp = verify_packet_with_policy_and_receipt(
        tmp_exp.path(),
        Some(&different_expected),
        Some(&outcome),
    )
    .expect("verify expected policy mismatch");
    assert_eq!(r_exp.policy_binding.status, CheckStatus::Fail);
    assert!(!r_exp.is_verified);
}

#[test]
fn fail_closed_on_tx_outcome_and_receipt_mismatches() {
    let fixture = build_synthetic_fixture("bad-tx", EvidenceVerdict::Passed);
    let tmp = TempPacketDir::new("bad-tx");
    fixture
        .packet
        .write_to_dir(tmp.path())
        .expect("write packet");

    // 1. Failed TxOutcome.
    let mut failed_tx = matching_tx_outcome(&fixture);
    failed_tx.final_status = TxFinalStatus::Failed;
    let r_fail = verify_packet_with_receipt(tmp.path(), Some(&failed_tx)).expect("failed tx");
    assert_eq!(r_fail.ledger_receipt.status, CheckStatus::Fail);
    assert_eq!(r_fail.overall_status, ReleaseStatus::Rejected);
    assert!(!r_fail.is_verified);

    // 2. Mismatched observed_wasm_hash.
    let mut wrong_wasm_tx = matching_tx_outcome(&fixture);
    wrong_wasm_tx.observed_wasm_hash = Some(Digest32([0xEE; 32]));
    let r_wasm = verify_packet_with_receipt(tmp.path(), Some(&wrong_wasm_tx)).expect("wrong wasm");
    assert_eq!(r_wasm.ledger_receipt.status, CheckStatus::Fail);
    assert_eq!(r_wasm.overall_status, ReleaseStatus::Rejected);
    assert!(!r_wasm.is_verified);

    // 3. Missing ledger sequence.
    wrong_wasm_tx.observed_wasm_hash = Some(fixture.wasm_hash);
    wrong_wasm_tx.ledger = None;
    let r_no_ledger =
        verify_packet_with_receipt(tmp.path(), Some(&wrong_wasm_tx)).expect("missing ledger");
    assert_eq!(r_no_ledger.ledger_receipt.status, CheckStatus::Fail);
    assert_eq!(r_no_ledger.overall_status, ReleaseStatus::Rejected);
    assert!(!r_no_ledger.is_verified);

    // 4. Ledger sequence 0.
    wrong_wasm_tx.ledger = Some(0);
    let r_zero_ledger =
        verify_packet_with_receipt(tmp.path(), Some(&wrong_wasm_tx)).expect("zero ledger");
    assert_eq!(r_zero_ledger.ledger_receipt.status, CheckStatus::Fail);
    assert!(!r_zero_ledger.is_verified);

    // 5. Missing observed_wasm_hash -> Executed (never Verified!).
    let mut no_obs = matching_tx_outcome(&fixture);
    no_obs.observed_wasm_hash = None;
    let r_no_obs =
        verify_packet_with_receipt(tmp.path(), Some(&no_obs)).expect("missing observed hash");
    assert_eq!(r_no_obs.ledger_receipt.status, CheckStatus::NotChecked);
    assert_eq!(r_no_obs.overall_status, ReleaseStatus::Executed);
    assert!(!r_no_obs.is_verified);

    // 6. Tampered stored receipt.json (mismatched new_wasm_hash).
    let manifest_digest = sha256(&fixture.packet.manifest_bytes);
    let bad_receipt = ReceiptRecord {
        schema_version: METADATA_SCHEMA_VERSION,
        network: "testnet".to_owned(),
        network_id: fixture.packet.manifest.network_id.0,
        tx_hash: "ab".repeat(32),
        ledger: 123_456,
        status: ReleaseStatus::Executed,
        manifest_digest: manifest_digest.0,
        new_wasm_hash: [0x99; 32],
        report_hash: fixture.packet.manifest.report_hash.0,
        release_seq: 1,
        policy_epoch: 1,
        target_version: 2,
        observed_wasm_hash: Some(fixture.wasm_hash.0),
    };
    fs::write(
        tmp.path().join(FILE_RECEIPT),
        bad_receipt.to_canonical_json().expect("receipt json"),
    )
    .expect("write bad receipt");
    let r_bad_receipt = verify_packet_offline(tmp.path()).expect("bad stored receipt");
    assert_eq!(r_bad_receipt.ledger_receipt.status, CheckStatus::Fail);
    assert_eq!(r_bad_receipt.overall_status, ReleaseStatus::Rejected);
    assert!(!r_bad_receipt.is_verified);
}

#[test]
fn fail_closed_on_missing_dir_oversized_file_and_tampered_build_info() {
    let missing_dir = std::env::temp_dir().join("chivyxgurad-verifier-nonexistent-dir-99999");
    assert!(matches!(
        verify_packet_offline(&missing_dir),
        Err(VerifierError::InvalidPacketDirectory { .. })
    ));

    let fixture = build_synthetic_fixture("build-info-tamper", EvidenceVerdict::Passed);
    let tmp = TempPacketDir::new("build-info-tamper");
    fixture
        .packet
        .write_to_dir(tmp.path())
        .expect("write packet");

    // Tamper build-info.json artifact_sha256 -> wasm_digest fails closed.
    let mut bad_bi = fixture.packet.build_info.expect("build info");
    bad_bi.artifact_sha256[0] ^= 0xFF;
    fs::write(
        tmp.path().join(FILE_BUILD_INFO),
        bad_bi.to_canonical_json().expect("bad build info"),
    )
    .expect("write bad build info");
    let r_bi = verify_packet_offline(tmp.path()).expect("tampered build info");
    assert_eq!(r_bi.wasm_digest.status, CheckStatus::Fail);
    assert_eq!(r_bi.overall_status, ReleaseStatus::Rejected);
    assert!(!r_bi.is_verified);

    fs::remove_file(tmp.path().join(FILE_BUILD_INFO)).expect("remove signed build info");
    let missing = verify_packet_offline(tmp.path()).expect("missing build info");
    assert_eq!(missing.wasm_digest.status, CheckStatus::Fail);
    assert_eq!(missing.overall_status, ReleaseStatus::Rejected);

    // Oversized candidate.wasm (> 2 MiB) -> Err(VerifierError::Evidence(FileTooLarge)).
    let oversized = vec![0_u8; chivyxgurad_evidence::MAX_WASM_BYTES + 1];
    fs::write(tmp.path().join(FILE_CANDIDATE_WASM), oversized).expect("write oversized wasm");
    assert!(matches!(
        verify_packet_offline(tmp.path()),
        Err(VerifierError::Evidence(EvidenceError::FileTooLarge { .. }))
    ));

    // Keep unused fields referenced so test helpers stay realistic.
    let _ = (
        RELEASE_MANIFEST_V1_LEN,
        fixture.ed_sk.key_id(),
        fixture.pq_sk.key_id(),
    );
}

#[test]
fn verifies_signed_policy_transitions_and_requires_independent_review() {
    let mut fixture = build_synthetic_fixture("policy-transitions", EvidenceVerdict::Passed);
    let reviewer = Ed25519SigningKey::try_generate().expect("reviewer key");
    let replacement_ed = Ed25519SigningKey::try_generate().expect("replacement classical key");
    let replacement_pq = MlDsa65SigningKey::try_generate().expect("replacement PQ key");
    let mut policy = fixture.packet.policy_public.take().expect("sample policy");
    policy.reviewer_pubkeys = vec![reviewer.verifying_key_bytes()];
    policy.reviewer_threshold = 1;
    for operation in [
        OperationKind::PolicyFreeze,
        OperationKind::PolicyUnfreeze,
        OperationKind::KeyRotation,
    ] {
        policy.frozen = operation == OperationKind::PolicyUnfreeze;
        let mut manifest = fixture.packet.manifest;
        manifest.operation = operation;
        manifest.build_commitment = Digest32::zero();
        manifest.new_wasm_hash = manifest.expected_prev_wasm_hash;
        manifest.target_version = policy.current_version;
        let replacement_keys = (operation == OperationKind::KeyRotation).then(|| ReplacementKeys {
            classical_pubkey: replacement_ed.verifying_key_bytes(),
            pq_pubkey: replacement_pq.verifying_key_bytes(),
            classical_role: policy.classical_role,
            pq_role: policy.pq_role,
        });
        manifest.report_hash = replacement_keys
            .as_ref()
            .map_or_else(Digest32::zero, |keys| {
                chivyxgurad_crypto::compute_key_rotation_commitment(
                    &keys.classical_pubkey,
                    &keys.pq_pubkey,
                    keys.classical_role,
                    keys.pq_role,
                    manifest.policy_epoch + 1,
                )
            });
        let mut packet = ReleasePacket::from_manifest(manifest);
        packet.policy_public = Some(policy.clone());
        packet.classical_signature = Some(fixture.ed_sk.sign(&packet.manifest_bytes));
        packet.pq_signature = Some(
            fixture
                .pq_sk
                .sign(&packet.manifest_bytes)
                .expect("PQ approval"),
        );
        let message =
            chivyxgurad_crypto::compute_reviewer_attestation_message(&packet.manifest_bytes);
        let valid = ReviewerApproval {
            reviewer_index: 0,
            signature_hex: hex::encode(reviewer.sign(&message)),
        };
        let mut authorization = PolicyAuthorization {
            schema_version: METADATA_SCHEMA_VERSION,
            reviewers: vec![valid.clone()],
            replacement_keys,
        };
        let tmp = TempPacketDir::new("policy-transition");
        packet.policy_authorization = Some(authorization.clone());
        packet
            .write_to_dir(tmp.path())
            .expect("write signed policy packet");
        let report = verify_packet_offline(tmp.path()).expect("verify signed transition");
        assert_eq!(
            report.overall_status,
            ReleaseStatus::Ready,
            "{operation:?}: {report:?}"
        );
        assert!(
            !report.is_verified,
            "offline report claimed ledger verification"
        );

        authorization.reviewers.push(valid);
        packet.policy_authorization = Some(authorization.clone());
        packet
            .write_to_dir(tmp.path())
            .expect("write duplicate review");
        assert_eq!(
            verify_packet_offline(tmp.path())
                .expect("duplicate review")
                .overall_status,
            ReleaseStatus::Rejected
        );
        authorization.reviewers.clear();
        packet.policy_authorization = Some(authorization);
        packet
            .write_to_dir(tmp.path())
            .expect("write missing review");
        assert_eq!(
            verify_packet_offline(tmp.path())
                .expect("missing review")
                .overall_status,
            ReleaseStatus::Rejected
        );
    }
}
