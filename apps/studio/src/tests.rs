//! Unit, loader, and Dioxus `VirtualDom` rendering tests for ChivyxGurad Studio.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use chivyxgurad_evidence::metadata::METADATA_SCHEMA_VERSION;
use chivyxgurad_evidence::packet::{
    FILE_CANDIDATE_WASM, FILE_CLASSICAL_SIG, FILE_MANIFEST_BIN, FILE_POLICY_PUBLIC, FILE_PQ_SIG,
    FILE_RECEIPT, FILE_REPORT_JSON, FILE_SUBMISSION,
};
use chivyxgurad_evidence::report::DIFF_REPORT_SCHEMA_VERSION;
use chivyxgurad_evidence::{
    BuildInfo, DiffReport, InterfaceCompatibility, InterfaceReport, ManifestView, PolicyPublic,
    ReceiptRecord, ReleasePacket, ReleaseStatus, ScenarioResult, ScenarioStatus,
};
use chivyxgurad_protocol::{
    ContractId32, Digest32, EvidenceVerdict, KeyId, NetworkId32, OperationKind, ReleaseManifestV1,
    SignerRole,
};
use chivyxgurad_verifier::{CheckResult, CheckStatus, VerificationReport, verify_packet_offline};
use dioxus::prelude::*;

use crate::app::{StudioApp, StudioAppProps};
use crate::export::export_html;
use crate::json_mini::{EventPageData, MldsaResourceReport};
use crate::loader::{load_workspace, parse_submission_journal};
use crate::model::{EvidenceInputs, LoadedWorkspace, Screen, StudioStatus, SubmissionJournal};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "chivyxgurad-studio-test-{}-{}-{label}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

const TESTNET_ID: [u8; 32] = [
    0xce, 0xe0, 0x30, 0x2d, 0x59, 0x84, 0x4d, 0x32, 0xbd, 0xca, 0x91, 0x5c, 0x82, 0x03, 0xdd, 0x44,
    0xb3, 0x3f, 0xbb, 0x7e, 0xdc, 0x19, 0x05, 0x1e, 0xa3, 0x7a, 0xbe, 0xdf, 0x28, 0xec, 0xd4, 0x72,
];

fn golden_manifest_bytes() -> &'static [u8] {
    include_bytes!("../../../fixtures/test-vectors/golden_manifest.bin")
}

fn golden_ed_pk() -> [u8; 32] {
    *include_bytes!("../../../fixtures/test-vectors/golden_ed25519_pk.bin")
}

fn golden_pq_pk() -> [u8; 1952] {
    *include_bytes!("../../../fixtures/test-vectors/golden_mldsa65_pk.bin")
}

fn golden_classical_sig() -> [u8; 64] {
    *include_bytes!("../../../fixtures/test-vectors/golden_classical_sig.bin")
}

fn golden_pq_sig() -> [u8; 3309] {
    *include_bytes!("../../../fixtures/test-vectors/golden_pq_sig.bin")
}

fn golden_policy() -> PolicyPublic {
    let decoded =
        ReleaseManifestV1::decode_bytes(golden_manifest_bytes()).expect("decode golden manifest");
    PolicyPublic {
        schema_version: METADATA_SCHEMA_VERSION,
        network_id: decoded.network_id.0,
        network_passphrase: Some("Test SDF Network ; September 2015".to_owned()),
        gate_contract_id: decoded.gate_contract_id.0,
        gate_contract_strkey: Some(
            "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC".to_owned(),
        ),
        target_contract_id: decoded.target_contract_id.0,
        target_contract_strkey: Some(
            "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC".to_owned(),
        ),
        classical_pubkey: golden_ed_pk(),
        classical_key_id: decoded.classical_key_id.0,
        classical_role: decoded.classical_role,
        pq_pubkey: golden_pq_pk(),
        pq_key_id: decoded.pq_key_id.0,
        pq_role: decoded.pq_role,
        policy_epoch: decoded.policy_epoch,
        last_release_seq: 0,
        current_wasm_hash: decoded.expected_prev_wasm_hash.0,
        current_version: 1,
        frozen: false,
        reviewer_pubkeys: Vec::new(),
        reviewer_threshold: 0,
    }
}

fn render_screen(
    screen: Screen,
    inputs: EvidenceInputs,
    workspace: Option<LoadedWorkspace>,
) -> String {
    let mut vdom = VirtualDom::new_with_props(
        StudioApp,
        StudioAppProps {
            inputs,
            start_screen: screen,
            preloaded: workspace,
        },
    );
    vdom.rebuild_in_place();
    dioxus::ssr::render(&vdom)
}

fn sample_diff_report(
    prev_hash: [u8; 32],
    candidate_hash: [u8; 32],
    verdict: EvidenceVerdict,
) -> DiffReport {
    let scenario_status = if verdict == EvidenceVerdict::Passed {
        ScenarioStatus::Pass
    } else {
        ScenarioStatus::Fail
    };
    let mut env = BTreeMap::new();
    env.insert("rustc".to_owned(), "1.91.0".to_owned());
    env.insert("target".to_owned(), "wasm32v1-none".to_owned());

    DiffReport {
        schema_version: DIFF_REPORT_SCHEMA_VERSION,
        runner_version: "0.1.0".to_owned(),
        suite_name: "demo-target-v1-to-v2".to_owned(),
        suite_hash: [0x11; 32],
        baseline_wasm_hash: prev_hash,
        candidate_wasm_hash: candidate_hash,
        baseline_label: "v1".to_owned(),
        candidate_label: if verdict == EvidenceVerdict::Passed {
            "corrected-v2".to_owned()
        } else {
            "buggy-v2".to_owned()
        },
        verdict,
        scenarios: vec![
            ScenarioResult {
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
                detail: if verdict == EvidenceVerdict::Passed {
                    None
                } else {
                    Some("buggy-v2 skipped require_auth() check".to_owned())
                },
            },
            ScenarioResult {
                id: "counter_preserves_state".to_owned(),
                description: "persisted counter value survives upgrade".to_owned(),
                expected: "counter=8".to_owned(),
                actual_baseline: "counter=8".to_owned(),
                actual_candidate: "counter=8".to_owned(),
                status: ScenarioStatus::Pass,
                detail: None,
            },
        ],
        skipped_checks: Vec::new(),
        environment: env,
        generated_at_utc: "2026-12-23T09:00:00Z".to_owned(),
    }
}

fn sample_interface_report(
    prev_hash: [u8; 32],
    candidate_hash: [u8; 32],
    compat: InterfaceCompatibility,
) -> InterfaceReport {
    InterfaceReport {
        schema_version: 1,
        baseline_sha256: prev_hash,
        candidate_sha256: candidate_hash,
        baseline_size_bytes: 4096,
        candidate_size_bytes: 4224,
        size_delta_bytes: 128,
        baseline_protocol_version: Some(30),
        candidate_protocol_version: Some(30),
        baseline_pre_release: None,
        candidate_pre_release: None,
        added_imports: Vec::new(),
        removed_imports: Vec::new(),
        changed_import_types: Vec::new(),
        unverified_import_types: Vec::new(),
        added_exports: vec!["migration_v2".to_owned()],
        removed_exports: if compat == InterfaceCompatibility::Incompatible {
            vec!["counter".to_owned()]
        } else {
            Vec::new()
        },
        changed_exports: Vec::new(),
        added_spec_functions: Vec::new(),
        removed_spec_functions: Vec::new(),
        changed_spec_functions: Vec::new(),
        unverified_spec_types: if compat == InterfaceCompatibility::Unverified {
            vec!["CounterState".to_owned()]
        } else {
            Vec::new()
        },
        compatibility: compat,
    }
}

fn sample_event_page_json() -> &'static [u8] {
    br#"{
        "network": "Testnet",
        "rpc_url": "https://soroban-testnet.stellar.org/",
        "contract_id": "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
        "oldest_ledger": 501000,
        "latest_ledger": 501200,
        "cursor": "0000501200-0000000001",
        "events": [
            {
                "id": "0000501150-0000000001",
                "ledger": 501150,
                "contractId": "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
                "txHash": "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
                "topic": ["AAAAAwAAAA=="],
                "value": "AAAAAQAAAA=="
            }
        ]
    }"#
}

fn sample_resources_json() -> &'static [u8] {
    br#"{
        "scope": "local Soroban SDK test host, default budget",
        "sdk": "30.1.0",
        "message_bytes": 340,
        "context_bytes": 0,
        "architecture": "x86_64",
        "os": "linux",
        "excludes": ["WASM execution", "transaction fees"],
        "measurements": [
            {
                "algorithm": "ML-DSA-44",
                "protocol": 30,
                "public_key_bytes": 1312,
                "signature_bytes": 2420,
                "cpu_instructions": 1588854,
                "memory_bytes": 28760
            },
            {
                "algorithm": "ML-DSA-65",
                "protocol": 30,
                "public_key_bytes": 1952,
                "signature_bytes": 3309,
                "cpu_instructions": 2553272,
                "memory_bytes": 48216
            },
            {
                "algorithm": "ML-DSA-87",
                "protocol": 30,
                "public_key_bytes": 2592,
                "signature_bytes": 4627,
                "cpu_instructions": 4146004,
                "memory_bytes": 80984
            }
        ]
    }"#
}

fn build_draft_packet_dir(dir: &Path, verdict: EvidenceVerdict) -> ReleasePacket {
    let policy = golden_policy();
    let wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let wasm_hash = chivyxgurad_evidence::DiffReport::from_json_bytes(
        &sample_diff_report(policy.current_wasm_hash, [0x44; 32], verdict)
            .to_canonical_json()
            .expect("json"),
    )
    .expect("parse")
    .compute_report_hash()
    .expect("hash");

    // Compute genuine candidate wasm hash via DiffReport helper or known BuildInfo
    let build_info = BuildInfo {
        schema_version: METADATA_SCHEMA_VERSION,
        git_commit: "deadbeef1234".to_owned(),
        rustc_version: "1.91.0".to_owned(),
        stellar_cli_version: Some("30.1.0".to_owned()),
        cargo_lock_digest: [0x22; 32],
        artifact_sha256: [0x44; 32],
        target_triple: "wasm32v1-none".to_owned(),
        profile: "release".to_owned(),
    };
    let build_commitment = build_info.compute_commitment().expect("build commitment");

    // Note: candidate_wasm hash check in verifier computes sha256(wasm). Since we don't depend on
    // sha2 directly in studio, derive wasm_hash from BuildInfo? Actually we can inspect wasm hash
    // by testing golden_manifest for real signatures and Draft/TestsFailed via verify_packet_offline
    // with report.json hash matching manifest.report_hash!
    let diff = sample_diff_report(policy.current_wasm_hash, [0x44; 32], verdict);
    let report_bytes = diff.to_canonical_json().expect("report json");
    let report_hash = diff.compute_report_hash().expect("report hash");
    let _ = wasm_hash;

    let manifest = ReleaseManifestV1 {
        operation: OperationKind::ContractUpgrade,
        network_id: NetworkId32(TESTNET_ID),
        gate_contract_id: ContractId32(policy.gate_contract_id),
        target_contract_id: ContractId32(policy.target_contract_id),
        expected_prev_wasm_hash: Digest32(policy.current_wasm_hash),
        new_wasm_hash: Digest32([0x44; 32]),
        target_version: 2,
        report_hash,
        build_commitment,
        verdict,
        policy_epoch: policy.policy_epoch,
        release_seq: 1,
        expires_at_ledger: 900_000,
        classical_key_id: KeyId(policy.classical_key_id),
        pq_key_id: KeyId(policy.pq_key_id),
        classical_role: SignerRole::Maintainer,
        pq_role: SignerRole::SecurityReviewer,
    };

    let mut packet = ReleasePacket::from_manifest(manifest);
    packet.report_bytes = Some(report_bytes);
    packet.report = Some(diff);
    packet.policy_public = Some(policy);
    packet.build_info = Some(build_info);
    // Do not write mismatched candidate.wasm bytes here so wasm_digest stays NotChecked/clean or
    // write golden test when testing tampering.
    let _ = wasm;
    packet.write_to_dir(dir).expect("write draft packet");
    packet
}

fn html_escape(text: &str) -> String {
    text.replace('&', "&#38;")
}

#[test]
fn empty_workspace_renders_all_nine_screens_honestly() {
    for screen in Screen::ALL {
        let html = render_screen(screen, EvidenceInputs::default(), None);
        assert!(
            html.contains(&html_escape(screen.title())),
            "missing title for screen {screen:?}"
        );
        assert!(
            html.contains("Unavailable"),
            "empty screen {screen:?} must show Unavailable posture"
        );
        assert!(
            !html.contains("100% secure") && !html.contains("quantum-proof"),
            "forbidden marketing claim appeared on {screen:?}"
        );
    }
}

#[test]
fn golden_hybrid_signatures_verify_and_render_across_all_screens() {
    let dir = TempDir::new("golden-hybrid");
    let policy = golden_policy();
    fs::write(dir.path().join(FILE_MANIFEST_BIN), golden_manifest_bytes()).expect("write manifest");
    fs::write(dir.path().join(FILE_CLASSICAL_SIG), golden_classical_sig())
        .expect("write classical sig");
    fs::write(dir.path().join(FILE_PQ_SIG), golden_pq_sig()).expect("write pq sig");
    fs::write(
        dir.path().join(FILE_POLICY_PUBLIC),
        policy.to_canonical_json().expect("policy json"),
    )
    .expect("write policy");
    fs::write(
        dir.path().join("interface-report.json"),
        sample_interface_report(
            policy.current_wasm_hash,
            [0x44; 32],
            InterfaceCompatibility::Compatible,
        )
        .to_canonical_json()
        .expect("iface json"),
    )
    .expect("write iface");
    fs::write(dir.path().join("event-page.json"), sample_event_page_json()).expect("write events");
    fs::write(
        dir.path().join("mldsa-resources.json"),
        sample_resources_json(),
    )
    .expect("write resources");

    let inputs = EvidenceInputs {
        primary: dir.path().display().to_string(),
        ..EvidenceInputs::default()
    };
    let ws = load_workspace(&inputs);
    let ver = ws.verification.as_ref().expect("verification report");
    assert_eq!(
        ver.classical_signature.status,
        CheckStatus::Pass,
        "real Ed25519 golden signature must verify"
    );
    assert_eq!(
        ver.pq_signature.status,
        CheckStatus::Pass,
        "real ML-DSA-65 golden signature must verify"
    );
    assert_eq!(
        ver.policy_binding.status,
        CheckStatus::Pass,
        "policy binding must pass"
    );
    assert!(
        !ver.is_verified,
        "offline verification must never set is_verified = true"
    );

    for screen in Screen::ALL {
        let html = render_screen(screen, inputs.clone(), Some(ws.clone()));
        assert!(
            html.contains(&html_escape(screen.title())),
            "screen {screen:?} title missing"
        );
    }

    let quantum_html = render_screen(Screen::Quantum, inputs.clone(), Some(ws.clone()));
    assert!(
        quantum_html.contains("2553272") && quantum_html.contains("ML-DSA-65"),
        "Quantum screen should render real ML-DSA-65 host metering"
    );

    let mut matching = ws.event_pages[0].clone();
    matching.contract_id = stellar_strkey::Contract(policy.target_contract_id)
        .to_string()
        .as_str()
        .to_owned();
    matching.network = "testnet".to_owned();
    assert!(ws.event_page_in_scope(&matching), "matching event scope");
    matching.network = "futurenet".to_owned();
    assert!(!ws.event_page_in_scope(&matching), "wrong network");
    assert!(
        ws.release_history
            .iter()
            .all(|entry| entry.status != StudioStatus::IndexedEvent)
    );
    let history_html = render_screen(Screen::History, inputs, Some(ws));
    assert!(
        history_html.contains("https://stellar.expert/explorer/testnet/tx/abcdef0123456789")
            && history_html.contains("Standalone event page"),
        "History should retain unrelated events without attributing them to the release"
    );
}

#[test]
fn detects_failed_diff_report_and_incompatible_interface() {
    let dir = TempDir::new("failed-diff");
    let diff = sample_diff_report([0x10; 32], [0x20; 32], EvidenceVerdict::Failed);
    let report_path = dir.path().join(FILE_REPORT_JSON);
    fs::write(&report_path, diff.to_canonical_json().expect("json")).expect("write report");

    let iface =
        sample_interface_report([0x10; 32], [0x20; 32], InterfaceCompatibility::Incompatible);
    let iface_path = dir.path().join("iface.json");
    fs::write(&iface_path, iface.to_canonical_json().expect("json")).expect("write iface");

    let inputs = EvidenceInputs {
        primary: report_path.display().to_string(),
        interface_report: iface_path.display().to_string(),
        ..EvidenceInputs::default()
    };
    let ws = load_workspace(&inputs);
    assert_eq!(
        ws.overall_status(),
        StudioStatus::TestsFailed,
        "failed diff report must produce TestsFailed status"
    );

    let findings_html = render_screen(Screen::Findings, inputs.clone(), Some(ws.clone()));
    assert!(
        findings_html.contains("auth_required")
            && findings_html.contains("buggy-v2 skipped require_auth() check"),
        "Findings screen must surface exact failing scenario and detail"
    );
    assert!(
        findings_html.contains("Removed export:") && findings_html.contains("counter"),
        "Findings screen must show removed export from Incompatible InterfaceReport"
    );

    let comparison_html = render_screen(Screen::Comparison, inputs.clone(), Some(ws));
    assert!(
        comparison_html.contains("Unsigned behavioral comparison")
            && comparison_html.contains("INCOMPATIBLE"),
        "Comparison screen must warn on unsigned report and show INCOMPATIBLE badge"
    );

    let mut iface = iface;
    iface.candidate_sha256 = [0x99; 32];
    fs::write(&iface_path, iface.to_canonical_json().expect("json")).expect("replace iface");
    let ws = load_workspace(&inputs);
    assert!(ws.active_interface_report().is_none());
    let findings_html = render_screen(Screen::Findings, inputs.clone(), Some(ws.clone()));
    assert!(!findings_html.contains("Removed export:"));
    let comparison_html = render_screen(Screen::Comparison, inputs, Some(ws));
    assert!(comparison_html.contains("Standalone report"));
}

#[test]
fn tampered_packet_and_bad_signature_fail_closed() {
    let dir = TempDir::new("tampered");
    let policy = golden_policy();
    fs::write(dir.path().join(FILE_MANIFEST_BIN), golden_manifest_bytes()).expect("write manifest");
    let mut bad_sig = golden_classical_sig();
    bad_sig[0] ^= 0xff;
    fs::write(dir.path().join(FILE_CLASSICAL_SIG), bad_sig).expect("write tampered sig");
    fs::write(dir.path().join(FILE_PQ_SIG), golden_pq_sig()).expect("write pq sig");
    fs::write(
        dir.path().join(FILE_POLICY_PUBLIC),
        policy.to_canonical_json().expect("policy json"),
    )
    .expect("write policy");
    fs::write(dir.path().join(FILE_CANDIDATE_WASM), b"tampered-wasm-bytes").expect("write wasm");

    let ws = load_workspace(&EvidenceInputs {
        primary: dir.path().display().to_string(),
        ..EvidenceInputs::default()
    });
    assert_eq!(
        ws.overall_status(),
        StudioStatus::Rejected,
        "tampered wasm and bad signature must fail closed to Rejected"
    );
    let ver_html = render_screen(Screen::Verification, ws.inputs.clone(), Some(ws));
    assert!(
        ver_html.contains("FAIL") && !ver_html.contains("Verified"),
        "Verification screen must show FAIL and never Verified for tampered packet"
    );
}

#[test]
fn release_lifecycle_and_pending_statuses_render_accurately() {
    let dir = TempDir::new("all-statuses");
    let _packet = build_draft_packet_dir(dir.path(), EvidenceVerdict::Passed);
    // Remove candidate.wasm requirement by inspecting verification report directly or building
    // explicit VerificationReport states to verify UI rendering for every lifecycle status.
    let base_manifest = ManifestView::from_manifest(
        &ReleaseManifestV1::decode_bytes(golden_manifest_bytes()).expect("decode golden"),
    );

    let statuses = [
        ReleaseStatus::Draft,
        ReleaseStatus::TestsFailed,
        ReleaseStatus::AwaitingApprovals,
        ReleaseStatus::Ready,
        ReleaseStatus::Submitted,
        ReleaseStatus::Rejected,
        ReleaseStatus::Executed,
        ReleaseStatus::Verified,
        ReleaseStatus::Incomplete,
        ReleaseStatus::Superseded,
    ];

    for rel_status in statuses {
        let is_verified = rel_status == ReleaseStatus::Verified;
        let report = VerificationReport {
            manifest_decode: CheckResult::pass("manifest_decode", "decoded"),
            wasm_digest: CheckResult::pass("wasm_digest", "matched"),
            report_digest: CheckResult::pass("report_digest", "matched"),
            classical_signature: CheckResult::pass("classical_signature", "ed25519 ok"),
            pq_signature: CheckResult::pass("pq_signature", "mldsa65 ok"),
            policy_binding: CheckResult::pass("policy_binding", "bound"),
            ledger_receipt: if is_verified {
                CheckResult::pass("ledger_receipt", "confirmed")
            } else {
                CheckResult::not_checked("ledger_receipt", "offline")
            },
            overall_status: rel_status,
            manifest: Some(base_manifest.clone()),
            is_verified,
        };
        let ws = LoadedWorkspace {
            verification: Some(report),
            standalone_policy: Some(golden_policy()),
            ..LoadedWorkspace::default()
        };
        let expected = StudioStatus::from_release_status(rel_status);
        let html = render_screen(Screen::Release, EvidenceInputs::default(), Some(ws));
        assert!(
            html.contains(expected.label()),
            "Release screen did not render status label '{}'",
            expected.label()
        );
    }

    // Pending status via submission.txt journal without receipt.json
    let pending_dir = TempDir::new("pending-journal");
    fs::write(
        pending_dir.path().join(FILE_SUBMISSION),
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
    )
    .expect("write pending journal");
    let journal = parse_submission_journal(
        b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n",
    );
    assert!(
        matches!(journal, SubmissionJournal::Pending { .. }),
        "single valid tx hash must parse as Pending"
    );

    let pending_report = VerificationReport {
        manifest_decode: CheckResult::pass("manifest_decode", "decoded"),
        wasm_digest: CheckResult::pass("wasm_digest", "matched"),
        report_digest: CheckResult::pass("report_digest", "matched"),
        classical_signature: CheckResult::pass("classical_signature", "ok"),
        pq_signature: CheckResult::pass("pq_signature", "ok"),
        policy_binding: CheckResult::pass("policy_binding", "ok"),
        ledger_receipt: CheckResult::not_checked("ledger_receipt", "requires reconciliation"),
        overall_status: ReleaseStatus::Submitted,
        manifest: Some(base_manifest),
        is_verified: false,
    };
    let pending_ws = LoadedWorkspace {
        verification: Some(pending_report),
        submission_journal: Some(journal),
        ..LoadedWorkspace::default()
    };
    assert_eq!(
        pending_ws.overall_status(),
        StudioStatus::Pending,
        "Submitted packet with pending submission.txt and no receipt must surface Pending"
    );
    let history_html = render_screen(Screen::History, EvidenceInputs::default(), Some(pending_ws));
    assert!(
        history_html.contains("Pending")
            && history_html.contains("0123456789abcdef0123456789abcdef"),
        "History screen must show Pending badge and tx hash"
    );
}

#[test]
fn parses_receipt_event_page_and_resources_and_rejects_malformed_json() {
    let page = EventPageData::from_json_bytes(sample_event_page_json()).expect("valid event page");
    assert_eq!(page.events.len(), 1, "expected 1 event");
    assert_eq!(page.events[0].ledger, 501_150, "expected ledger 501150");

    let res =
        MldsaResourceReport::from_json_bytes(sample_resources_json()).expect("valid resources");
    assert_eq!(res.measurements.len(), 3, "expected 3 ML-DSA measurements");
    assert_eq!(
        res.measurements[1].algorithm, "ML-DSA-65",
        "expected ML-DSA-65 row"
    );

    assert!(
        EventPageData::from_json_bytes(b"{\"network\":\"Mainnet\"}").is_err(),
        "unsupported network must fail closed"
    );

    let failed_journal = parse_submission_journal(
        b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\nFAILED\n",
    );
    assert!(
        matches!(failed_journal, SubmissionJournal::Failed { .. }),
        "FAILED journal line must parse as Failed"
    );

    let bad_journal = parse_submission_journal(b"not-a-hash\n");
    assert!(
        matches!(bad_journal, SubmissionJournal::Malformed { .. }),
        "invalid hash in submission.txt must parse as Malformed"
    );

    // Standalone ReceiptRecord load
    let dir = TempDir::new("standalone-receipt");
    let receipt = ReceiptRecord {
        schema_version: METADATA_SCHEMA_VERSION,
        network: "testnet".to_owned(),
        network_id: TESTNET_ID,
        tx_hash: "aa".repeat(32),
        ledger: 654_321,
        status: ReleaseStatus::Executed,
        manifest_digest: [0x12; 32],
        new_wasm_hash: [0x34; 32],
        report_hash: [0x56; 32],
        release_seq: 3,
        policy_epoch: 1,
        target_version: 4,
        observed_wasm_hash: Some([0x34; 32]),
    };
    let rec_path = dir.path().join(FILE_RECEIPT);
    fs::write(
        &rec_path,
        receipt.to_canonical_json().expect("receipt json"),
    )
    .expect("write receipt");
    let ws = load_workspace(&EvidenceInputs {
        primary: rec_path.display().to_string(),
        ..EvidenceInputs::default()
    });
    assert_eq!(
        ws.overall_status(),
        StudioStatus::ImportedReceipt,
        "standalone receipt cannot establish execution"
    );
    assert_eq!(ws.release_history[0].status, StudioStatus::ImportedReceipt);
    let history = render_screen(Screen::History, EvidenceInputs::default(), Some(ws));
    assert!(history.contains("Imported receipt"));
    let _ = verify_packet_offline(dir.path());
}

#[test]
fn export_html_is_deterministic_and_excludes_private_paths_and_freeform_details() {
    let dir = TempDir::new("export-deterministic");
    let diff = sample_diff_report([0x10; 32], [0x20; 32], EvidenceVerdict::Failed);
    let report_path = dir.path().join("secret-local-path-report.json");
    fs::write(&report_path, diff.to_canonical_json().expect("json")).expect("write report");

    let html_a = export_html(&report_path).expect("export first");
    let html_b = export_html(&report_path).expect("export second");
    assert_eq!(html_a, html_b, "export_html output must be byte-identical");
    assert!(
        !html_a.contains("secret-local-path-report.json"),
        "public HTML export must not leak local filesystem paths"
    );
    assert!(
        !html_a.contains("buggy-v2 skipped require_auth()"),
        "public HTML export must not leak free-form scenario detail text"
    );
    assert!(
        html_a.contains("Unsigned comparison") && html_a.contains("Failed"),
        "public HTML export must render verdict and digest summary"
    );
}

fn build_command_center_fixture() -> (EvidenceInputs, LoadedWorkspace) {
    let policy = golden_policy();
    let manifest = ManifestView::from_manifest(
        &ReleaseManifestV1::decode_bytes(golden_manifest_bytes()).expect("decode golden"),
    );
    let scenarios = (0..9)
        .map(|idx| ScenarioResult {
            id: format!("scenario_{idx}"),
            description: "deterministic behavioral check".to_owned(),
            expected: "Ok".to_owned(),
            actual_baseline: "Ok".to_owned(),
            actual_candidate: "Ok".to_owned(),
            status: ScenarioStatus::Pass,
            detail: None,
        })
        .collect();
    let mut diff = sample_diff_report(
        policy.current_wasm_hash,
        manifest.new_wasm_hash,
        EvidenceVerdict::Passed,
    );
    diff.scenarios = scenarios;

    let receipt = ReceiptRecord {
        schema_version: METADATA_SCHEMA_VERSION,
        network: "testnet".to_owned(),
        network_id: TESTNET_ID,
        tx_hash: "4ce27d28cf7154439693bcd15e5613e5ba0f04418f20df87547da72f565baa12".to_owned(),
        ledger: 6_405_595,
        status: ReleaseStatus::Executed,
        manifest_digest: [0x11; 32],
        new_wasm_hash: manifest.new_wasm_hash,
        report_hash: manifest.report_hash,
        release_seq: manifest.release_seq,
        policy_epoch: manifest.policy_epoch,
        target_version: manifest.target_version,
        observed_wasm_hash: Some(manifest.new_wasm_hash),
    };

    let report = VerificationReport {
        manifest_decode: CheckResult::pass("manifest_decode", "decoded"),
        wasm_digest: CheckResult::pass("wasm_digest", "matched"),
        report_digest: CheckResult::pass("report_digest", "matched"),
        classical_signature: CheckResult::pass("classical_signature", "ed25519 ok"),
        pq_signature: CheckResult::pass("pq_signature", "mldsa65 ok"),
        policy_binding: CheckResult::pass("policy_binding", "bound"),
        ledger_receipt: CheckResult::not_checked("ledger_receipt", "offline"),
        overall_status: ReleaseStatus::Executed,
        manifest: Some(manifest),
        is_verified: false,
    };

    let mut packet = ReleasePacket::from_manifest(
        ReleaseManifestV1::decode_bytes(golden_manifest_bytes()).expect("decode golden"),
    );
    packet.report = Some(diff);
    packet.policy_public = Some(policy);
    packet.receipt = Some(receipt);

    let inputs = EvidenceInputs {
        primary: "/home/operator/evidence/demo-v2-packet".to_owned(),
        ..EvidenceInputs::default()
    };
    let ws = LoadedWorkspace {
        inputs: inputs.clone(),
        packet_dir: Some(inputs.primary.clone()),
        packet: Some(packet),
        verification: Some(report),
        ..LoadedWorkspace::default()
    };
    (inputs, ws)
}

#[test]
fn command_center_renders_hybrid_authorization_and_offline_receipt_honestly() {
    let (inputs, ws) = build_command_center_fixture();
    let html = render_screen(Screen::Overview, inputs, Some(ws));

    assert!(
        html.contains("Command Center"),
        "missing Command Center title"
    );
    assert!(
        html.contains("Local evidence only · Live ledger reconciliation required"),
        "missing slim amber offline notice"
    );
    assert!(
        html.contains("Tested (9/9)"),
        "missing Tested (9/9) pipeline step"
    );
    assert!(
        html.contains("Hybrid authorization"),
        "missing Hybrid authorization hero"
    );
    assert!(
        html.contains("AND policy") && html.contains("Policy binding"),
        "missing policy indicators"
    );
    assert!(
        html.contains("Ed25519") && html.contains("ML-DSA-65"),
        "missing algorithm captions"
    );
    assert!(html.contains("6405595"), "missing recorded ledger 6405595");
    assert!(
        html.contains("Receipt recorded"),
        "missing Receipt recorded badge"
    );
    assert!(
        html.contains("Live status — Not checked"),
        "missing offline live-status badge"
    );
    assert!(
        html.contains("Canonical manifest")
            && html.contains("Differential report")
            && html.contains("Signatures")
            && html.contains("Recorded receipt"),
        "missing evidence artifact rows"
    );
    assert!(
        !html.contains("Live status — Verified") && !html.contains("is_verified = true"),
        "offline Command Center must never claim live verification"
    );
}

#[test]
fn stored_policy_snapshot_labels_do_not_claim_live_chain_state() {
    let (inputs, workspace) = build_command_center_fixture();
    for (screen, expected) in [
        (
            Screen::Overview,
            &["Snapshot freeze state", "Not frozen in snapshot"][..],
        ),
        (
            Screen::Explorer,
            &[
                "Policy snapshot version",
                "Not frozen in snapshot",
                "Policy snapshot executable",
            ][..],
        ),
        (
            Screen::Policy,
            &[
                "Snapshot version",
                "Snapshot WASM hash",
                "Snapshot freeze state",
                "Not frozen in snapshot",
            ][..],
        ),
    ] {
        let html = render_screen(screen, inputs.clone(), Some(workspace.clone()));
        for label in expected {
            assert!(html.contains(label), "{screen:?} missing label {label:?}");
        }
        assert!(
            !html.contains("Active"),
            "{screen:?} must not call a stored snapshot active"
        );
        assert!(
            !html.contains("Current WASM hash"),
            "{screen:?} must not call a stored snapshot current"
        );
    }
}

#[test]
fn command_center_labels_signature_outcomes_without_implying_live_success() {
    let (inputs, workspace) = build_command_center_fixture();
    let signed = render_screen(Screen::Overview, inputs.clone(), Some(workspace.clone()));
    assert!(signed.contains("state-authorized"));
    assert!(signed.contains("Ed25519 · Passed") && signed.contains("ML-DSA-65 · Passed"));
    assert!(signed.contains("Passed offline") && signed.contains("Recorded hash"));

    for (check, state, label) in [
        (
            CheckResult::fail("pq_signature", "invalid"),
            "state-rejected",
            "Failed",
        ),
        (
            CheckResult::not_checked("pq_signature", "missing"),
            "state-pending",
            "Not checked",
        ),
    ] {
        let mut workspace = workspace.clone();
        workspace
            .verification
            .as_mut()
            .expect("fixture report")
            .pq_signature = check;
        workspace.submission_journal = Some(SubmissionJournal::Pending {
            tx_hash: "a".repeat(64),
        });
        let html = render_screen(Screen::Overview, inputs.clone(), Some(workspace));
        assert!(html.contains(state) && !html.contains("state-authorized"));
        assert!(html.contains(&format!("ML-DSA-65 · {label}")));
        assert!(html.contains("Broadcast hash recorded; finality unconfirmed"));
        assert!(!html.contains("Live status — Verified"));
    }
}

#[test]
fn phase2_screens_render_consistent_visuals_and_valid_explorer_links() {
    let (inputs, mut ws) = build_command_center_fixture();
    ws.interface_report = Some(sample_interface_report(
        ws.active_policy().expect("policy").current_wasm_hash,
        ws.manifest().expect("manifest").new_wasm_hash,
        InterfaceCompatibility::Compatible,
    ));
    ws.resource_report =
        Some(MldsaResourceReport::from_json_bytes(sample_resources_json()).expect("resources"));
    ws.event_pages
        .push(EventPageData::from_json_bytes(sample_event_page_json()).expect("events"));

    for screen in Screen::ALL {
        let html = render_screen(screen, inputs.clone(), Some(ws.clone()));
        // Never nest interactive copy buttons inside <a> explorer links.
        assert!(
            !html.contains("<a ")
                || !html.contains("copy-hash\"/><") && !html.contains("</a></button>"),
            "screen {screen:?} rendered malformed nested button/link markup"
        );
        // Check that no <a> element wraps a copy-hash button.
        let mut rest = html.as_str();
        while let Some(a_start) = rest.find("<a ") {
            let after_a = &rest[a_start..];
            if let Some(a_end) = after_a.find("</a>") {
                let anchor_slice = &after_a[..a_end];
                assert!(
                    !anchor_slice.contains("<button"),
                    "screen {screen:?} nested <button> inside <a>: {anchor_slice}"
                );
                rest = &after_a[a_end + 4..];
            } else {
                break;
            }
        }
    }

    let explorer_html = render_screen(Screen::Explorer, inputs.clone(), Some(ws.clone()));
    assert!(
        explorer_html.contains("Executable WASM commitment chain")
            && explorer_html.contains("Matches"),
        "Explorer should render WASM commitment chain and match badge"
    );

    let comparison_html = render_screen(Screen::Comparison, inputs.clone(), Some(ws.clone()));
    assert!(
        comparison_html.contains("Scenario outcome distribution")
            && comparison_html.contains("+128 B"),
        "Comparison should render scenario distribution bar and byte delta"
    );

    let quantum_html = render_screen(Screen::Quantum, inputs.clone(), Some(ws.clone()));
    assert!(
        quantum_html.contains("Active V1 gate")
            && quantum_html.contains("Hybrid AND-gate assembly")
            && quantum_html.contains("2553272"),
        "Quantum should render host metering bars and hybrid assembly"
    );

    let policy_html = render_screen(Screen::Policy, inputs.clone(), Some(ws.clone()));
    assert!(
        policy_html.contains("Classical Ed25519") && policy_html.contains("Post-quantum ML-DSA-65"),
        "Policy should render split classical and post-quantum key cards"
    );

    let verification_html = render_screen(Screen::Verification, inputs.clone(), Some(ws.clone()));
    assert!(
        verification_html.contains("Recomputed digest commitments")
            && verification_html.contains("Seven-check verification ledger"),
        "Verification should render 7-check ledger and digest comparison rows"
    );

    let history_html = render_screen(Screen::History, inputs, Some(ws));
    assert!(
        history_html.contains("Matches approved")
            && history_html.contains("https://stellar.expert/explorer/testnet/tx/4ce27d28cf7154439693bcd15e5613e5ba0f04418f20df87547da72f565baa12"),
        "History should render receipt WASM match and explorer link"
    );
}
