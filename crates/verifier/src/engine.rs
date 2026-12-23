//! Fail-closed verification engine for portable release packets and ledger receipts.

use std::fs;
use std::io::ErrorKind;
use std::path::Path;

use chivyxgurad_crypto::{
    compute_ed25519_key_id, compute_key_rotation_commitment, compute_mldsa65_key_id,
    compute_network_id, compute_reviewer_attestation_message, sha256, verify_ed25519_strict,
    verify_mldsa65,
};
use chivyxgurad_evidence::metadata::{PolicyAuthorization, ReplacementKeys};
use chivyxgurad_evidence::packet::{
    FILE_BUILD_INFO, FILE_CANDIDATE_WASM, FILE_CLASSICAL_SIG, FILE_MANIFEST_BIN,
    FILE_POLICY_AUTHORIZATION, FILE_POLICY_PUBLIC, FILE_PQ_SIG, FILE_RECEIPT, FILE_REPORT_JSON,
    FILE_SUBMISSION, read_bounded_file,
};
use chivyxgurad_evidence::{
    BuildInfo, CLASSICAL_SIG_BYTES, DiffReport, EvidenceError, MANIFEST_BIN_BYTES,
    MAX_JSON_METADATA_BYTES, MAX_REPORT_BYTES, MAX_WASM_BYTES, ManifestView, PQ_SIG_BYTES,
    PolicyPublic, ReceiptRecord, ReleaseStatus, ScenarioStatus,
};
use chivyxgurad_protocol::{
    Digest32, ED25519_SIG_LEN, EvidenceVerdict, MLDSA65_SIG_LEN, OperationKind, ReleaseManifestV1,
};
use chivyxgurad_stellar::{StellarNetwork, TxFinalStatus, TxOutcome};

use crate::error::VerifierError;
use crate::report::{CheckResult, CheckStatus, VerificationReport};

/// Verifies a release packet directory offline without querying a live Stellar RPC node.
///
/// Offline verification validates the canonical 340-byte manifest, `candidate.wasm` digest,
/// `report.json` raw and canonical digests, strict Ed25519 signature, pure FIPS 204 ML-DSA-65
/// signature, `policy-public.json` bindings, and any stored `receipt.json` consistency.
///
/// Without a live [`TxOutcome`], offline verification never sets `is_verified = true` and never
/// returns [`ReleaseStatus::Verified`]; complete valid packets return [`ReleaseStatus::Ready`]
/// (or [`ReleaseStatus::Executed`] when a consistent `receipt.json` is stored).
///
/// # Errors
///
/// Returns [`VerifierError`] if `packet_dir` is missing/not a directory, any packet file is a
/// symlink or non-regular file, or any file exceeds its bounded maximum size.
pub fn verify_packet_offline(packet_dir: &Path) -> Result<VerificationReport, VerifierError> {
    verify_packet_with_policy_and_receipt(packet_dir, None, None)
}

/// Verifies a release packet directory together with an optional observed live [`TxOutcome`].
///
/// Reaches [`ReleaseStatus::Verified`] and `is_verified = true` only when every offline check
/// passes and `observed` supplies a finalized transaction at or before expiry, a matching
/// target release-execution event carrying the manifest digest, and the approved executable hash.
/// The caller must supply observations from the configured network's trusted RPC.
///
/// # Errors
///
/// Returns [`VerifierError`] if `packet_dir` is missing/not a directory, any packet file is a
/// symlink or non-regular file, or any file exceeds its bounded maximum size.
pub fn verify_packet_with_receipt(
    packet_dir: &Path,
    observed: Option<&TxOutcome>,
) -> Result<VerificationReport, VerifierError> {
    verify_packet_with_policy_and_receipt(packet_dir, None, observed)
}

/// Verifies a release packet directory against an optional pinned [`PolicyPublic`] and an
/// optional live [`TxOutcome`].
///
/// When both `expected_policy` and `policy-public.json` are present, both must agree identically
/// or `policy_binding` fails closed.
///
/// # Errors
///
/// Returns [`VerifierError`] if `packet_dir` is missing/not a directory, any packet file is a
/// symlink or non-regular file, or any file exceeds its bounded maximum size.
pub fn verify_packet_with_policy_and_receipt(
    packet_dir: &Path,
    expected_policy: Option<&PolicyPublic>,
    observed: Option<&TxOutcome>,
) -> Result<VerificationReport, VerifierError> {
    ensure_packet_dir(packet_dir)?;
    let artifacts = load_packet_artifacts(packet_dir)?;

    let (manifest_decode, decoded_manifest, manifest_digest, manifest_presence) =
        verify_manifest(artifacts.manifest_bytes.as_deref());
    let (packet_policy, policy_parse_err) = parse_policy(artifacts.policy_bytes.as_deref());
    let (packet_receipt, receipt_parse_err) = parse_receipt(artifacts.receipt_bytes.as_deref());

    let wasm_digest = verify_wasm(
        decoded_manifest.as_ref(),
        artifacts.candidate_wasm.as_deref(),
        artifacts.build_info_bytes.as_deref(),
    );

    let report_outcome =
        verify_report(decoded_manifest.as_ref(), artifacts.report_bytes.as_deref());

    let active_policy = resolve_active_policy(
        packet_policy.as_ref(),
        expected_policy,
        policy_parse_err.as_deref(),
    );

    let classical_signature = verify_classical_sig(
        decoded_manifest.as_ref(),
        artifacts.manifest_bytes.as_deref(),
        artifacts.classical_sig_bytes.as_deref(),
        active_policy.policy,
        active_policy.unavailable_reason.as_deref(),
    );

    let pq_signature = verify_pq_sig(
        decoded_manifest.as_ref(),
        artifacts.manifest_bytes.as_deref(),
        artifacts.pq_sig_bytes.as_deref(),
        active_policy.policy,
        active_policy.unavailable_reason.as_deref(),
    );

    let receipt_indicates_executed = packet_receipt
        .as_ref()
        .is_some_and(|r| matches!(r.status, ReleaseStatus::Executed | ReleaseStatus::Verified));
    let observed_succeeded =
        observed.is_some_and(|tx| matches!(tx.final_status, TxFinalStatus::Success));
    let exec_evidence = if receipt_indicates_executed || observed_succeeded {
        ExecutionEvidence::Executed
    } else {
        ExecutionEvidence::PreExecution
    };

    let policy_outcome = check_packet_authorization(
        decoded_manifest.as_ref(),
        &active_policy,
        exec_evidence,
        artifacts.authorization_bytes.as_deref(),
    );

    let ledger_receipt = verify_ledger_receipt(
        decoded_manifest.as_ref(),
        manifest_digest,
        packet_receipt.as_ref(),
        receipt_parse_err.as_deref(),
        observed,
        artifacts.journal.as_deref(),
    );

    let all_seven_passed = manifest_decode.status.is_pass()
        && wasm_digest.status.is_pass()
        && report_outcome.check.status.is_pass()
        && classical_signature.status.is_pass()
        && pq_signature.status.is_pass()
        && policy_outcome.check.status.is_pass()
        && ledger_receipt.status.is_pass();

    let is_verified = all_seven_passed
        && observed.is_some_and(|tx| {
            tx.is_confirmed_success()
                && tx.observed_wasm_hash == decoded_manifest.as_ref().map(|m| m.new_wasm_hash)
        });

    let overall_status = compute_overall_status(&StatusInputs {
        submission_recorded: artifacts.journal.is_some(),
        manifest_presence,
        manifest_decode: manifest_decode.status,
        wasm_digest: wasm_digest.status,
        report_digest: report_outcome.check.status,
        report_failure: report_outcome.failure,
        classical_signature: classical_signature.status,
        pq_signature: pq_signature.status,
        policy_binding: policy_outcome.check.status,
        policy_failure: policy_outcome.failure,
        ledger_receipt: ledger_receipt.status,
        packet_receipt: packet_receipt.as_ref(),
        observed,
        outcome_verified: if is_verified {
            VerificationVerdict::Verified
        } else {
            VerificationVerdict::NotVerified
        },
    });

    Ok(VerificationReport {
        manifest_decode,
        wasm_digest,
        report_digest: report_outcome.check,
        classical_signature,
        pq_signature,
        policy_binding: policy_outcome.check,
        ledger_receipt,
        overall_status,
        manifest: decoded_manifest.as_ref().map(ManifestView::from_manifest),
        is_verified,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ManifestPresence {
    Present,
    Missing,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExecutionEvidence {
    PreExecution,
    Executed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReportFailureKind {
    None,
    Tampered,
    TestsFailed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PolicyFailureKind {
    None,
    VerdictOnly,
    Hard,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VerificationVerdict {
    Verified,
    NotVerified,
}

struct PacketArtifacts {
    journal: Option<Vec<u8>>,
    manifest_bytes: Option<Vec<u8>>,
    report_bytes: Option<Vec<u8>>,
    candidate_wasm: Option<Vec<u8>>,
    classical_sig_bytes: Option<Vec<u8>>,
    pq_sig_bytes: Option<Vec<u8>>,
    policy_bytes: Option<Vec<u8>>,
    receipt_bytes: Option<Vec<u8>>,
    build_info_bytes: Option<Vec<u8>>,
    authorization_bytes: Option<Vec<u8>>,
}

struct ActivePolicy<'a> {
    policy: Option<&'a PolicyPublic>,
    unavailable_reason: Option<String>,
}

struct ReportOutcome {
    check: CheckResult,
    failure: ReportFailureKind,
}

struct PolicyOutcome {
    check: CheckResult,
    failure: PolicyFailureKind,
}

struct StatusInputs<'a> {
    submission_recorded: bool,
    manifest_presence: ManifestPresence,
    manifest_decode: CheckStatus,
    wasm_digest: CheckStatus,
    report_digest: CheckStatus,
    report_failure: ReportFailureKind,
    classical_signature: CheckStatus,
    pq_signature: CheckStatus,
    policy_binding: CheckStatus,
    policy_failure: PolicyFailureKind,
    ledger_receipt: CheckStatus,
    packet_receipt: Option<&'a ReceiptRecord>,
    observed: Option<&'a TxOutcome>,
    outcome_verified: VerificationVerdict,
}

fn ensure_packet_dir(packet_dir: &Path) -> Result<(), VerifierError> {
    let meta = match fs::symlink_metadata(packet_dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(VerifierError::InvalidPacketDirectory {
                path: packet_dir.display().to_string(),
                reason: "directory does not exist".to_owned(),
            });
        }
        Err(err) => return Err(VerifierError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(VerifierError::Evidence(EvidenceError::InsecureFileType {
            path: packet_dir.display().to_string(),
        }));
    }
    if !meta.is_dir() {
        return Err(VerifierError::InvalidPacketDirectory {
            path: packet_dir.display().to_string(),
            reason: "path is not a directory".to_owned(),
        });
    }
    Ok(())
}

fn load_optional_bounded(
    dir: &Path,
    filename: &str,
    max_bytes: usize,
) -> Result<Option<Vec<u8>>, VerifierError> {
    let path = dir.join(filename);
    match fs::symlink_metadata(&path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(VerifierError::Evidence(EvidenceError::InsecureFileType {
                    path: path.display().to_string(),
                }));
            }
            Ok(Some(read_bounded_file(&path, max_bytes)?))
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) => Err(VerifierError::Io(err)),
    }
}

fn load_packet_artifacts(dir: &Path) -> Result<PacketArtifacts, VerifierError> {
    Ok(PacketArtifacts {
        journal: load_optional_bounded(dir, FILE_SUBMISSION, 80)?,
        manifest_bytes: load_optional_bounded(dir, FILE_MANIFEST_BIN, MAX_JSON_METADATA_BYTES)?,
        report_bytes: load_optional_bounded(dir, FILE_REPORT_JSON, MAX_REPORT_BYTES)?,
        candidate_wasm: load_optional_bounded(dir, FILE_CANDIDATE_WASM, MAX_WASM_BYTES)?,
        classical_sig_bytes: load_optional_bounded(
            dir,
            FILE_CLASSICAL_SIG,
            MAX_JSON_METADATA_BYTES,
        )?,
        pq_sig_bytes: load_optional_bounded(dir, FILE_PQ_SIG, MAX_JSON_METADATA_BYTES)?,
        policy_bytes: load_optional_bounded(dir, FILE_POLICY_PUBLIC, MAX_JSON_METADATA_BYTES)?,
        receipt_bytes: load_optional_bounded(dir, FILE_RECEIPT, MAX_JSON_METADATA_BYTES)?,
        build_info_bytes: load_optional_bounded(dir, FILE_BUILD_INFO, MAX_JSON_METADATA_BYTES)?,
        authorization_bytes: load_optional_bounded(
            dir,
            FILE_POLICY_AUTHORIZATION,
            MAX_JSON_METADATA_BYTES,
        )?,
    })
}

fn verify_manifest(
    manifest_bytes: Option<&[u8]>,
) -> (
    CheckResult,
    Option<ReleaseManifestV1>,
    Option<Digest32>,
    ManifestPresence,
) {
    let Some(bytes) = manifest_bytes else {
        return (
            CheckResult::fail("manifest_decode", "missing required manifest.bin"),
            None,
            None,
            ManifestPresence::Missing,
        );
    };

    if bytes.len() != MANIFEST_BIN_BYTES {
        return (
            CheckResult::fail(
                "manifest_decode",
                format!(
                    "manifest.bin must be exactly {MANIFEST_BIN_BYTES} bytes, got {}",
                    bytes.len()
                ),
            ),
            None,
            None,
            ManifestPresence::Present,
        );
    }

    match ReleaseManifestV1::decode_bytes(bytes) {
        Ok(decoded) => {
            let digest = sha256(bytes);
            (
                CheckResult::pass(
                    "manifest_decode",
                    format!(
                        "decoded {MANIFEST_BIN_BYTES}-byte ReleaseManifestV1 (digest {})",
                        hex::encode(digest.0)
                    ),
                ),
                Some(decoded),
                Some(digest),
                ManifestPresence::Present,
            )
        }
        Err(err) => (
            CheckResult::fail(
                "manifest_decode",
                format!("invalid canonical manifest: {err}"),
            ),
            None,
            None,
            ManifestPresence::Present,
        ),
    }
}

fn parse_policy(policy_bytes: Option<&[u8]>) -> (Option<PolicyPublic>, Option<String>) {
    let Some(bytes) = policy_bytes else {
        return (None, None);
    };
    match PolicyPublic::from_json_bytes(bytes) {
        Ok(policy) => (Some(policy), None),
        Err(err) => (None, Some(err.to_string())),
    }
}

fn parse_receipt(receipt_bytes: Option<&[u8]>) -> (Option<ReceiptRecord>, Option<String>) {
    let Some(bytes) = receipt_bytes else {
        return (None, None);
    };
    match ReceiptRecord::from_json_bytes(bytes) {
        Ok(receipt) => (Some(receipt), None),
        Err(err) => (None, Some(err.to_string())),
    }
}

fn resolve_active_policy<'a>(
    packet_policy: Option<&'a PolicyPublic>,
    expected_policy: Option<&'a PolicyPublic>,
    policy_parse_err: Option<&str>,
) -> ActivePolicy<'a> {
    if let Some(err) = policy_parse_err {
        return ActivePolicy {
            policy: None,
            unavailable_reason: Some(format!("invalid policy-public.json: {err}")),
        };
    }

    match (packet_policy, expected_policy) {
        (Some(pkt), Some(exp)) if pkt != exp => ActivePolicy {
            policy: None,
            unavailable_reason: Some(
                "packet policy-public.json does not match expected pinned policy".to_owned(),
            ),
        },
        (Some(pkt), _) => ActivePolicy {
            policy: Some(pkt),
            unavailable_reason: None,
        },
        (None, Some(exp)) => ActivePolicy {
            policy: Some(exp),
            unavailable_reason: None,
        },
        (None, None) => ActivePolicy {
            policy: None,
            unavailable_reason: None,
        },
    }
}

fn verify_wasm(
    manifest: Option<&ReleaseManifestV1>,
    candidate_wasm: Option<&[u8]>,
    build_info_bytes: Option<&[u8]>,
) -> CheckResult {
    let Some(manifest) = manifest else {
        return CheckResult::not_checked(
            "wasm_digest",
            "skipped because manifest.bin failed to decode",
        );
    };
    if manifest.operation != OperationKind::ContractUpgrade && candidate_wasm.is_none() {
        return if manifest.build_commitment == Digest32::zero()
            && build_info_bytes.is_none()
            && manifest.new_wasm_hash == manifest.expected_prev_wasm_hash
        {
            CheckResult::pass(
                "wasm_digest",
                "policy-only operation leaves the executable unchanged",
            )
        } else {
            CheckResult::fail(
                "wasm_digest",
                "unexpected executable or build change in policy-only operation",
            )
        };
    }
    let Some(wasm) = candidate_wasm else {
        return CheckResult::not_checked("wasm_digest", "candidate.wasm is not present in packet");
    };
    match (
        manifest.build_commitment == Digest32::zero(),
        build_info_bytes,
    ) {
        (false, None) => {
            return CheckResult::fail("wasm_digest", "signed build-info.json is missing");
        }
        (true, Some(_)) => {
            return CheckResult::fail(
                "wasm_digest",
                "build-info.json is not bound by the manifest",
            );
        }
        (false, Some(bytes)) if sha256(bytes) != manifest.build_commitment => {
            return CheckResult::fail(
                "wasm_digest",
                "build-info.json sha256 does not match manifest.build_commitment",
            );
        }
        _ => {}
    }
    let actual = sha256(wasm);
    if actual != manifest.new_wasm_hash {
        return CheckResult::fail(
            "wasm_digest",
            format!(
                "candidate.wasm sha256 {} does not match manifest.new_wasm_hash {}",
                hex::encode(actual.0),
                hex::encode(manifest.new_wasm_hash.as_bytes())
            ),
        );
    }

    if let Some(bi_bytes) = build_info_bytes {
        let build_info = match BuildInfo::from_json_bytes(bi_bytes) {
            Ok(info) => info,
            Err(err) => {
                return CheckResult::fail(
                    "wasm_digest",
                    format!("build-info.json failed validation: {err}"),
                );
            }
        };
        if build_info.artifact_sha256 != actual.0 {
            return CheckResult::fail(
                "wasm_digest",
                "build-info.json artifact_sha256 does not match candidate.wasm",
            );
        }
        if build_info.target_triple != "wasm32v1-none" {
            return CheckResult::fail(
                "wasm_digest",
                "build-info.json target_triple is not wasm32v1-none",
            );
        }
    }

    CheckResult::pass(
        "wasm_digest",
        format!(
            "candidate.wasm sha256 matches manifest.new_wasm_hash ({})",
            hex::encode(actual.0)
        ),
    )
}

fn verify_report(
    manifest: Option<&ReleaseManifestV1>,
    report_bytes: Option<&[u8]>,
) -> ReportOutcome {
    let Some(manifest) = manifest else {
        return ReportOutcome {
            check: CheckResult::not_checked(
                "report_digest",
                "skipped because manifest.bin failed to decode",
            ),
            failure: ReportFailureKind::None,
        };
    };
    if manifest.operation != OperationKind::ContractUpgrade {
        return if report_bytes.is_some() {
            report_tampered("policy-only operation cannot include a differential report")
        } else {
            ReportOutcome {
                check: CheckResult::pass(
                    "report_digest",
                    "no differential report required for this policy-only operation",
                ),
                failure: ReportFailureKind::None,
            }
        };
    }
    let Some(raw_bytes) = report_bytes else {
        return ReportOutcome {
            check: CheckResult::not_checked(
                "report_digest",
                "report.json is not present in packet",
            ),
            failure: ReportFailureKind::None,
        };
    };

    let raw_hash = sha256(raw_bytes);
    if raw_hash != manifest.report_hash {
        return report_tampered(format!(
            "raw report.json sha256 {} does not match manifest.report_hash {}",
            hex::encode(raw_hash.0),
            hex::encode(manifest.report_hash.as_bytes())
        ));
    }

    let report = match DiffReport::from_json_bytes(raw_bytes) {
        Ok(report) => report,
        Err(err) => return report_tampered(format!("invalid report.json: {err}")),
    };

    let canonical_hash = match report.compute_report_hash() {
        Ok(hash) => hash,
        Err(err) => return report_tampered(format!("canonical report hashing failed: {err}")),
    };
    if canonical_hash != manifest.report_hash {
        return report_tampered(format!(
            "canonical report_hash {} does not match manifest.report_hash {}",
            hex::encode(canonical_hash.0),
            hex::encode(manifest.report_hash.as_bytes())
        ));
    }

    validate_report_contents(&report, manifest, canonical_hash)
}

fn validate_report_contents(
    report: &DiffReport,
    manifest: &ReleaseManifestV1,
    canonical_hash: Digest32,
) -> ReportOutcome {
    if report.baseline_wasm_hash != manifest.expected_prev_wasm_hash.0 {
        return report_tampered("report baseline does not match the expected previous WASM");
    }
    if report.scenarios.is_empty() {
        return report_tampered("report contains no scenarios");
    }
    if report.candidate_wasm_hash != manifest.new_wasm_hash.0 {
        return report_tampered(
            "report.json candidate_wasm_hash does not match manifest.new_wasm_hash",
        );
    }

    if report.verdict != manifest.verdict {
        return report_tampered("report.json verdict does not match manifest.verdict");
    }

    let has_failed_scenario = report
        .scenarios
        .iter()
        .any(|s| matches!(s.status, ScenarioStatus::Fail | ScenarioStatus::Error));
    if has_failed_scenario
        || matches!(
            report.verdict,
            EvidenceVerdict::Failed | EvidenceVerdict::Incomplete
        )
    {
        return ReportOutcome {
            check: CheckResult::fail(
                "report_digest",
                "differential test report contains failed or incomplete scenarios",
            ),
            failure: ReportFailureKind::TestsFailed,
        };
    }

    if manifest.operation == OperationKind::ContractUpgrade
        && report.verdict != EvidenceVerdict::Passed
    {
        return ReportOutcome {
            check: CheckResult::fail(
                "report_digest",
                "contract upgrade requires EvidenceVerdict::Passed in report.json",
            ),
            failure: ReportFailureKind::TestsFailed,
        };
    }

    ReportOutcome {
        check: CheckResult::pass(
            "report_digest",
            format!(
                "report.json raw and canonical digests match manifest.report_hash ({})",
                hex::encode(canonical_hash.0)
            ),
        ),
        failure: ReportFailureKind::None,
    }
}

fn report_tampered(detail: impl Into<String>) -> ReportOutcome {
    ReportOutcome {
        check: CheckResult::fail("report_digest", detail),
        failure: ReportFailureKind::Tampered,
    }
}

fn verify_classical_sig(
    manifest: Option<&ReleaseManifestV1>,
    manifest_bytes: Option<&[u8]>,
    sig_bytes: Option<&[u8]>,
    policy: Option<&PolicyPublic>,
    policy_unavailable_reason: Option<&str>,
) -> CheckResult {
    let (Some(manifest), Some(raw_manifest)) = (manifest, manifest_bytes) else {
        return CheckResult::not_checked(
            "classical_signature",
            "skipped because manifest.bin failed to decode",
        );
    };
    let Some(sig_slice) = sig_bytes else {
        return CheckResult::not_checked(
            "classical_signature",
            "classical-signature.bin is not present in packet",
        );
    };

    let sig: [u8; ED25519_SIG_LEN] = match sig_slice.try_into() {
        Ok(arr) => arr,
        Err(_) => {
            return CheckResult::fail(
                "classical_signature",
                format!(
                    "classical-signature.bin must be exactly {CLASSICAL_SIG_BYTES} bytes, got {}",
                    sig_slice.len()
                ),
            );
        }
    };

    if let Some(reason) = policy_unavailable_reason {
        return CheckResult::fail(
            "classical_signature",
            format!("cannot authenticate Ed25519 signer: {reason}"),
        );
    }

    let Some(policy) = policy else {
        return CheckResult::not_checked(
            "classical_signature",
            "policy-public.json is not present to supply Ed25519 public key",
        );
    };

    if compute_ed25519_key_id(&policy.classical_pubkey) != manifest.classical_key_id {
        return CheckResult::fail(
            "classical_signature",
            "policy Ed25519 public key does not derive manifest.classical_key_id",
        );
    }

    match verify_ed25519_strict(&policy.classical_pubkey, raw_manifest, &sig) {
        Ok(()) => CheckResult::pass(
            "classical_signature",
            format!(
                "strict Ed25519 signature verified for key_id {}",
                hex::encode(manifest.classical_key_id.as_bytes())
            ),
        ),
        Err(err) => CheckResult::fail(
            "classical_signature",
            format!("strict Ed25519 verification failed: {err}"),
        ),
    }
}

fn verify_pq_sig(
    manifest: Option<&ReleaseManifestV1>,
    manifest_bytes: Option<&[u8]>,
    sig_bytes: Option<&[u8]>,
    policy: Option<&PolicyPublic>,
    policy_unavailable_reason: Option<&str>,
) -> CheckResult {
    let (Some(manifest), Some(raw_manifest)) = (manifest, manifest_bytes) else {
        return CheckResult::not_checked(
            "pq_signature",
            "skipped because manifest.bin failed to decode",
        );
    };
    let Some(sig_slice) = sig_bytes else {
        return CheckResult::not_checked(
            "pq_signature",
            "pq-signature.bin is not present in packet",
        );
    };

    let sig: [u8; MLDSA65_SIG_LEN] = match sig_slice.try_into() {
        Ok(arr) => arr,
        Err(_) => {
            return CheckResult::fail(
                "pq_signature",
                format!(
                    "pq-signature.bin must be exactly {PQ_SIG_BYTES} bytes, got {}",
                    sig_slice.len()
                ),
            );
        }
    };

    if let Some(reason) = policy_unavailable_reason {
        return CheckResult::fail(
            "pq_signature",
            format!("cannot authenticate ML-DSA-65 signer: {reason}"),
        );
    }

    let Some(policy) = policy else {
        return CheckResult::not_checked(
            "pq_signature",
            "policy-public.json is not present to supply ML-DSA-65 public key",
        );
    };

    if compute_mldsa65_key_id(&policy.pq_pubkey) != manifest.pq_key_id {
        return CheckResult::fail(
            "pq_signature",
            "policy ML-DSA-65 public key does not derive manifest.pq_key_id",
        );
    }

    match verify_mldsa65(&policy.pq_pubkey, raw_manifest, &sig) {
        Ok(()) => CheckResult::pass(
            "pq_signature",
            format!(
                "pure FIPS 204 ML-DSA-65 signature verified for key_id {}",
                hex::encode(manifest.pq_key_id.as_bytes())
            ),
        ),
        Err(err) => CheckResult::fail(
            "pq_signature",
            format!("ML-DSA-65 verification failed: {err}"),
        ),
    }
}

fn check_packet_authorization(
    manifest: Option<&ReleaseManifestV1>,
    active_policy: &ActivePolicy<'_>,
    exec_evidence: ExecutionEvidence,
    authorization_bytes: Option<&[u8]>,
) -> PolicyOutcome {
    match authorization_bytes
        .map(PolicyAuthorization::from_json_bytes)
        .transpose()
    {
        Ok(authorization) => verify_policy_binding(
            manifest,
            active_policy,
            exec_evidence,
            authorization.as_ref(),
        ),
        Err(error) => policy_hard_fail(format!("invalid policy authorization evidence: {error}")),
    }
}

fn verify_policy_binding(
    manifest: Option<&ReleaseManifestV1>,
    active_policy: &ActivePolicy<'_>,
    exec_evidence: ExecutionEvidence,
    authorization: Option<&PolicyAuthorization>,
) -> PolicyOutcome {
    let Some(manifest) = manifest else {
        if let Some(reason) = &active_policy.unavailable_reason {
            return policy_hard_fail(reason.clone());
        }
        return PolicyOutcome {
            check: CheckResult::not_checked(
                "policy_binding",
                "skipped because manifest.bin failed to decode",
            ),
            failure: PolicyFailureKind::None,
        };
    };

    if let Some(reason) = &active_policy.unavailable_reason {
        return policy_hard_fail(reason.clone());
    }

    let Some(policy) = active_policy.policy else {
        return PolicyOutcome {
            check: CheckResult::not_checked(
                "policy_binding",
                "policy-public.json is not present in packet",
            ),
            failure: PolicyFailureKind::None,
        };
    };

    if let Err(err) = check_policy_identifiers(manifest, policy) {
        return policy_hard_fail(err);
    }

    if let Err(err) = check_policy_state(
        manifest,
        policy,
        exec_evidence,
        authorization.and_then(|evidence| evidence.replacement_keys.as_ref()),
    ) {
        return policy_hard_fail(err);
    }
    if let Err(err) = check_reviewers(manifest, policy, authorization) {
        return policy_hard_fail(err);
    }

    if manifest.verdict != EvidenceVerdict::Passed {
        return PolicyOutcome {
            check: CheckResult::fail(
                "policy_binding",
                "manifest requires EvidenceVerdict::Passed",
            ),
            failure: PolicyFailureKind::VerdictOnly,
        };
    }

    PolicyOutcome {
        check: CheckResult::pass(
            "policy_binding",
            format!(
                "manifest bound to policy epoch {} and release_seq {}",
                policy.policy_epoch, manifest.release_seq
            ),
        ),
        failure: PolicyFailureKind::None,
    }
}

fn check_reviewers(
    manifest: &ReleaseManifestV1,
    policy: &PolicyPublic,
    authorization: Option<&PolicyAuthorization>,
) -> Result<(), String> {
    let approvals = authorization.map_or(&[][..], |evidence| evidence.reviewers.as_slice());
    if u32::try_from(approvals.len()).map_or(true, |count| count < policy.reviewer_threshold) {
        return Err("independent reviewer threshold not met".into());
    }
    let message = compute_reviewer_attestation_message(&manifest.encode_bytes());
    let mut seen = [false; chivyxgurad_evidence::metadata::MAX_POLICY_REVIEWERS];
    for approval in approvals {
        let index =
            usize::try_from(approval.reviewer_index).map_err(|_| "invalid reviewer index")?;
        let key = policy
            .reviewer_pubkeys
            .get(index)
            .ok_or("reviewer not in policy")?;
        if std::mem::replace(&mut seen[index], true) {
            return Err("duplicate reviewer index".into());
        }
        let signature: [u8; ED25519_SIG_LEN] = hex::decode(&approval.signature_hex)
            .map_err(|_| "invalid reviewer signature encoding")?
            .try_into()
            .map_err(|_| "invalid reviewer signature length")?;
        verify_ed25519_strict(key, &message, &signature)
            .map_err(|_| "reviewer signature verification failed")?;
    }
    Ok(())
}

fn check_policy_identifiers(
    manifest: &ReleaseManifestV1,
    policy: &PolicyPublic,
) -> Result<(), String> {
    policy
        .validate_key_ids()
        .map_err(|err| format!("policy key ID mismatch: {err}"))?;

    if ![
        StellarNetwork::Testnet,
        StellarNetwork::Standalone,
        StellarNetwork::Futurenet,
    ]
    .iter()
    .any(|network| compute_network_id(network.network_passphrase()) == manifest.network_id)
    {
        return Err("unknown or unsupported release network".into());
    }
    if let Some(passphrase) = &policy.network_passphrase
        && compute_network_id(passphrase).0 != policy.network_id
    {
        return Err("policy network_passphrase hash does not match policy.network_id".to_owned());
    }

    if policy.policy_epoch == 0 || manifest.policy_epoch != policy.policy_epoch {
        return Err(format!(
            "manifest policy_epoch {} does not match policy_epoch {}",
            manifest.policy_epoch, policy.policy_epoch
        ));
    }

    if manifest.network_id.0 != policy.network_id {
        return Err("manifest network_id does not match policy network_id".to_owned());
    }
    if manifest.gate_contract_id.0 != policy.gate_contract_id {
        return Err("manifest gate_contract_id does not match policy gate_contract_id".to_owned());
    }
    if manifest.target_contract_id.0 != policy.target_contract_id {
        return Err(
            "manifest target_contract_id does not match policy target_contract_id".to_owned(),
        );
    }
    if manifest.classical_key_id.0 != policy.classical_key_id
        || manifest.classical_role != policy.classical_role
    {
        return Err("manifest classical_key_id or classical_role does not match policy".to_owned());
    }
    if manifest.pq_key_id.0 != policy.pq_key_id || manifest.pq_role != policy.pq_role {
        return Err("manifest pq_key_id or pq_role does not match policy".to_owned());
    }
    Ok(())
}

fn check_policy_state(
    manifest: &ReleaseManifestV1,
    policy: &PolicyPublic,
    exec_evidence: ExecutionEvidence,
    replacement: Option<&ReplacementKeys>,
) -> Result<(), String> {
    if manifest.operation != OperationKind::ContractUpgrade {
        return check_transition_state(manifest, policy, replacement);
    }
    if replacement.is_some() {
        return Err("replacement keys only apply to a key rotation".into());
    }
    if policy.frozen {
        return Err("release policy is frozen".to_owned());
    }

    let pre_exec_matches = policy.last_release_seq.checked_add(1) == Some(manifest.release_seq)
        && manifest.expected_prev_wasm_hash.0 == policy.current_wasm_hash
        && manifest.target_version > policy.current_version;
    let post_exec_matches = exec_evidence == ExecutionEvidence::Executed
        && policy.last_release_seq == manifest.release_seq
        && manifest.new_wasm_hash.0 == policy.current_wasm_hash
        && manifest.target_version == policy.current_version;

    if !pre_exec_matches && !post_exec_matches {
        return Err(
            "manifest release_seq, expected_prev_wasm_hash, or target_version mismatches policy state"
                .to_owned(),
        );
    }
    Ok(())
}

fn check_transition_state(
    manifest: &ReleaseManifestV1,
    policy: &PolicyPublic,
    replacement: Option<&ReplacementKeys>,
) -> Result<(), String> {
    let next_epoch = policy
        .policy_epoch
        .checked_add(1)
        .ok_or("policy epoch exhausted")?;
    if policy.last_release_seq.checked_add(1) != Some(manifest.release_seq)
        || manifest.expected_prev_wasm_hash.0 != policy.current_wasm_hash
        || manifest.new_wasm_hash.0 != policy.current_wasm_hash
        || manifest.target_version != policy.current_version
        || manifest.build_commitment != Digest32::zero()
    {
        return Err("policy operation does not match the pre-transition policy state".into());
    }
    match manifest.operation {
        OperationKind::PolicyFreeze | OperationKind::PolicyUnfreeze => {
            if policy.frozen != (manifest.operation == OperationKind::PolicyUnfreeze)
                || manifest.report_hash != Digest32::zero()
                || replacement.is_some()
            {
                return Err("invalid freeze/unfreeze transition".into());
            }
        }
        OperationKind::KeyRotation => {
            let keys = replacement.ok_or("missing rotation commitment preimage")?;
            if policy.frozen
                || keys.classical_pubkey == policy.classical_pubkey
                || keys.pq_pubkey == policy.pq_pubkey
                || policy.reviewer_pubkeys.contains(&keys.classical_pubkey)
                || compute_key_rotation_commitment(
                    &keys.classical_pubkey,
                    &keys.pq_pubkey,
                    keys.classical_role,
                    keys.pq_role,
                    next_epoch,
                ) != manifest.report_hash
            {
                return Err("invalid key rotation transition or commitment".into());
            }
        }
        _ => return Err("unsupported policy operation".into()),
    }
    Ok(())
}

fn policy_hard_fail(detail: String) -> PolicyOutcome {
    PolicyOutcome {
        check: CheckResult::fail("policy_binding", detail),
        failure: PolicyFailureKind::Hard,
    }
}

// A local journal can only downgrade certainty. It cannot prove execution.
fn journal_check(
    bytes: &[u8],
    receipt: Option<&ReceiptRecord>,
    observed: Option<&TxOutcome>,
) -> Option<CheckResult> {
    let mut lines = std::str::from_utf8(bytes).unwrap_or_default().lines();
    let hash = lines.next().unwrap_or_default();
    if !is_valid_tx_hash(hash)
        || lines.next().is_some()
        || observed.is_some_and(|tx| tx.tx_hash != hash)
        || receipt.is_some_and(|r| r.tx_hash != hash)
    {
        return Some(CheckResult::fail(
            "ledger_receipt",
            "failed, ambiguous or inconsistent submission journal",
        ));
    }
    (observed.is_none() && receipt.is_none()).then(|| {
        CheckResult::not_checked(
            "ledger_receipt",
            format!("transaction {hash} requires reconciliation"),
        )
    })
}

fn verify_ledger_receipt(
    manifest: Option<&ReleaseManifestV1>,
    manifest_digest: Option<Digest32>,
    packet_receipt: Option<&ReceiptRecord>,
    receipt_parse_err: Option<&str>,
    observed: Option<&TxOutcome>,
    journal: Option<&[u8]>,
) -> CheckResult {
    if let Some(err) = receipt_parse_err {
        return CheckResult::fail("ledger_receipt", format!("invalid receipt.json: {err}"));
    }
    if let Some(check) = journal.and_then(|bytes| journal_check(bytes, packet_receipt, observed)) {
        return check;
    }

    let (Some(manifest), Some(manifest_digest)) = (manifest, manifest_digest) else {
        return CheckResult::not_checked(
            "ledger_receipt",
            "skipped because manifest.bin failed to decode",
        );
    };

    if let Some(receipt) = packet_receipt
        && let Err(msg) = validate_stored_receipt(receipt, manifest, manifest_digest)
    {
        return CheckResult::fail("ledger_receipt", msg);
    }

    let Some(tx) = observed else {
        return match packet_receipt {
            Some(receipt) => CheckResult::not_checked(
                "ledger_receipt",
                format!(
                    "stored receipt.json (status {:?}, tx {}) matches manifest, but no live TxOutcome was verified",
                    receipt.status, receipt.tx_hash
                ),
            ),
            None => CheckResult::not_checked(
                "ledger_receipt",
                "no live TxOutcome or receipt.json supplied",
            ),
        };
    };

    if manifest.operation != OperationKind::ContractUpgrade {
        return CheckResult::fail(
            "ledger_receipt",
            "live policy-transition verification requires post-transition policy evidence",
        );
    }
    validate_observed_tx(tx, manifest, manifest_digest, packet_receipt)
}

fn release_event_matches(raw: &str, target: &str, digest: &str) -> bool {
    let Ok(event) = serde_json::from_str::<serde_json::Value>(raw) else {
        return false;
    };
    let body = &event["body"]["v0"];
    event["contract_id"] == target
        && event["type"] == "contract"
        && body["topics"][0]["symbol"] == "release_executed"
        && body["data"]["map"].as_array().is_some_and(|entries| {
            let mut digests = entries
                .iter()
                .filter(|e| e["key"]["symbol"] == "manifest_digest");
            digests.next().is_some_and(|e| e["val"]["bytes"] == digest) && digests.next().is_none()
        })
}

fn validate_observed_tx(
    tx: &TxOutcome,
    manifest: &ReleaseManifestV1,
    manifest_digest: Digest32,
    packet_receipt: Option<&ReceiptRecord>,
) -> CheckResult {
    if !is_valid_tx_hash(&tx.tx_hash) {
        return CheckResult::fail(
            "ledger_receipt",
            "TxOutcome tx_hash is not a valid 32-byte hex hash",
        );
    }

    if !matches!(tx.final_status, TxFinalStatus::Success) {
        return CheckResult::fail(
            "ledger_receipt",
            format!(
                "transaction {} did not succeed (final_status: {:?})",
                tx.tx_hash, tx.final_status
            ),
        );
    }

    let Some(ledger) = tx.ledger else {
        return CheckResult::fail(
            "ledger_receipt",
            "TxOutcome is missing a confirmed ledger sequence",
        );
    };
    if ledger == 0 || ledger > manifest.expires_at_ledger {
        return CheckResult::fail(
            "ledger_receipt",
            "TxOutcome ledger is zero or after manifest expiry",
        );
    }

    let target = stellar_strkey::Contract(manifest.target_contract_id.0).to_string();
    let digest = hex::encode(manifest_digest.0);
    if !tx
        .events
        .iter()
        .any(|event| release_event_matches(event, &target, &digest))
    {
        return CheckResult::fail(
            "ledger_receipt",
            "missing matching release execution event in transaction",
        );
    }

    if let Some(receipt) = packet_receipt {
        if !receipt
            .tx_hash
            .trim()
            .eq_ignore_ascii_case(tx.tx_hash.trim())
        {
            return CheckResult::fail(
                "ledger_receipt",
                "TxOutcome tx_hash does not match stored receipt.json tx_hash",
            );
        }
        if receipt.ledger != ledger {
            return CheckResult::fail(
                "ledger_receipt",
                format!(
                    "TxOutcome ledger {ledger} does not match stored receipt.json ledger {}",
                    receipt.ledger
                ),
            );
        }
    }

    let Some(observed_wasm_hash) = tx.observed_wasm_hash else {
        return CheckResult::not_checked(
            "ledger_receipt",
            format!(
                "transaction {} confirmed in ledger {ledger}, but observed_wasm_hash was not queried",
                tx.tx_hash
            ),
        );
    };

    if observed_wasm_hash != manifest.new_wasm_hash {
        return CheckResult::fail(
            "ledger_receipt",
            format!(
                "observed_wasm_hash {} does not match manifest.new_wasm_hash {}",
                hex::encode(observed_wasm_hash.0),
                hex::encode(manifest.new_wasm_hash.as_bytes())
            ),
        );
    }

    CheckResult::pass(
        "ledger_receipt",
        format!(
            "transaction {} confirmed in ledger {ledger} with matching observed_wasm_hash {}",
            tx.tx_hash,
            hex::encode(observed_wasm_hash.0)
        ),
    )
}

fn validate_stored_receipt(
    receipt: &ReceiptRecord,
    manifest: &ReleaseManifestV1,
    manifest_digest: Digest32,
) -> Result<(), String> {
    if receipt.network_id != manifest.network_id.0 {
        return Err("receipt.json network_id does not match manifest.network_id".to_owned());
    }
    if receipt.manifest_digest != manifest_digest.0 {
        return Err("receipt.json manifest_digest does not match manifest.bin sha256".to_owned());
    }
    if receipt.new_wasm_hash != manifest.new_wasm_hash.0 {
        return Err("receipt.json new_wasm_hash does not match manifest.new_wasm_hash".to_owned());
    }
    if receipt.report_hash != manifest.report_hash.0 {
        return Err("receipt.json report_hash does not match manifest.report_hash".to_owned());
    }
    if receipt.release_seq != manifest.release_seq {
        return Err("receipt.json release_seq does not match manifest.release_seq".to_owned());
    }
    if receipt.policy_epoch != manifest.policy_epoch {
        return Err("receipt.json policy_epoch does not match manifest.policy_epoch".to_owned());
    }
    if receipt.target_version != manifest.target_version {
        return Err(
            "receipt.json target_version does not match manifest.target_version".to_owned(),
        );
    }
    if !is_valid_tx_hash(&receipt.tx_hash) {
        return Err("receipt.json tx_hash is not a valid 32-byte hex hash".to_owned());
    }
    if receipt.ledger == 0 || receipt.ledger > manifest.expires_at_ledger {
        return Err("receipt.json ledger is zero or after manifest expiry".to_owned());
    }
    if receipt.status == ReleaseStatus::Rejected {
        return Err("receipt.json records Rejected status".to_owned());
    }
    if let Some(observed) = receipt.observed_wasm_hash
        && observed != manifest.new_wasm_hash.0
    {
        return Err(
            "receipt.json observed_wasm_hash does not match manifest.new_wasm_hash".to_owned(),
        );
    }
    Ok(())
}

fn is_valid_tx_hash(raw: &str) -> bool {
    hex::decode(raw.trim()).is_ok_and(|bytes| bytes.len() == 32)
}

fn compute_overall_status(inputs: &StatusInputs<'_>) -> ReleaseStatus {
    if inputs.outcome_verified == VerificationVerdict::Verified {
        return ReleaseStatus::Verified;
    }

    if inputs.manifest_decode.is_fail() {
        return match inputs.manifest_presence {
            ManifestPresence::Missing => ReleaseStatus::Incomplete,
            ManifestPresence::Present => ReleaseStatus::Rejected,
        };
    }

    if inputs.classical_signature.is_fail()
        || inputs.pq_signature.is_fail()
        || inputs.wasm_digest.is_fail()
        || inputs.policy_failure == PolicyFailureKind::Hard
        || inputs.ledger_receipt.is_fail()
    {
        return ReleaseStatus::Rejected;
    }

    if inputs.report_digest.is_fail() {
        return match inputs.report_failure {
            ReportFailureKind::TestsFailed => ReleaseStatus::TestsFailed,
            ReportFailureKind::Tampered | ReportFailureKind::None => ReleaseStatus::Rejected,
        };
    }

    if inputs.policy_binding.is_fail() {
        return ReleaseStatus::Rejected;
    }

    let sigs_both_not_checked = inputs.classical_signature == CheckStatus::NotChecked
        && inputs.pq_signature == CheckStatus::NotChecked;
    let one_sig_missing = (inputs.classical_signature == CheckStatus::NotChecked)
        ^ (inputs.pq_signature == CheckStatus::NotChecked);

    if inputs.policy_binding.is_pass()
        && inputs.wasm_digest.is_pass()
        && inputs.report_digest.is_pass()
    {
        if sigs_both_not_checked {
            return ReleaseStatus::Draft;
        }
        if one_sig_missing {
            return ReleaseStatus::AwaitingApprovals;
        }
    }

    if !inputs.wasm_digest.is_pass()
        || !inputs.report_digest.is_pass()
        || !inputs.classical_signature.is_pass()
        || !inputs.pq_signature.is_pass()
        || !inputs.policy_binding.is_pass()
    {
        return ReleaseStatus::Incomplete;
    }

    if let Some(tx) = inputs.observed {
        return if tx.is_confirmed_success() {
            ReleaseStatus::Executed
        } else {
            ReleaseStatus::Rejected
        };
    }

    if let Some(receipt) = inputs.packet_receipt {
        return match receipt.status {
            ReleaseStatus::Submitted => ReleaseStatus::Submitted,
            ReleaseStatus::Executed | ReleaseStatus::Verified => ReleaseStatus::Executed,
            ReleaseStatus::Superseded => ReleaseStatus::Superseded,
            _ => ReleaseStatus::Incomplete,
        };
    }

    if inputs.submission_recorded {
        ReleaseStatus::Submitted
    } else {
        ReleaseStatus::Ready
    }
}
