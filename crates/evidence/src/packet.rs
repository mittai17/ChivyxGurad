//! Directory-backed portable release packet loader and writer with bounded size enforcement.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use chivyxgurad_protocol::ReleaseManifestV1;

use crate::metadata::{BuildInfo, ManifestView, PolicyAuthorization, PolicyPublic, ReceiptRecord};
use crate::report::DiffReport;
use crate::{
    CLASSICAL_SIG_BYTES, EvidenceError, MANIFEST_BIN_BYTES, MAX_JSON_METADATA_BYTES,
    MAX_REPORT_BYTES, MAX_WASM_BYTES, PQ_SIG_BYTES,
};

/// Canonical filenames within a release packet directory.
pub const FILE_MANIFEST_BIN: &str = "manifest.bin";
/// Human-readable JSON manifest view filename.
pub const FILE_MANIFEST_JSON: &str = "manifest.json";
/// Differential test report filename.
pub const FILE_REPORT_JSON: &str = "report.json";
/// Candidate WASM artifact filename.
pub const FILE_CANDIDATE_WASM: &str = "candidate.wasm";
/// Classical Ed25519 signature filename.
pub const FILE_CLASSICAL_SIG: &str = "classical-signature.bin";
/// Post-quantum ML-DSA-65 signature filename.
pub const FILE_PQ_SIG: &str = "pq-signature.bin";
/// Local submission journal: a transaction hash, optionally followed by FAILED.
pub const FILE_SUBMISSION: &str = "submission.txt";
/// Public policy metadata filename.
pub const FILE_POLICY_PUBLIC: &str = "policy-public.json";
/// On-chain execution receipt filename.
pub const FILE_RECEIPT: &str = "receipt.json";
/// Build provenance metadata filename.
pub const FILE_BUILD_INFO: &str = "build-info.json";
/// Reviewer attestations and rotation commitment preimage.
pub const FILE_POLICY_AUTHORIZATION: &str = "policy-authorization.json";

/// Portable directory-backed release packet enforcing bounded file sizes on read and write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleasePacket {
    /// Exact canonical 340-byte `manifest.bin` payload.
    pub manifest_bytes: [u8; MANIFEST_BIN_BYTES],
    /// Decoded [`ReleaseManifestV1`] matching `manifest_bytes`.
    pub manifest: ReleaseManifestV1,
    /// Exact `report.json` bytes if present in the packet.
    pub report_bytes: Option<Vec<u8>>,
    /// Parsed differential test report if `report.json` is present.
    pub report: Option<DiffReport>,
    /// Candidate contract WASM bytes if present (`<= 2 MiB`).
    pub candidate_wasm: Option<Vec<u8>>,
    /// Raw 64-byte Ed25519 signature if present.
    pub classical_signature: Option<[u8; CLASSICAL_SIG_BYTES]>,
    /// Raw 3,309-byte ML-DSA-65 signature if present.
    pub pq_signature: Option<[u8; PQ_SIG_BYTES]>,
    /// Public policy and key metadata (`policy-public.json`) if present.
    pub policy_public: Option<PolicyPublic>,
    /// On-chain execution receipt (`receipt.json`) if present.
    pub receipt: Option<ReceiptRecord>,
    /// Exact `build-info.json` bytes if present.
    pub build_info_bytes: Option<Vec<u8>>,
    /// Parsed build metadata if `build-info.json` is present.
    pub build_info: Option<BuildInfo>,
    /// Additional reviewer and rotation evidence when supplied.
    pub policy_authorization: Option<PolicyAuthorization>,
}

impl ReleasePacket {
    /// Creates a minimal [`ReleasePacket`] containing the canonical encoded `manifest`.
    pub fn from_manifest(manifest: ReleaseManifestV1) -> Self {
        Self {
            manifest_bytes: manifest.encode_bytes(),
            manifest,
            report_bytes: None,
            report: None,
            candidate_wasm: None,
            classical_signature: None,
            pq_signature: None,
            policy_public: None,
            receipt: None,
            build_info_bytes: None,
            build_info: None,
            policy_authorization: None,
        }
    }

    /// Loads a [`ReleasePacket`] from `dir`, enforcing strict bounds on every file.
    ///
    /// `manifest.bin` is mandatory and must be exactly 340 bytes. Present optional files
    /// must satisfy their exact/maximum byte caps and decode cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] if `manifest.bin` is missing, any file is a symlink or exceeds
    /// its maximum size, a signature/manifest file has the wrong byte length, or decoding fails.
    pub fn read_from_dir(dir: impl AsRef<Path>) -> Result<Self, EvidenceError> {
        let dir = dir.as_ref();
        let manifest_path = dir.join(FILE_MANIFEST_BIN);
        if !path_exists_checked(&manifest_path)? {
            return Err(EvidenceError::MissingRequiredFile {
                path: manifest_path.display().to_string(),
            });
        }

        let manifest_bytes: [u8; MANIFEST_BIN_BYTES] = read_exact_file(&manifest_path)?;
        let manifest = ReleaseManifestV1::decode_bytes(&manifest_bytes)?;

        let report_path = dir.join(FILE_REPORT_JSON);
        let (report_bytes, report) = if path_exists_checked(&report_path)? {
            let bytes = read_bounded_file(&report_path, MAX_REPORT_BYTES)?;
            let parsed = DiffReport::from_json_bytes(&bytes)?;
            (Some(bytes), Some(parsed))
        } else {
            (None, None)
        };

        let wasm_path = dir.join(FILE_CANDIDATE_WASM);
        let candidate_wasm = if path_exists_checked(&wasm_path)? {
            Some(read_bounded_file(&wasm_path, MAX_WASM_BYTES)?)
        } else {
            None
        };

        let classical_sig_path = dir.join(FILE_CLASSICAL_SIG);
        let classical_signature = if path_exists_checked(&classical_sig_path)? {
            Some(read_exact_file(&classical_sig_path)?)
        } else {
            None
        };

        let pq_sig_path = dir.join(FILE_PQ_SIG);
        let pq_signature = if path_exists_checked(&pq_sig_path)? {
            Some(read_exact_file(&pq_sig_path)?)
        } else {
            None
        };

        let policy_path = dir.join(FILE_POLICY_PUBLIC);
        let policy_public = if path_exists_checked(&policy_path)? {
            let bytes = read_bounded_file(&policy_path, MAX_JSON_METADATA_BYTES)?;
            Some(PolicyPublic::from_json_bytes(&bytes)?)
        } else {
            None
        };

        let receipt_path = dir.join(FILE_RECEIPT);
        let receipt = if path_exists_checked(&receipt_path)? {
            let bytes = read_bounded_file(&receipt_path, MAX_JSON_METADATA_BYTES)?;
            Some(ReceiptRecord::from_json_bytes(&bytes)?)
        } else {
            None
        };

        let build_info_path = dir.join(FILE_BUILD_INFO);
        let (build_info_bytes, build_info) = if path_exists_checked(&build_info_path)? {
            let bytes = read_bounded_file(&build_info_path, MAX_JSON_METADATA_BYTES)?;
            let parsed = BuildInfo::from_json_bytes(&bytes)?;
            (Some(bytes), Some(parsed))
        } else {
            (None, None)
        };

        let authorization_path = dir.join(FILE_POLICY_AUTHORIZATION);
        let policy_authorization = if path_exists_checked(&authorization_path)? {
            let bytes = read_bounded_file(&authorization_path, MAX_JSON_METADATA_BYTES)?;
            Some(PolicyAuthorization::from_json_bytes(&bytes)?)
        } else {
            None
        };
        Ok(Self {
            manifest_bytes,
            manifest,
            report_bytes,
            report,
            candidate_wasm,
            classical_signature,
            pq_signature,
            policy_public,
            receipt,
            build_info_bytes,
            build_info,
            policy_authorization,
        })
    }

    /// Validates internal size bounds and manifest byte consistency, then writes the packet to `dir`.
    ///
    /// # Errors
    ///
    /// Returns [`EvidenceError`] if internal bounds or bindings fail, or if writing fails.
    pub fn write_to_dir(&self, dir: impl AsRef<Path>) -> Result<(), EvidenceError> {
        self.validate_bounds_and_consistency()?;

        let dir = dir.as_ref();
        fs::create_dir_all(dir)?;

        fs::write(dir.join(FILE_MANIFEST_BIN), self.manifest_bytes)?;
        let view_bytes = ManifestView::from_manifest(&self.manifest).to_canonical_json()?;
        fs::write(dir.join(FILE_MANIFEST_JSON), view_bytes)?;

        if let Some(bytes) = self.resolved_report_bytes()? {
            fs::write(dir.join(FILE_REPORT_JSON), bytes)?;
        }
        if let Some(wasm) = &self.candidate_wasm {
            fs::write(dir.join(FILE_CANDIDATE_WASM), wasm)?;
        }
        if let Some(sig) = &self.classical_signature {
            fs::write(dir.join(FILE_CLASSICAL_SIG), sig)?;
        }
        if let Some(sig) = &self.pq_signature {
            fs::write(dir.join(FILE_PQ_SIG), sig)?;
        }
        if let Some(policy) = &self.policy_public {
            fs::write(dir.join(FILE_POLICY_PUBLIC), policy.to_canonical_json()?)?;
        }
        if let Some(receipt) = &self.receipt {
            fs::write(dir.join(FILE_RECEIPT), receipt.to_canonical_json()?)?;
        }
        if let Some(bytes) = self.resolved_build_info_bytes()? {
            fs::write(dir.join(FILE_BUILD_INFO), bytes)?;
        }
        if let Some(authorization) = &self.policy_authorization {
            fs::write(
                dir.join(FILE_POLICY_AUTHORIZATION),
                authorization.to_canonical_json()?,
            )?;
        }

        Ok(())
    }

    fn validate_bounds_and_consistency(&self) -> Result<(), EvidenceError> {
        if self.manifest.encode_bytes() != self.manifest_bytes {
            return Err(EvidenceError::InvalidBinding {
                detail: "manifest struct does not match manifest_bytes".to_owned(),
            });
        }
        if let Some(wasm) = &self.candidate_wasm
            && wasm.len() > MAX_WASM_BYTES
        {
            return Err(EvidenceError::FileTooLarge {
                path: FILE_CANDIDATE_WASM.to_owned(),
                max_bytes: MAX_WASM_BYTES,
                actual_bytes: u64::try_from(wasm.len()).unwrap_or(u64::MAX),
            });
        }
        if let Some(bytes) = &self.report_bytes
            && bytes.len() > MAX_REPORT_BYTES
        {
            return Err(EvidenceError::FileTooLarge {
                path: FILE_REPORT_JSON.to_owned(),
                max_bytes: MAX_REPORT_BYTES,
                actual_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            });
        }
        if let Some(bytes) = &self.build_info_bytes
            && bytes.len() > MAX_JSON_METADATA_BYTES
        {
            return Err(EvidenceError::FileTooLarge {
                path: FILE_BUILD_INFO.to_owned(),
                max_bytes: MAX_JSON_METADATA_BYTES,
                actual_bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            });
        }
        Ok(())
    }

    fn resolved_report_bytes(&self) -> Result<Option<Vec<u8>>, EvidenceError> {
        match (&self.report_bytes, &self.report) {
            (Some(bytes), Some(report)) => {
                let parsed = DiffReport::from_json_bytes(bytes)?;
                if &parsed != report {
                    return Err(EvidenceError::InvalidBinding {
                        detail: "report_bytes does not match parsed DiffReport".to_owned(),
                    });
                }
                Ok(Some(bytes.clone()))
            }
            (Some(bytes), None) => {
                let _ = DiffReport::from_json_bytes(bytes)?;
                Ok(Some(bytes.clone()))
            }
            (None, Some(report)) => Ok(Some(report.to_canonical_json()?)),
            (None, None) => Ok(None),
        }
    }

    fn resolved_build_info_bytes(&self) -> Result<Option<Vec<u8>>, EvidenceError> {
        match (&self.build_info_bytes, &self.build_info) {
            (Some(bytes), Some(info)) => {
                let parsed = BuildInfo::from_json_bytes(bytes)?;
                if &parsed != info {
                    return Err(EvidenceError::InvalidBinding {
                        detail: "build_info_bytes does not match parsed BuildInfo".to_owned(),
                    });
                }
                Ok(Some(bytes.clone()))
            }
            (Some(bytes), None) => {
                let _ = BuildInfo::from_json_bytes(bytes)?;
                Ok(Some(bytes.clone()))
            }
            (None, Some(info)) => Ok(Some(info.to_canonical_json()?)),
            (None, None) => Ok(None),
        }
    }
}

fn path_exists_checked(path: &Path) -> Result<bool, EvidenceError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(EvidenceError::InsecureFileType {
                    path: path.display().to_string(),
                });
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(EvidenceError::Io(err)),
    }
}

/// Reads a regular non-symlink file enforcing an upper bound of `max_bytes`.
///
/// # Errors
///
/// Returns [`EvidenceError`] if the file is a symlink, non-regular file, exceeds `max_bytes`,
/// or cannot be read.
pub fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>, EvidenceError> {
    let sym_meta = fs::symlink_metadata(path)?;
    if !sym_meta.file_type().is_file() {
        return Err(EvidenceError::InsecureFileType {
            path: path.display().to_string(),
        });
    }

    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(EvidenceError::InsecureFileType {
            path: path.display().to_string(),
        });
    }

    let max_u64 = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if meta.len() > max_u64 {
        return Err(EvidenceError::FileTooLarge {
            path: path.display().to_string(),
            max_bytes,
            actual_bytes: meta.len(),
        });
    }

    let limit = max_u64.saturating_add(1);
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(EvidenceError::FileTooLarge {
            path: path.display().to_string(),
            max_bytes,
            actual_bytes: u64::try_from(buf.len()).unwrap_or(u64::MAX),
        });
    }

    Ok(buf)
}

/// Reads a regular non-symlink file that must match exact byte length `N`.
///
/// # Errors
///
/// Returns [`EvidenceError::UnexpectedFileSize`] if the file length differs from `N`, or
/// [`EvidenceError`] on I/O or unsafe file type errors.
pub fn read_exact_file<const N: usize>(path: &Path) -> Result<[u8; N], EvidenceError> {
    let sym_meta = fs::symlink_metadata(path)?;
    if sym_meta.file_type().is_symlink() {
        return Err(EvidenceError::InsecureFileType {
            path: path.display().to_string(),
        });
    }

    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(EvidenceError::InsecureFileType {
            path: path.display().to_string(),
        });
    }

    let expected_u64 = u64::try_from(N).unwrap_or(u64::MAX);
    if meta.len() != expected_u64 {
        return Err(EvidenceError::UnexpectedFileSize {
            path: path.display().to_string(),
            expected: N,
            actual: usize::try_from(meta.len()).unwrap_or(usize::MAX),
        });
    }

    let limit = expected_u64.saturating_add(1);
    let mut buf = Vec::with_capacity(N);
    file.take(limit).read_to_end(&mut buf)?;
    if buf.len() != N {
        return Err(EvidenceError::UnexpectedFileSize {
            path: path.display().to_string(),
            expected: N,
            actual: buf.len(),
        });
    }

    let mut out = [0_u8; N];
    out.copy_from_slice(&buf);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    use chivyxgurad_crypto::{
        Ed25519SigningKey, MlDsa65SigningKey, compute_network_id, sha256, verify_ed25519_strict,
        verify_mldsa65,
    };
    use chivyxgurad_protocol::{
        ContractId32, Digest32, EvidenceVerdict, OperationKind, SignerRole,
    };

    use crate::ReleaseStatus;
    use crate::metadata::METADATA_SCHEMA_VERSION;
    use crate::report::{DIFF_REPORT_SCHEMA_VERSION, ScenarioResult, ScenarioStatus};

    fn unique_packet_dir(label: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "chivyxgurad-evidence-test-{}-{}-{label}",
            std::process::id(),
            nanos
        ))
    }

    fn build_sample_report(wasm_hash: Digest32) -> (DiffReport, Vec<u8>) {
        let report = DiffReport {
            schema_version: DIFF_REPORT_SCHEMA_VERSION,
            runner_version: "0.1.0".to_owned(),
            suite_name: "demo-suite".to_owned(),
            suite_hash: [0x10; 32],
            baseline_wasm_hash: [0x20; 32],
            candidate_wasm_hash: wasm_hash.0,
            baseline_label: "v1".to_owned(),
            candidate_label: "v2".to_owned(),
            verdict: EvidenceVerdict::Passed,
            scenarios: vec![ScenarioResult {
                id: "auth_check".to_owned(),
                description: "Rejects unauthorized caller".to_owned(),
                expected: "error".to_owned(),
                actual_baseline: "error".to_owned(),
                actual_candidate: "error".to_owned(),
                status: ScenarioStatus::Pass,
                detail: None,
            }],
            skipped_checks: Vec::new(),
            environment: BTreeMap::new(),
            generated_at_utc: "2026-12-22T00:00:00Z".to_owned(),
        };
        let report_bytes = report.to_canonical_json().expect("report json");
        (report, report_bytes)
    }

    fn build_sample_packet(ed: &Ed25519SigningKey, pq: &MlDsa65SigningKey) -> ReleasePacket {
        let wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        let wasm_hash = sha256(&wasm);
        let (report, report_bytes) = build_sample_report(wasm_hash);
        let report_hash = sha256(&report_bytes);

        let build_info = BuildInfo {
            schema_version: METADATA_SCHEMA_VERSION,
            git_commit: "deadbeef".to_owned(),
            rustc_version: "1.99.1".to_owned(),
            stellar_cli_version: Some("30.1.0".to_owned()),
            cargo_lock_digest: [0x30; 32],
            artifact_sha256: wasm_hash.0,
            target_triple: "wasm32v1-none".to_owned(),
            profile: "release".to_owned(),
        };
        let build_commitment = build_info.compute_commitment().expect("build commitment");

        let network_id = compute_network_id("Test SDF Network ; September 2015");
        let manifest = ReleaseManifestV1 {
            operation: OperationKind::ContractUpgrade,
            network_id,
            gate_contract_id: ContractId32([0x40; 32]),
            target_contract_id: ContractId32([0x41; 32]),
            expected_prev_wasm_hash: Digest32([0x20; 32]),
            new_wasm_hash: wasm_hash,
            target_version: 2,
            report_hash,
            build_commitment,
            verdict: EvidenceVerdict::Passed,
            policy_epoch: 1,
            release_seq: 1,
            expires_at_ledger: 500_000,
            classical_key_id: ed.key_id(),
            pq_key_id: pq.key_id(),
            classical_role: SignerRole::Maintainer,
            pq_role: SignerRole::SecurityReviewer,
        };
        let manifest_bytes = manifest.encode_bytes();
        let classical_sig = ed.sign(&manifest_bytes);
        let pq_sig = pq.sign(&manifest_bytes).expect("pq sign");

        let policy_public = PolicyPublic {
            schema_version: METADATA_SCHEMA_VERSION,
            network_id: network_id.0,
            network_passphrase: Some("Test SDF Network ; September 2015".to_owned()),
            gate_contract_id: [0x40; 32],
            gate_contract_strkey: None,
            target_contract_id: [0x41; 32],
            target_contract_strkey: None,
            classical_pubkey: ed.verifying_key_bytes(),
            classical_key_id: ed.key_id().0,
            classical_role: SignerRole::Maintainer,
            pq_pubkey: pq.verifying_key_bytes(),
            pq_key_id: pq.key_id().0,
            pq_role: SignerRole::SecurityReviewer,
            policy_epoch: 1,
            last_release_seq: 0,
            current_wasm_hash: [0x20; 32],
            current_version: 1,
            frozen: false,
            reviewer_pubkeys: Vec::new(),
            reviewer_threshold: 0,
        };
        policy_public.validate_key_ids().expect("valid key ids");

        let receipt = ReceiptRecord {
            schema_version: METADATA_SCHEMA_VERSION,
            network: "testnet".to_owned(),
            network_id: network_id.0,
            tx_hash: "00".repeat(32),
            ledger: 12345,
            status: ReleaseStatus::Executed,
            manifest_digest: sha256(&manifest_bytes).0,
            new_wasm_hash: wasm_hash.0,
            report_hash: report_hash.0,
            release_seq: 1,
            policy_epoch: 1,
            target_version: 2,
            observed_wasm_hash: Some(wasm_hash.0),
        };

        let mut packet = ReleasePacket::from_manifest(manifest);
        packet.report_bytes = Some(report_bytes);
        packet.report = Some(report);
        packet.candidate_wasm = Some(wasm);
        packet.classical_signature = Some(classical_sig);
        packet.pq_signature = Some(pq_sig);
        packet.policy_public = Some(policy_public);
        packet.receipt = Some(receipt);
        packet.build_info = Some(build_info);
        packet
    }

    #[test]
    fn release_packet_write_and_read_roundtrip() {
        let dir = unique_packet_dir("roundtrip");
        let ed = Ed25519SigningKey::from_seed_bytes(sha256(b"packet-test-ed").0);
        let pq = MlDsa65SigningKey::from_seed_bytes(sha256(b"packet-test-pq").0);
        let packet = build_sample_packet(&ed, &pq);

        packet.write_to_dir(&dir).expect("write packet");
        let loaded = ReleasePacket::read_from_dir(&dir).expect("read packet");

        assert_eq!(loaded.manifest, packet.manifest);
        assert_eq!(loaded.manifest_bytes, packet.manifest_bytes);
        assert_eq!(loaded.report, packet.report);
        assert_eq!(loaded.candidate_wasm, packet.candidate_wasm);
        assert_eq!(loaded.classical_signature, packet.classical_signature);
        assert_eq!(loaded.pq_signature, packet.pq_signature);
        assert_eq!(loaded.policy_public, packet.policy_public);
        assert_eq!(loaded.receipt, packet.receipt);
        assert_eq!(loaded.build_info, packet.build_info);

        verify_ed25519_strict(
            &ed.verifying_key_bytes(),
            &loaded.manifest_bytes,
            &loaded.classical_signature.expect("ed sig"),
        )
        .expect("ed verify");
        verify_mldsa65(
            &pq.verifying_key_bytes(),
            &loaded.manifest_bytes,
            &loaded.pq_signature.expect("pq sig"),
        )
        .expect("pq verify");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_oversized_wasm_and_wrong_length_signatures() {
        let dir = unique_packet_dir("bounds");
        fs::create_dir_all(&dir).expect("create dir");

        let manifest = ReleaseManifestV1 {
            operation: OperationKind::ContractUpgrade,
            network_id: compute_network_id("Test SDF Network ; September 2015"),
            gate_contract_id: ContractId32([0x11; 32]),
            target_contract_id: ContractId32([0x22; 32]),
            expected_prev_wasm_hash: Digest32([0x33; 32]),
            new_wasm_hash: Digest32([0x44; 32]),
            target_version: 2,
            report_hash: Digest32([0x55; 32]),
            build_commitment: Digest32::zero(),
            verdict: EvidenceVerdict::Passed,
            policy_epoch: 1,
            release_seq: 1,
            expires_at_ledger: 999,
            classical_key_id: chivyxgurad_protocol::KeyId([0x66; 32]),
            pq_key_id: chivyxgurad_protocol::KeyId([0x77; 32]),
            classical_role: SignerRole::Maintainer,
            pq_role: SignerRole::SecurityReviewer,
        };
        fs::write(dir.join(FILE_MANIFEST_BIN), manifest.encode_bytes()).expect("write manifest");

        // Wrong length classical signature (63 bytes instead of 64).
        fs::write(dir.join(FILE_CLASSICAL_SIG), vec![0_u8; 63]).expect("write bad sig");
        assert!(matches!(
            ReleasePacket::read_from_dir(&dir),
            Err(EvidenceError::UnexpectedFileSize {
                expected: 64,
                actual: 63,
                ..
            })
        ));
        fs::remove_file(dir.join(FILE_CLASSICAL_SIG)).expect("remove bad sig");

        // Wrong length PQ signature (3308 bytes instead of 3309).
        fs::write(dir.join(FILE_PQ_SIG), vec![0_u8; 3308]).expect("write bad pq sig");
        assert!(matches!(
            ReleasePacket::read_from_dir(&dir),
            Err(EvidenceError::UnexpectedFileSize {
                expected: 3309,
                actual: 3308,
                ..
            })
        ));
        fs::remove_file(dir.join(FILE_PQ_SIG)).expect("remove bad pq sig");

        // Oversized candidate.wasm (2 MiB + 1 byte).
        let big_wasm = vec![0_u8; MAX_WASM_BYTES + 1];
        fs::write(dir.join(FILE_CANDIDATE_WASM), &big_wasm).expect("write oversized wasm");
        assert!(matches!(
            ReleasePacket::read_from_dir(&dir),
            Err(EvidenceError::FileTooLarge {
                max_bytes: MAX_WASM_BYTES,
                ..
            })
        ));

        let _ = fs::remove_dir_all(&dir);
    }
}
