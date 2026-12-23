//! Portable release packet serialization, differential reports, and receipt records.

pub mod interface;
pub mod metadata;
pub mod packet;
pub mod report;
pub(crate) mod serde_helpers;

use chivyxgurad_protocol::{
    ED25519_SIG_LEN, MLDSA65_SIG_LEN, ProtocolError, RELEASE_MANIFEST_V1_LEN,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use crate::interface::{
    INTERFACE_REPORT_SCHEMA_VERSION, InterfaceCompatibility, InterfaceReport,
};
pub use crate::metadata::{BuildInfo, ManifestView, PolicyPublic, ReceiptRecord};
pub use crate::packet::ReleasePacket;
pub use crate::report::{DiffReport, ScenarioResult, ScenarioStatus};

/// Maximum permitted `candidate.wasm` size (2 MiB).
pub const MAX_WASM_BYTES: usize = 2 * 1024 * 1024;

/// Maximum permitted `report.json` size (4 MiB).
pub const MAX_REPORT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum permitted size for metadata JSON files (`policy-public.json`, `receipt.json`, `build-info.json`, `manifest.json`).
pub const MAX_JSON_METADATA_BYTES: usize = 1024 * 1024;

/// Exact byte length required for `manifest.bin`.
pub const MANIFEST_BIN_BYTES: usize = RELEASE_MANIFEST_V1_LEN;

/// Exact byte length required for `classical-signature.bin`.
pub const CLASSICAL_SIG_BYTES: usize = ED25519_SIG_LEN;

/// Exact byte length required for `pq-signature.bin`.
pub const PQ_SIG_BYTES: usize = MLDSA65_SIG_LEN;

/// Error returned when reading, validating, or writing release evidence files.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum EvidenceError {
    /// Underlying I/O error.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization or deserialization error.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Canonical binary manifest decoding error.
    #[error("protocol error: {0}")]
    Protocol(#[from] ProtocolError),
    /// Bounded file size cap was exceeded.
    #[error("file {path} exceeds maximum size {max_bytes} bytes (observed {actual_bytes} bytes)")]
    FileTooLarge {
        /// File path or logical artifact name.
        path: String,
        /// Configured upper bound in bytes.
        max_bytes: usize,
        /// Observed byte length.
        actual_bytes: u64,
    },
    /// Fixed-size file did not match its exact expected byte length.
    #[error("file {path} must be exactly {expected} bytes, got {actual}")]
    UnexpectedFileSize {
        /// File path or logical artifact name.
        path: String,
        /// Required exact byte length.
        expected: usize,
        /// Observed byte length.
        actual: usize,
    },
    /// Required file was absent from the release packet directory.
    #[error("missing required packet file: {path}")]
    MissingRequiredFile {
        /// Missing file path.
        path: String,
    },
    /// File path was a symlink or non-regular file.
    #[error("unsupported or unsafe file type (must be regular non-symlink file): {path}")]
    InsecureFileType {
        /// Rejected path.
        path: String,
    },
    /// JSON schema version is not supported.
    #[error("unsupported {kind} schema_version {version}")]
    UnsupportedSchemaVersion {
        /// JSON artifact kind.
        kind: &'static str,
        /// Encountered schema version.
        version: u16,
    },
    /// Inconsistent internal packet fields or key-ID binding.
    #[error("invalid evidence binding: {detail}")]
    InvalidBinding {
        /// Non-secret validation failure detail.
        detail: String,
    },
}

/// Unified release lifecycle status aligned with Master Plan Section 13.3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ReleaseStatus {
    /// Unsigned manifest.
    Draft,
    /// Observed differential test failures.
    TestsFailed,
    /// Missing one or more required hybrid signatures.
    AwaitingApprovals,
    /// Signatures and local checks pass; not yet executed on-chain.
    Ready,
    /// Transaction submitted; final status not yet confirmed.
    Submitted,
    /// Rejected by policy or on-chain verification.
    Rejected,
    /// Confirmed executed on-chain.
    Executed,
    /// Independently verified against packet and ledger receipt.
    Verified,
    /// Unavailable packet, unsupported policy, or stale evidence.
    Incomplete,
    /// Historical release no longer matching observed active executable.
    Superseded,
}

#[cfg(test)]
mod golden_vectors {
    use std::fs;
    use std::path::PathBuf;

    use chivyxgurad_crypto::{
        Ed25519SigningKey, MlDsa65SigningKey, compute_ed25519_key_id, compute_mldsa65_key_id,
        compute_network_id, sha256, verify_ed25519_strict, verify_mldsa65,
    };
    use chivyxgurad_protocol::{
        ContractId32, Digest32, ED25519_PUBKEY_LEN, ED25519_SIG_LEN, EvidenceVerdict,
        MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, OperationKind, RELEASE_MANIFEST_V1_LEN,
        ReleaseManifestV1, SignerRole,
    };
    use serde::{Deserialize, Serialize};

    use crate::serde_helpers::serialize_canonical_json;

    #[test]
    fn p1_policy_domain_vectors_match() {
        let ed = include_bytes!("../../../fixtures/test-vectors/golden_ed25519_pk.bin");
        let pq = include_bytes!("../../../fixtures/test-vectors/golden_mldsa65_pk.bin");
        let manifest = include_bytes!("../../../fixtures/test-vectors/golden_manifest.bin");
        let expected = include_str!("../../../fixtures/test-vectors/policy_v1_golden.txt");
        let commitment = chivyxgurad_crypto::compute_key_rotation_commitment(
            ed,
            pq,
            SignerRole::Maintainer,
            SignerRole::SecurityReviewer,
            2,
        );
        let message = chivyxgurad_crypto::compute_reviewer_attestation_message(manifest);
        assert_eq!(
            format!("{}\n{}\n", hex::encode(commitment.0), hex::encode(message)),
            expected
        );
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct GoldenVectorFile {
        description: String,
        network_passphrase: String,
        network_id_hex: String,
        gate_contract_id_hex: String,
        target_contract_id_hex: String,
        expected_prev_wasm_hash_hex: String,
        new_wasm_hash_hex: String,
        target_version: u32,
        report_hash_hex: String,
        build_commitment_hex: String,
        verdict: String,
        policy_epoch: u64,
        release_seq: u64,
        expires_at_ledger: u32,
        classical_role: String,
        pq_role: String,
        classical_pubkey_hex: String,
        classical_key_id_hex: String,
        pq_pubkey_hex: String,
        pq_key_id_hex: String,
        manifest_bytes_hex: String,
        manifest_digest_hex: String,
        classical_signature_hex: String,
        pq_signature_hex: String,
    }

    struct ComputedVectors {
        json_bytes: Vec<u8>,
        manifest_bytes: [u8; RELEASE_MANIFEST_V1_LEN],
        ed_pk: [u8; ED25519_PUBKEY_LEN],
        pq_pk: [u8; MLDSA65_PUBKEY_LEN],
        classical_sig: [u8; ED25519_SIG_LEN],
        pq_sig: [u8; MLDSA65_SIG_LEN],
    }

    fn compute_golden_vectors() -> ComputedVectors {
        let ed = Ed25519SigningKey::from_seed_bytes(sha256(b"chivyxgurad-kat-v1-ed25519-seed").0);
        let pq = MlDsa65SigningKey::from_seed_bytes(sha256(b"chivyxgurad-kat-v1-mldsa65-seed").0);

        let passphrase = "Test SDF Network ; September 2015";
        let network_id = compute_network_id(passphrase);
        let gate_contract_id = ContractId32(sha256(b"chivyxgurad-kat-v1-gate-contract").0);
        let target_contract_id = ContractId32(sha256(b"chivyxgurad-kat-v1-target-contract").0);
        let prev_wasm = sha256(b"chivyxgurad-kat-v1-wasm-v1");
        let new_wasm = sha256(b"chivyxgurad-kat-v1-wasm-v2");
        let report_hash = sha256(b"chivyxgurad-kat-v1-report");
        let build_commitment = sha256(b"chivyxgurad-kat-v1-build");

        let manifest = ReleaseManifestV1 {
            operation: OperationKind::ContractUpgrade,
            network_id,
            gate_contract_id,
            target_contract_id,
            expected_prev_wasm_hash: prev_wasm,
            new_wasm_hash: new_wasm,
            target_version: 2,
            report_hash,
            build_commitment,
            verdict: EvidenceVerdict::Passed,
            policy_epoch: 1,
            release_seq: 1,
            expires_at_ledger: 1_000_000,
            classical_key_id: ed.key_id(),
            pq_key_id: pq.key_id(),
            classical_role: SignerRole::Maintainer,
            pq_role: SignerRole::SecurityReviewer,
        };
        let manifest_bytes = manifest.encode_bytes();
        let manifest_digest = sha256(&manifest_bytes);
        let ed_pk = ed.verifying_key_bytes();
        let pq_pk = pq.verifying_key_bytes();
        let classical_sig = ed.sign(&manifest_bytes);
        let pq_sig = pq.sign(&manifest_bytes).expect("golden ML-DSA-65 sign");

        let doc = GoldenVectorFile {
            description: "ChivyxGurad V1 canonical ReleaseManifestV1 + hybrid Ed25519 and pure FIPS 204 ML-DSA-65 golden test vectors (public values only)".to_owned(),
            network_passphrase: passphrase.to_owned(),
            network_id_hex: hex::encode(network_id.0),
            gate_contract_id_hex: hex::encode(gate_contract_id.0),
            target_contract_id_hex: hex::encode(target_contract_id.0),
            expected_prev_wasm_hash_hex: hex::encode(prev_wasm.0),
            new_wasm_hash_hex: hex::encode(new_wasm.0),
            target_version: 2,
            report_hash_hex: hex::encode(report_hash.0),
            build_commitment_hex: hex::encode(build_commitment.0),
            verdict: "Passed".to_owned(),
            policy_epoch: 1,
            release_seq: 1,
            expires_at_ledger: 1_000_000,
            classical_role: "Maintainer".to_owned(),
            pq_role: "SecurityReviewer".to_owned(),
            classical_pubkey_hex: hex::encode(ed_pk),
            classical_key_id_hex: hex::encode(ed.key_id().0),
            pq_pubkey_hex: hex::encode(pq_pk),
            pq_key_id_hex: hex::encode(pq.key_id().0),
            manifest_bytes_hex: hex::encode(manifest_bytes),
            manifest_digest_hex: hex::encode(manifest_digest.0),
            classical_signature_hex: hex::encode(classical_sig),
            pq_signature_hex: hex::encode(pq_sig),
        };
        let json_bytes = serialize_canonical_json(&doc).expect("golden json");

        ComputedVectors {
            json_bytes,
            manifest_bytes,
            ed_pk,
            pq_pk,
            classical_sig,
            pq_sig,
        }
    }

    fn vectors_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/test-vectors")
    }

    #[test]
    fn golden_vectors_match_and_verify() {
        let computed = compute_golden_vectors();
        let dir = vectors_dir();

        if std::env::var_os("CHIVYXGURAD_REGENERATE_VECTORS").is_some() {
            fs::create_dir_all(&dir).expect("create test-vectors dir");
            fs::write(dir.join("release_v1_golden.json"), &computed.json_bytes)
                .expect("write release_v1_golden.json");
            fs::write(dir.join("golden_manifest.bin"), computed.manifest_bytes)
                .expect("write golden_manifest.bin");
            fs::write(dir.join("golden_ed25519_pk.bin"), computed.ed_pk)
                .expect("write golden_ed25519_pk.bin");
            fs::write(dir.join("golden_mldsa65_pk.bin"), computed.pq_pk)
                .expect("write golden_mldsa65_pk.bin");
            fs::write(dir.join("golden_classical_sig.bin"), computed.classical_sig)
                .expect("write golden_classical_sig.bin");
            fs::write(dir.join("golden_pq_sig.bin"), computed.pq_sig)
                .expect("write golden_pq_sig.bin");
        }

        let disk_json = fs::read(dir.join("release_v1_golden.json")).expect("read golden json");
        let disk_manifest = fs::read(dir.join("golden_manifest.bin")).expect("read manifest.bin");
        let disk_ed_pk = fs::read(dir.join("golden_ed25519_pk.bin")).expect("read ed pk");
        let disk_pq_pk = fs::read(dir.join("golden_mldsa65_pk.bin")).expect("read pq pk");
        let disk_ed_sig = fs::read(dir.join("golden_classical_sig.bin")).expect("read ed sig");
        let disk_pq_sig = fs::read(dir.join("golden_pq_sig.bin")).expect("read pq sig");

        assert_eq!(disk_json, computed.json_bytes);
        assert_eq!(disk_manifest.as_slice(), computed.manifest_bytes.as_slice());
        assert_eq!(disk_ed_pk.as_slice(), computed.ed_pk.as_slice());
        assert_eq!(disk_pq_pk.as_slice(), computed.pq_pk.as_slice());
        assert_eq!(disk_ed_sig.as_slice(), computed.classical_sig.as_slice());
        assert_eq!(disk_pq_sig.as_slice(), computed.pq_sig.as_slice());

        let decoded = chivyxgurad_protocol::ReleaseManifestV1::decode_bytes(&disk_manifest)
            .expect("decode golden manifest");
        assert_eq!(
            decoded.classical_key_id,
            compute_ed25519_key_id(&computed.ed_pk)
        );
        assert_eq!(decoded.pq_key_id, compute_mldsa65_key_id(&computed.pq_pk));

        verify_ed25519_strict(
            &computed.ed_pk,
            &computed.manifest_bytes,
            &computed.classical_sig,
        )
        .expect("golden Ed25519 signature verifies");
        verify_mldsa65(&computed.pq_pk, &computed.manifest_bytes, &computed.pq_sig)
            .expect("golden ML-DSA-65 signature verifies");

        let mut tampered_manifest = computed.manifest_bytes;
        tampered_manifest[188] ^= 0x01;
        assert!(
            verify_ed25519_strict(&computed.ed_pk, &tampered_manifest, &computed.classical_sig)
                .is_err()
        );
        assert!(verify_mldsa65(&computed.pq_pk, &tampered_manifest, &computed.pq_sig).is_err());
        let _ = Digest32::zero();
    }
}
