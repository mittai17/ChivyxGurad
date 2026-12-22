//! Canonical fixed-width binary manifest encoding and decoding.

use crate::domain::{
    RELEASE_DOMAIN_V1, RELEASE_MANIFEST_V1_LEN, RELEASE_MANIFEST_VERSION_V1,
    SPACE_EVIDENCE_DOMAIN_V1, SPACE_EVIDENCE_MANIFEST_V1_LEN, SPACE_EVIDENCE_VERSION_V1,
};
use crate::error::ProtocolError;
use crate::types::{
    ContractId32, Digest32, EvidenceVerdict, KeyId, NetworkId32, OperationKind, SignerRole,
};

/// Canonical 340-byte release authorization manifest signed by Ed25519 and ML-DSA-65.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseManifestV1 {
    /// Operation being authorized (must not be `SpaceEvidence`).
    pub operation: OperationKind,
    /// Stellar network identifier (`SHA-256(network_passphrase)`).
    pub network_id: NetworkId32,
    /// Authorizing policy gate contract ID.
    pub gate_contract_id: ContractId32,
    /// Target contract ID being upgraded or governed.
    pub target_contract_id: ContractId32,
    /// Expected SHA-256 of currently active WASM executable.
    pub expected_prev_wasm_hash: Digest32,
    /// SHA-256 of exact candidate WASM binary.
    pub new_wasm_hash: Digest32,
    /// Monotonic target contract version number.
    pub target_version: u32,
    /// SHA-256 of exact `report.json` bytes.
    pub report_hash: Digest32,
    /// SHA-256 of canonical `build-info.json` (or zero if omitted).
    pub build_commitment: Digest32,
    /// Signer-attested evidence verdict.
    pub verdict: EvidenceVerdict,
    /// Expected active policy epoch (`>= 1`).
    pub policy_epoch: u64,
    /// Monotonic release sequence (`last_release_seq + 1`).
    pub release_seq: u64,
    /// Inclusive expiration ledger sequence.
    pub expires_at_ledger: u32,
    /// Expected Ed25519 key identifier matching pinned policy.
    pub classical_key_id: KeyId,
    /// Expected ML-DSA-65 key identifier matching pinned policy.
    pub pq_key_id: KeyId,
    /// Role bound to the classical signer.
    pub classical_role: SignerRole,
    /// Role bound to the post-quantum signer.
    pub pq_role: SignerRole,
}

impl ReleaseManifestV1 {
    /// Encodes the manifest into its exact 340-byte canonical big-endian wire format.
    pub fn encode_bytes(&self) -> [u8; RELEASE_MANIFEST_V1_LEN] {
        let mut out = [0_u8; RELEASE_MANIFEST_V1_LEN];
        out[0..22].copy_from_slice(RELEASE_DOMAIN_V1);
        out[22..24].copy_from_slice(&RELEASE_MANIFEST_VERSION_V1.to_be_bytes());
        out[24] = self.operation.to_u8();
        out[25..57].copy_from_slice(self.network_id.as_bytes());
        out[57..89].copy_from_slice(self.gate_contract_id.as_bytes());
        out[89..121].copy_from_slice(self.target_contract_id.as_bytes());
        out[121..153].copy_from_slice(self.expected_prev_wasm_hash.as_bytes());
        out[153..185].copy_from_slice(self.new_wasm_hash.as_bytes());
        out[185..189].copy_from_slice(&self.target_version.to_be_bytes());
        out[189..221].copy_from_slice(self.report_hash.as_bytes());
        out[221..253].copy_from_slice(self.build_commitment.as_bytes());
        out[253] = self.verdict.to_u8();
        out[254..262].copy_from_slice(&self.policy_epoch.to_be_bytes());
        out[262..270].copy_from_slice(&self.release_seq.to_be_bytes());
        out[270..274].copy_from_slice(&self.expires_at_ledger.to_be_bytes());
        out[274..306].copy_from_slice(self.classical_key_id.as_bytes());
        out[306..338].copy_from_slice(self.pq_key_id.as_bytes());
        out[338] = self.classical_role.to_u8();
        out[339] = self.pq_role.to_u8();
        out
    }

    /// Decodes a 340-byte slice into [`ReleaseManifestV1`], failing closed on any invalid field.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] if `bytes.len() != 340`, the domain tag mismatches,
    /// the format version is unsupported, or any enum byte is invalid (including `SpaceEvidence`).
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != RELEASE_MANIFEST_V1_LEN {
            return Err(ProtocolError::InvalidLength {
                expected: RELEASE_MANIFEST_V1_LEN,
                actual: bytes.len(),
            });
        }
        if &bytes[0..22] != RELEASE_DOMAIN_V1 {
            return Err(ProtocolError::InvalidDomain);
        }
        let format_version = u16::from_be_bytes([bytes[22], bytes[23]]);
        if format_version != RELEASE_MANIFEST_VERSION_V1 {
            return Err(ProtocolError::UnsupportedFormatVersion(format_version));
        }

        let operation = OperationKind::try_from(bytes[24])?;
        if operation == OperationKind::SpaceEvidence {
            return Err(ProtocolError::InvalidOperation(bytes[24]));
        }

        let verdict = EvidenceVerdict::try_from(bytes[253])?;
        let classical_role = SignerRole::try_from(bytes[338])?;
        let pq_role = SignerRole::try_from(bytes[339])?;

        Ok(Self {
            operation,
            network_id: NetworkId32(copy_32(&bytes[25..57])),
            gate_contract_id: ContractId32(copy_32(&bytes[57..89])),
            target_contract_id: ContractId32(copy_32(&bytes[89..121])),
            expected_prev_wasm_hash: Digest32(copy_32(&bytes[121..153])),
            new_wasm_hash: Digest32(copy_32(&bytes[153..185])),
            target_version: u32::from_be_bytes([bytes[185], bytes[186], bytes[187], bytes[188]]),
            report_hash: Digest32(copy_32(&bytes[189..221])),
            build_commitment: Digest32(copy_32(&bytes[221..253])),
            verdict,
            policy_epoch: u64::from_be_bytes(copy_8(&bytes[254..262])),
            release_seq: u64::from_be_bytes(copy_8(&bytes[262..270])),
            expires_at_ledger: u32::from_be_bytes([bytes[270], bytes[271], bytes[272], bytes[273]]),
            classical_key_id: KeyId(copy_32(&bytes[274..306])),
            pq_key_id: KeyId(copy_32(&bytes[306..338])),
            classical_role,
            pq_role,
        })
    }
}

/// Canonical 308-byte aerospace evidence publication manifest (Master Plan Section 25.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpaceEvidenceManifestV1 {
    /// Stellar network identifier.
    pub network_id: NetworkId32,
    /// Dedicated space-evidence registry contract ID.
    pub registry_contract_id: ContractId32,
    /// Pseudonymous record identifier digest.
    pub record_id: Digest32,
    /// SHA-256 of scientific evidence `report.json`.
    pub report_hash: Digest32,
    /// SHA-256 of input dataset or snapshot.
    pub dataset_hash: Digest32,
    /// SHA-256 of executable, model, and method configuration.
    pub model_config_hash: Digest32,
    /// Expected active policy epoch (`>= 1`).
    pub policy_epoch: u64,
    /// Monotonic publication sequence (`>= 1`).
    pub evidence_seq: u64,
    /// Inclusive expiration ledger sequence.
    pub expires_at_ledger: u32,
    /// Expected Ed25519 key identifier.
    pub classical_key_id: KeyId,
    /// Expected ML-DSA-65 key identifier.
    pub pq_key_id: KeyId,
}

impl SpaceEvidenceManifestV1 {
    /// Encodes the space evidence manifest into its exact 308-byte canonical big-endian wire format.
    pub fn encode_bytes(&self) -> [u8; SPACE_EVIDENCE_MANIFEST_V1_LEN] {
        let mut out = [0_u8; SPACE_EVIDENCE_MANIFEST_V1_LEN];
        out[0..29].copy_from_slice(SPACE_EVIDENCE_DOMAIN_V1);
        out[29..31].copy_from_slice(&SPACE_EVIDENCE_VERSION_V1.to_be_bytes());
        out[31] = OperationKind::SpaceEvidence.to_u8();
        out[32..64].copy_from_slice(self.network_id.as_bytes());
        out[64..96].copy_from_slice(self.registry_contract_id.as_bytes());
        out[96..128].copy_from_slice(self.record_id.as_bytes());
        out[128..160].copy_from_slice(self.report_hash.as_bytes());
        out[160..192].copy_from_slice(self.dataset_hash.as_bytes());
        out[192..224].copy_from_slice(self.model_config_hash.as_bytes());
        out[224..232].copy_from_slice(&self.policy_epoch.to_be_bytes());
        out[232..240].copy_from_slice(&self.evidence_seq.to_be_bytes());
        out[240..244].copy_from_slice(&self.expires_at_ledger.to_be_bytes());
        out[244..276].copy_from_slice(self.classical_key_id.as_bytes());
        out[276..308].copy_from_slice(self.pq_key_id.as_bytes());
        out
    }

    /// Decodes a 308-byte slice into [`SpaceEvidenceManifestV1`], failing closed on invalid inputs.
    ///
    /// # Errors
    ///
    /// Returns [`ProtocolError`] if `bytes.len() != 308`, the domain tag mismatches,
    /// the format version is unsupported, or `operation != SpaceEvidence`.
    pub fn decode_bytes(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != SPACE_EVIDENCE_MANIFEST_V1_LEN {
            return Err(ProtocolError::InvalidLength {
                expected: SPACE_EVIDENCE_MANIFEST_V1_LEN,
                actual: bytes.len(),
            });
        }
        if &bytes[0..29] != SPACE_EVIDENCE_DOMAIN_V1 {
            return Err(ProtocolError::InvalidDomain);
        }
        let format_version = u16::from_be_bytes([bytes[29], bytes[30]]);
        if format_version != SPACE_EVIDENCE_VERSION_V1 {
            return Err(ProtocolError::UnsupportedFormatVersion(format_version));
        }
        let operation = OperationKind::try_from(bytes[31])?;
        if operation != OperationKind::SpaceEvidence {
            return Err(ProtocolError::InvalidOperation(bytes[31]));
        }

        Ok(Self {
            network_id: NetworkId32(copy_32(&bytes[32..64])),
            registry_contract_id: ContractId32(copy_32(&bytes[64..96])),
            record_id: Digest32(copy_32(&bytes[96..128])),
            report_hash: Digest32(copy_32(&bytes[128..160])),
            dataset_hash: Digest32(copy_32(&bytes[160..192])),
            model_config_hash: Digest32(copy_32(&bytes[192..224])),
            policy_epoch: u64::from_be_bytes(copy_8(&bytes[224..232])),
            evidence_seq: u64::from_be_bytes(copy_8(&bytes[232..240])),
            expires_at_ledger: u32::from_be_bytes([bytes[240], bytes[241], bytes[242], bytes[243]]),
            classical_key_id: KeyId(copy_32(&bytes[244..276])),
            pq_key_id: KeyId(copy_32(&bytes[276..308])),
        })
    }
}

fn copy_32(slice: &[u8]) -> [u8; 32] {
    let mut buf = [0_u8; 32];
    buf.copy_from_slice(slice);
    buf
}

fn copy_8(slice: &[u8]) -> [u8; 8] {
    let mut buf = [0_u8; 8];
    buf.copy_from_slice(slice);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_release_manifest() -> ReleaseManifestV1 {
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

    #[test]
    fn release_manifest_roundtrip_and_layout() {
        let manifest = sample_release_manifest();
        let bytes = manifest.encode_bytes();
        assert_eq!(bytes.len(), 340);
        assert_eq!(&bytes[0..22], b"CHIVYXGURAD/RELEASE/V1");
        assert_eq!(&bytes[22..24], &[0, 1]);
        assert_eq!(bytes[24], 1);
        assert_eq!(&bytes[185..189], &[0, 0, 0, 2]);
        assert_eq!(bytes[253], 1);
        assert_eq!(bytes[338], 1);
        assert_eq!(bytes[339], 2);

        let decoded = ReleaseManifestV1::decode_bytes(&bytes).expect("valid release manifest");
        assert_eq!(decoded, manifest);
    }

    #[test]
    fn release_manifest_rejects_bad_length_domain_version_and_space_op() {
        let bytes = sample_release_manifest().encode_bytes();

        assert_eq!(
            ReleaseManifestV1::decode_bytes(&bytes[..339]),
            Err(ProtocolError::InvalidLength {
                expected: 340,
                actual: 339,
            })
        );

        let mut bad_domain = bytes;
        bad_domain[0] = b'X';
        assert_eq!(
            ReleaseManifestV1::decode_bytes(&bad_domain),
            Err(ProtocolError::InvalidDomain)
        );

        let mut bad_version = bytes;
        bad_version[23] = 2;
        assert_eq!(
            ReleaseManifestV1::decode_bytes(&bad_version),
            Err(ProtocolError::UnsupportedFormatVersion(2))
        );

        let mut space_op = bytes;
        space_op[24] = OperationKind::SpaceEvidence.to_u8();
        assert_eq!(
            ReleaseManifestV1::decode_bytes(&space_op),
            Err(ProtocolError::InvalidOperation(5))
        );
    }

    #[test]
    fn space_manifest_roundtrip_and_domain_separation() {
        let space = SpaceEvidenceManifestV1 {
            network_id: NetworkId32([0x01; 32]),
            registry_contract_id: ContractId32([0x02; 32]),
            record_id: Digest32([0x03; 32]),
            report_hash: Digest32([0x04; 32]),
            dataset_hash: Digest32([0x05; 32]),
            model_config_hash: Digest32([0x06; 32]),
            policy_epoch: 1,
            evidence_seq: 42,
            expires_at_ledger: 123_456,
            classical_key_id: KeyId([0x07; 32]),
            pq_key_id: KeyId([0x08; 32]),
        };
        let bytes = space.encode_bytes();
        assert_eq!(bytes.len(), 308);
        assert_eq!(&bytes[0..29], b"CHIVYXGURAD/SPACE-EVIDENCE/V1");

        let decoded = SpaceEvidenceManifestV1::decode_bytes(&bytes).expect("valid space manifest");
        assert_eq!(decoded, space);

        assert!(ReleaseManifestV1::decode_bytes(&bytes).is_err());
    }
}
