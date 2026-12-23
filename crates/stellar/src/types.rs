//! Strongly typed request options, simulation results, and on-chain query models.

use std::path::Path;

use chivyxgurad_protocol::{ContractId32, Digest32, KeyId, MLDSA65_PUBKEY_LEN, SignerRole};
use serde::{Deserialize, Serialize};

use crate::error::StellarError;

/// Source WASM input passed to `stellar contract deploy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WasmSource<'a> {
    /// Local `.wasm` file path passed via `--wasm`.
    Path(&'a Path),
    /// Already-uploaded WASM SHA-256 digest passed via `--wasm-hash`.
    Hash(Digest32),
}

/// Optional flags for `stellar contract deploy`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeployOptions {
    /// Optional 32-byte deterministic contract deployment salt (`--salt`).
    pub salt: Option<[u8; 32]>,
    /// Optional local CLI contract alias (`--alias`).
    pub alias: Option<String>,
    /// Optional maximum inclusion fee in stroops (`--inclusion-fee`).
    pub inclusion_fee_stroops: Option<u64>,
}

/// Optional resource and fee overrides for `stellar contract invoke`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InvokeOptions {
    /// Extra CPU instructions allocated when budgeting simulation (`--instruction-leeway`).
    pub instruction_leeway: Option<u64>,
    /// Maximum inclusion fee in stroops (`--inclusion-fee`).
    pub inclusion_fee_stroops: Option<u64>,
    /// Explicit resource fee override in stroops (`--resource-fee`).
    pub resource_fee_stroops: Option<u64>,
}

/// Outcome of simulating a Soroban transaction or `approve_and_execute` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulationResult {
    /// Measured or estimated CPU instructions consumed.
    pub cpu_insns: u64,
    /// Measured or estimated linear memory bytes consumed.
    pub mem_bytes: u64,
    /// Estimated minimum resource fee in stroops.
    pub min_fee_stroops: u64,
    /// Whether simulation succeeded without host or contract errors.
    pub expected_success: bool,
    /// Raw host or contract error string when `expected_success` is `false`.
    pub raw_error: Option<String>,
    /// Diagnostic or contract events emitted during simulation.
    pub diagnostic_events: Vec<String>,
}

impl SimulationResult {
    /// Returns `true` only when simulation succeeded and recorded no error message.
    pub const fn is_success(&self) -> bool {
        self.expected_success && self.raw_error.is_none()
    }
}

/// Final confirmed ledger outcome for a submitted transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TxFinalStatus {
    /// Transaction executed and was committed successfully in a ledger.
    Success,
    /// Transaction was finalized in a ledger with a failure status.
    Failed,
}

/// Observed final ledger outcome and post-transaction contract executable hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOutcome {
    /// 64-character lowercase hex transaction hash.
    pub tx_hash: String,
    /// Confirmed ledger sequence number, when included in a closed ledger.
    pub ledger: Option<u32>,
    /// Final execution status (`Success` or `Failed`; pending is never represented as final).
    pub final_status: TxFinalStatus,
    /// Formatted events captured from the finalized transaction.
    pub events: Vec<String>,
    /// Observed contract WASM SHA-256 hash queried after transaction execution, if requested.
    #[serde(with = "serde_helpers::option_digest32")]
    pub observed_wasm_hash: Option<Digest32>,
}

impl TxOutcome {
    /// Returns `true` only when `final_status` is [`TxFinalStatus::Success`] and a ledger is present.
    pub const fn is_confirmed_success(&self) -> bool {
        matches!(self.final_status, TxFinalStatus::Success) && self.ledger.is_some()
    }
}

/// On-chain pinned hybrid authorization policy returned by `policy()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractPolicy {
    /// Raw 32-byte gate contract ID.
    #[serde(with = "serde_helpers::contract_id32")]
    pub gate_contract_id: ContractId32,
    /// Raw 32-byte target contract ID.
    #[serde(with = "serde_helpers::contract_id32")]
    pub target_contract_id: ContractId32,
    /// Pinned Ed25519 verifying key (32 bytes).
    #[serde(with = "serde_helpers::bytes_32")]
    pub classical_pubkey: [u8; 32],
    /// Pinned Ed25519 key identifier.
    #[serde(with = "serde_helpers::key_id")]
    pub classical_key_id: KeyId,
    /// Pinned classical signer role code.
    pub classical_role: u32,
    /// Pinned ML-DSA-65 verifying key (`1,952` bytes).
    #[serde(with = "serde_helpers::mldsa65_pubkey")]
    pub pq_pubkey: Vec<u8>,
    /// Pinned ML-DSA-65 key identifier.
    #[serde(with = "serde_helpers::key_id")]
    pub pq_key_id: KeyId,
    /// Pinned post-quantum signer role code.
    pub pq_role: u32,
    /// Monotonic policy epoch (`>= 1`).
    #[serde(with = "serde_helpers::u64_flexible")]
    pub policy_epoch: u64,
    /// Last executed release sequence (`0` before first upgrade).
    #[serde(with = "serde_helpers::u64_flexible")]
    pub last_release_seq: u64,
    /// Currently active contract WASM SHA-256 digest.
    #[serde(with = "serde_helpers::digest32")]
    pub current_wasm_hash: Digest32,
    /// Currently active contract version.
    pub current_version: u32,
    /// Whether releases are currently frozen.
    pub frozen: bool,
    /// Ordered independent Ed25519 review keys.
    #[serde(default, with = "serde_helpers::reviewer_keys")]
    pub reviewer_pubkeys: Vec<[u8; 32]>,
    /// Minimum number of reviewer signatures.
    #[serde(default)]
    pub reviewer_threshold: u32,
}

impl ContractPolicy {
    /// Validates structural invariants (exact ML-DSA-65 public key length and valid role codes).
    ///
    /// # Errors
    ///
    /// Returns [`StellarError::UnexpectedOutput`] if `pq_pubkey.len() != 1952` or a role code
    /// is invalid.
    pub fn validate(&self) -> Result<(), StellarError> {
        if self.pq_pubkey.len() != MLDSA65_PUBKEY_LEN {
            return Err(StellarError::UnexpectedOutput {
                context: "ContractPolicy.pq_pubkey".to_owned(),
                details: format!(
                    "expected {MLDSA65_PUBKEY_LEN} bytes, got {}",
                    self.pq_pubkey.len()
                ),
            });
        }
        let classical_u8 =
            u8::try_from(self.classical_role).map_err(|_| StellarError::UnexpectedOutput {
                context: "ContractPolicy.classical_role".to_owned(),
                details: format!("out-of-range role code {}", self.classical_role),
            })?;
        SignerRole::try_from(classical_u8).map_err(|_| StellarError::UnexpectedOutput {
            context: "ContractPolicy.classical_role".to_owned(),
            details: format!("unknown role code {}", self.classical_role),
        })?;
        let pq_u8 = u8::try_from(self.pq_role).map_err(|_| StellarError::UnexpectedOutput {
            context: "ContractPolicy.pq_role".to_owned(),
            details: format!("out-of-range role code {}", self.pq_role),
        })?;
        SignerRole::try_from(pq_u8).map_err(|_| StellarError::UnexpectedOutput {
            context: "ContractPolicy.pq_role".to_owned(),
            details: format!("unknown role code {}", self.pq_role),
        })?;
        if self.reviewer_pubkeys.len() > 8
            || usize::try_from(self.reviewer_threshold)
                .map_or(true, |threshold| threshold > self.reviewer_pubkeys.len())
            || self.reviewer_pubkeys.iter().enumerate().any(|(i, key)| {
                key == &self.classical_pubkey || self.reviewer_pubkeys[..i].contains(key)
            })
        {
            return Err(StellarError::UnexpectedOutput {
                context: "ContractPolicy.reviewer_pubkeys".into(),
                details: "invalid or non-independent reviewer policy".into(),
            });
        }
        Ok(())
    }
}

/// On-chain release receipt returned by `release_receipt(release_seq)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractReleaseReceipt {
    /// Monotonic release sequence.
    #[serde(with = "serde_helpers::u64_flexible")]
    pub release_seq: u64,
    /// Policy epoch under which this release was authorized.
    #[serde(with = "serde_helpers::u64_flexible")]
    pub policy_epoch: u64,
    /// SHA-256 digest of the canonical 340-byte release manifest.
    #[serde(with = "serde_helpers::digest32")]
    pub manifest_digest: Digest32,
    /// SHA-256 digest of the approved candidate WASM executable.
    #[serde(with = "serde_helpers::digest32")]
    pub new_wasm_hash: Digest32,
    /// SHA-256 digest of the committed test report bytes.
    #[serde(with = "serde_helpers::digest32")]
    pub report_hash: Digest32,
    /// Target version activated by this release.
    pub target_version: u32,
    /// Ledger sequence at which execution completed.
    pub executed_at_ledger: u32,
}

pub(crate) mod serde_helpers {
    use chivyxgurad_protocol::{ContractId32, Digest32, KeyId, MLDSA65_PUBKEY_LEN};
    use serde::{Deserialize, Deserializer, Serializer, de};

    fn decode_exact_32(s: &str) -> Result<[u8; 32], String> {
        let bytes = hex::decode(s.trim()).map_err(|err| format!("invalid hex: {err}"))?;
        let len = bytes.len();
        bytes
            .try_into()
            .map_err(|_| format!("expected 32 bytes (64 hex chars), got {len} bytes"))
    }

    pub(crate) mod bytes_32 {
        use super::{Deserializer, Serializer, de, decode_exact_32};
        use serde::Deserialize;

        pub(crate) fn serialize<S: Serializer>(
            val: &[u8; 32],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&hex::encode(val))
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<[u8; 32], D::Error> {
            let s = String::deserialize(deserializer)?;
            decode_exact_32(&s).map_err(de::Error::custom)
        }
    }

    pub(crate) mod reviewer_keys {
        use super::{Deserializer, Serializer, de, decode_exact_32};
        use serde::{Deserialize, Serialize};

        pub(crate) fn serialize<S: Serializer>(
            keys: &[[u8; 32]],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            keys.iter()
                .map(hex::encode)
                .collect::<Vec<_>>()
                .serialize(serializer)
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<[u8; 32]>, D::Error> {
            Vec::<String>::deserialize(deserializer)?
                .iter()
                .map(|s| decode_exact_32(s).map_err(de::Error::custom))
                .collect()
        }
    }

    pub(crate) mod digest32 {
        use super::{Deserializer, Digest32, Serializer, bytes_32};

        pub(crate) fn serialize<S: Serializer>(
            val: &Digest32,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            bytes_32::serialize(&val.0, serializer)
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Digest32, D::Error> {
            bytes_32::deserialize(deserializer).map(Digest32)
        }
    }

    pub(crate) mod option_digest32 {
        use super::{Deserialize, Deserializer, Digest32, Serializer, de, decode_exact_32};

        #[expect(
            clippy::ref_option,
            reason = "serde #[serde(with)] invokes serialize with &Option<T>"
        )]
        pub(crate) fn serialize<S: Serializer>(
            val: &Option<Digest32>,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            match val {
                Some(digest) => serializer.serialize_some(&hex::encode(digest.0)),
                None => serializer.serialize_none(),
            }
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Option<Digest32>, D::Error> {
            let opt = Option::<String>::deserialize(deserializer)?;
            opt.map(|s| decode_exact_32(&s).map(Digest32).map_err(de::Error::custom))
                .transpose()
        }
    }

    pub(crate) mod contract_id32 {
        use super::{ContractId32, Deserializer, Serializer, bytes_32};

        pub(crate) fn serialize<S: Serializer>(
            val: &ContractId32,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            bytes_32::serialize(&val.0, serializer)
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<ContractId32, D::Error> {
            bytes_32::deserialize(deserializer).map(ContractId32)
        }
    }

    pub(crate) mod key_id {
        use super::{Deserializer, KeyId, Serializer, bytes_32};

        pub(crate) fn serialize<S: Serializer>(
            val: &KeyId,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            bytes_32::serialize(&val.0, serializer)
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<KeyId, D::Error> {
            bytes_32::deserialize(deserializer).map(KeyId)
        }
    }

    pub(crate) mod mldsa65_pubkey {
        use super::{Deserialize, Deserializer, MLDSA65_PUBKEY_LEN, Serializer, de};

        pub(crate) fn serialize<S: Serializer>(
            val: &[u8],
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            serializer.serialize_str(&hex::encode(val))
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<Vec<u8>, D::Error> {
            let s = String::deserialize(deserializer)?;
            let bytes = hex::decode(s.trim()).map_err(de::Error::custom)?;
            if bytes.len() != MLDSA65_PUBKEY_LEN {
                return Err(de::Error::custom(format!(
                    "expected {MLDSA65_PUBKEY_LEN} bytes for ML-DSA-65 pubkey, got {}",
                    bytes.len()
                )));
            }
            Ok(bytes)
        }
    }

    pub(crate) mod u64_flexible {
        use super::{Deserializer, Serializer, de};
        use core::fmt;

        #[expect(
            clippy::trivially_copy_pass_by_ref,
            reason = "serde #[serde(with)] invokes serialize with &u64"
        )]
        pub(crate) fn serialize<S: Serializer>(
            val: &u64,
            serializer: S,
        ) -> Result<S::Ok, S::Error> {
            serializer.serialize_u64(*val)
        }

        pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
            deserializer: D,
        ) -> Result<u64, D::Error> {
            struct U64Visitor;

            impl de::Visitor<'_> for U64Visitor {
                type Value = u64;

                fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                    formatter.write_str("a u64 integer or base-10 string")
                }

                fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                    Ok(value)
                }

                fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                    u64::try_from(value)
                        .map_err(|_| E::custom(format!("negative integer for u64: {value}")))
                }

                fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                    value
                        .trim()
                        .parse::<u64>()
                        .map_err(|err| E::custom(format!("invalid u64 string: {err}")))
                }
            }

            deserializer.deserialize_any(U64Visitor)
        }
    }
}
