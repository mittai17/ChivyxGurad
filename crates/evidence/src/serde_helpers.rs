//! Serde helpers for canonical hex digests, ML-DSA-65 public keys, and protocol enums.

use chivyxgurad_protocol::{EvidenceVerdict, MLDSA65_PUBKEY_LEN, OperationKind, SignerRole};
use serde::{Deserialize, Deserializer, Serializer, de};

pub(crate) fn serialize_canonical_json<T: serde::Serialize>(
    value: &T,
) -> Result<Vec<u8>, serde_json::Error> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(crate) mod hex32 {
    use super::{Deserialize, Deserializer, Serializer, de};

    pub(crate) fn serialize<S: Serializer>(bytes: &[u8; 32], ser: S) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&hex::encode(bytes))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<[u8; 32], D::Error> {
        let s = String::deserialize(de)?;
        let mut out = [0_u8; 32];
        hex::decode_to_slice(&s, &mut out)
            .map_err(|_| de::Error::custom("expected 64-character hex string for 32-byte value"))?;
        Ok(out)
    }
}

pub(crate) mod opt_hex32 {
    use super::{Deserialize, Deserializer, Serializer, de};

    #[expect(
        clippy::ref_option,
        reason = "serde(with) serialize contract passes &Option<T>"
    )]
    pub(crate) fn serialize<S: Serializer>(
        value: &Option<[u8; 32]>,
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => ser.serialize_some(&hex::encode(bytes)),
            None => ser.serialize_none(),
        }
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<Option<[u8; 32]>, D::Error> {
        let opt = Option::<String>::deserialize(de)?;
        match opt {
            Some(s) => {
                let mut out = [0_u8; 32];
                hex::decode_to_slice(&s, &mut out).map_err(|_| {
                    de::Error::custom("expected 64-character hex string for 32-byte value")
                })?;
                Ok(Some(out))
            }
            None => Ok(None),
        }
    }
}

pub(crate) mod hex_mldsa65_pk {
    use super::{Deserialize, Deserializer, MLDSA65_PUBKEY_LEN, Serializer, de};

    pub(crate) fn serialize<S: Serializer>(
        bytes: &[u8; MLDSA65_PUBKEY_LEN],
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        ser.serialize_str(&hex::encode(bytes))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<[u8; MLDSA65_PUBKEY_LEN], D::Error> {
        let s = String::deserialize(de)?;
        let mut out = [0_u8; MLDSA65_PUBKEY_LEN];
        hex::decode_to_slice(&s, &mut out).map_err(|_| {
            de::Error::custom("expected 3904-character hex string for ML-DSA-65 public key")
        })?;
        Ok(out)
    }
}

pub(crate) mod verdict_serde {
    use super::{Deserialize, Deserializer, EvidenceVerdict, Serializer, de};

    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde(with) serialize contract passes &T"
    )]
    pub(crate) fn serialize<S: Serializer>(
        verdict: &EvidenceVerdict,
        ser: S,
    ) -> Result<S::Ok, S::Error> {
        let label = match *verdict {
            EvidenceVerdict::Passed => "Passed",
            EvidenceVerdict::PassedWithWarnings => "PassedWithWarnings",
            EvidenceVerdict::Failed => "Failed",
            EvidenceVerdict::Incomplete => "Incomplete",
            _ => return Err(serde::ser::Error::custom("unknown EvidenceVerdict variant")),
        };
        ser.serialize_str(label)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        de: D,
    ) -> Result<EvidenceVerdict, D::Error> {
        let s = String::deserialize(de)?;
        match s.as_str() {
            "Passed" => Ok(EvidenceVerdict::Passed),
            "PassedWithWarnings" => Ok(EvidenceVerdict::PassedWithWarnings),
            "Failed" => Ok(EvidenceVerdict::Failed),
            "Incomplete" => Ok(EvidenceVerdict::Incomplete),
            _ => Err(de::Error::custom("invalid EvidenceVerdict string")),
        }
    }
}

pub(crate) mod role_serde {
    use super::{Deserialize, Deserializer, Serializer, SignerRole, de};

    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde(with) serialize contract passes &T"
    )]
    pub(crate) fn serialize<S: Serializer>(role: &SignerRole, ser: S) -> Result<S::Ok, S::Error> {
        let label = match *role {
            SignerRole::Maintainer => "Maintainer",
            SignerRole::SecurityReviewer => "SecurityReviewer",
            SignerRole::Governance => "Governance",
            _ => return Err(serde::ser::Error::custom("unknown SignerRole variant")),
        };
        ser.serialize_str(label)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<SignerRole, D::Error> {
        let s = String::deserialize(de)?;
        match s.as_str() {
            "Maintainer" => Ok(SignerRole::Maintainer),
            "SecurityReviewer" => Ok(SignerRole::SecurityReviewer),
            "Governance" => Ok(SignerRole::Governance),
            _ => Err(de::Error::custom("invalid SignerRole string")),
        }
    }
}

pub(crate) mod operation_serde {
    use super::{Deserialize, Deserializer, OperationKind, Serializer, de};

    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde(with) serialize contract passes &T"
    )]
    pub(crate) fn serialize<S: Serializer>(op: &OperationKind, ser: S) -> Result<S::Ok, S::Error> {
        let label = match *op {
            OperationKind::ContractUpgrade => "ContractUpgrade",
            OperationKind::KeyRotation => "KeyRotation",
            OperationKind::PolicyFreeze => "PolicyFreeze",
            OperationKind::PolicyUnfreeze => "PolicyUnfreeze",
            OperationKind::SpaceEvidence => "SpaceEvidence",
            _ => return Err(serde::ser::Error::custom("unknown OperationKind variant")),
        };
        ser.serialize_str(label)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<OperationKind, D::Error> {
        let s = String::deserialize(de)?;
        match s.as_str() {
            "ContractUpgrade" => Ok(OperationKind::ContractUpgrade),
            "KeyRotation" => Ok(OperationKind::KeyRotation),
            "PolicyFreeze" => Ok(OperationKind::PolicyFreeze),
            "PolicyUnfreeze" => Ok(OperationKind::PolicyUnfreeze),
            "SpaceEvidence" => Ok(OperationKind::SpaceEvidence),
            _ => Err(de::Error::custom("invalid OperationKind string")),
        }
    }
}
