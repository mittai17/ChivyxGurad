use std::path::Path;

use anyhow::Result;
use chivyxgurad_verifier::{CheckStatus, verify_packet_offline};
use serde_json::{Value, json};

pub(super) fn inventory(packet: Option<&Path>) -> Result<Value> {
    let report = packet.map(verify_packet_offline).transpose()?;
    let approval = |algorithm, check: Option<CheckStatus>| {
        let readiness = match check {
            Some(CheckStatus::Pass) => "verified",
            Some(CheckStatus::NotChecked)
                if report
                    .as_ref()
                    .is_some_and(|r| r.policy_binding.status == CheckStatus::Pass) =>
            {
                "configured"
            }
            None => "supported",
            _ => "unknown",
        };
        json!({"scope":"packet release approval","algorithm":algorithm,"readiness":readiness})
    };
    Ok(json!({
        "schema_version":1,
        "scope":"local packet and application capabilities; no network lookup",
        "entries":[
            approval("Ed25519", report.as_ref().map(|r| r.classical_signature.status)),
            approval("ML-DSA-65", report.as_ref().map(|r| r.pq_signature.status)),
            {"scope":"ChivyxGurad release approval","algorithm":"ML-DSA-44","readiness":"not supported"},
            {"scope":"ChivyxGurad release approval","algorithm":"ML-DSA-87","readiness":"not supported"},
            {"scope":"deployed transaction envelope","algorithm":null,"readiness":"unknown"},
            {"scope":"deployed contract-account authorization","algorithm":null,"readiness":"unknown"}
        ],
        "packet_status": report.as_ref().map(|r| r.overall_status),
        "ledger_verified":false,
        "note":"Verified here means a packet signature was checked against its supplied public key; it does not establish deployed configuration or execution."
    }))
}
