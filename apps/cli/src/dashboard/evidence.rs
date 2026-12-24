//! Bounded, local, read-only evidence loaders for the terminal dashboard.

use chivyxgurad_evidence::{
    DiffReport, MAX_JSON_METADATA_BYTES, MAX_REPORT_BYTES, ManifestView, ReceiptRecord,
    ScenarioStatus,
    packet::{FILE_RECEIPT, FILE_REPORT_JSON, read_bounded_file},
};
use chivyxgurad_verifier::{VerificationReport, verify_packet_offline};

use super::Inputs;

/// Loads the three dashboard pages (`Verify`, `Comparison`, `Receipt`).
pub(super) fn load(inputs: &Inputs) -> [Vec<String>; 3] {
    [
        verify_page(inputs),
        comparison_page(inputs),
        receipt_page(inputs),
    ]
}

fn verify_page(inputs: &Inputs) -> Vec<String> {
    let mut lines = vec!["RELEASE PACKET — OFFLINE CHECK".to_owned(), String::new()];
    let Some(packet) = inputs.packet.as_deref() else {
        lines.push("No --packet directory was supplied.".to_owned());
        lines.push(
            "Pass --packet <DIR> to inspect an exported or prepared release packet offline."
                .to_owned(),
        );
        lines.push(
            "Offline checks never contact Stellar RPC and never set is_verified = true.".to_owned(),
        );
        return lines;
    };
    kv(&mut lines, "Packet path", packet.display().to_string());
    match verify_packet_offline(packet) {
        Ok(report) => append_offline_report(&mut lines, &report),
        Err(err) => {
            lines.push(format!(
                "ERROR: packet verification failed: {}",
                clean(&err.to_string())
            ));
            lines.push(
                "Inspect the packet directory, or run chivyxgurad --json verify --packet <DIR>."
                    .to_owned(),
            );
        }
    }
    lines
}

fn append_offline_report(lines: &mut Vec<String>, report: &VerificationReport) {
    kv(
        lines,
        "Overall status",
        format!("{:?}", report.overall_status),
    );
    kv(
        lines,
        "Independently verified",
        report.is_verified.to_string(),
    );
    lines.push(
        "Offline verification only: ledger receipt, live expiry, and final TxOutcome are not checked."
            .to_owned(),
    );
    lines.push(String::new());
    if let Some(manifest) = &report.manifest {
        append_manifest_commitments(lines, manifest);
    }
    lines.push("INDEPENDENT CHECKS".to_owned());
    for check in report.checks() {
        lines.push(format!(
            "[{}] {}",
            check.status,
            check.name.replace('_', " ")
        ));
        kv(lines, "  Detail", check.detail.clone());
    }
}

fn append_manifest_commitments(lines: &mut Vec<String>, manifest: &ManifestView) {
    lines.push("MANIFEST COMMITMENTS".to_owned());
    kv(
        lines,
        "Manifest SHA-256",
        hex::encode(manifest.manifest_digest),
    );
    kv(
        lines,
        "Target contract",
        format!("{}", stellar_strkey::Contract(manifest.target_contract_id)),
    );
    kv(
        lines,
        "Gate contract",
        format!("{}", stellar_strkey::Contract(manifest.gate_contract_id)),
    );
    kv(lines, "Target version", manifest.target_version.to_string());
    kv(lines, "Release sequence", manifest.release_seq.to_string());
    kv(lines, "Policy epoch", manifest.policy_epoch.to_string());
    kv(
        lines,
        "Expires at ledger",
        manifest.expires_at_ledger.to_string(),
    );
    kv(
        lines,
        "Expected previous WASM",
        hex::encode(manifest.expected_prev_wasm_hash),
    );
    kv(lines, "Candidate WASM", hex::encode(manifest.new_wasm_hash));
    kv(
        lines,
        "Report commitment",
        hex::encode(manifest.report_hash),
    );
    kv(
        lines,
        "Build commitment",
        hex::encode(manifest.build_commitment),
    );
    kv(lines, "Operation", format!("{:?}", manifest.operation));
    kv(lines, "Verdict", format!("{:?}", manifest.verdict));
    lines.push(String::new());
}

fn comparison_page(inputs: &Inputs) -> Vec<String> {
    let mut lines = vec!["DIFFERENTIAL COMPARISON REPORT".to_owned(), String::new()];
    let path = if let Some(report) = inputs.report.as_deref() {
        report.to_path_buf()
    } else if let Some(packet) = inputs.packet.as_deref() {
        let candidate = packet.join(FILE_REPORT_JSON);
        if !candidate.exists() {
            lines.push("No report.json was found in the --packet directory.".to_owned());
            lines.push(
                "Pass --report <report.json> to inspect a local differential report. Unsigned reports cannot authorize an upgrade."
                    .to_owned(),
            );
            return lines;
        }
        candidate
    } else {
        lines.push("No --report file was supplied.".to_owned());
        lines.push(
            "Pass --report <report.json> to inspect a local differential report. Unsigned reports cannot authorize an upgrade."
                .to_owned(),
        );
        return lines;
    };
    kv(&mut lines, "Report path", path.display().to_string());
    let bytes = match read_bounded_file(&path, MAX_REPORT_BYTES) {
        Ok(bytes) => bytes,
        Err(err) => {
            lines.push(format!(
                "ERROR: cannot read report: {}",
                clean(&err.to_string())
            ));
            return lines;
        }
    };
    let report = match DiffReport::from_json_bytes(&bytes) {
        Ok(report) => report,
        Err(err) => {
            lines.push(format!(
                "ERROR: invalid report JSON: {}",
                clean(&err.to_string())
            ));
            return lines;
        }
    };
    append_report_summary(&mut lines, &report);
    append_scenarios(&mut lines, &report);
    lines
}

fn append_report_summary(lines: &mut Vec<String>, report: &DiffReport) {
    let count = |status| {
        report
            .scenarios
            .iter()
            .filter(|scenario| scenario.status == status)
            .count()
    };
    let passed = count(ScenarioStatus::Pass);
    let failed = count(ScenarioStatus::Fail);
    let skipped = count(ScenarioStatus::Skip);
    let errors = count(ScenarioStatus::Error);

    kv(lines, "Verdict", format!("{:?}", report.verdict));
    kv(lines, "Suite", report.suite_name.clone());
    kv(lines, "Runner", report.runner_version.clone());
    kv(lines, "Generated (UTC)", report.generated_at_utc.clone());
    kv(lines, "Baseline label", report.baseline_label.clone());
    kv(
        lines,
        "Baseline WASM",
        hex::encode(report.baseline_wasm_hash),
    );
    kv(lines, "Candidate label", report.candidate_label.clone());
    kv(
        lines,
        "Candidate WASM",
        hex::encode(report.candidate_wasm_hash),
    );
    kv(lines, "Suite hash", hex::encode(report.suite_hash));
    kv(
        lines,
        "Scenario totals",
        format!(
            "{} total · {passed} pass · {failed} fail · {skipped} skip · {errors} error",
            report.scenarios.len()
        ),
    );
}

fn append_scenarios(lines: &mut Vec<String>, report: &DiffReport) {
    lines.push(String::new());
    lines.push("SCENARIOS".to_owned());
    for scenario in &report.scenarios {
        lines.push(format!("[{:?}] {}", scenario.status, clean(&scenario.id)));
        kv(lines, "  Expected", scenario.expected.clone());
        kv(lines, "  Baseline", scenario.actual_baseline.clone());
        kv(lines, "  Candidate", scenario.actual_candidate.clone());
        if let Some(detail) = &scenario.detail {
            kv(lines, "  Detail", detail.clone());
        }
    }
    if !report.skipped_checks.is_empty() {
        lines.push(String::new());
        lines.push("DECLARED SKIPPED CHECKS".to_owned());
        for item in &report.skipped_checks {
            kv(lines, "-", item.clone());
        }
    }
}

fn receipt_page(inputs: &Inputs) -> Vec<String> {
    let mut lines = vec!["IMPORTED RECEIPT — UNVERIFIED".to_owned(), String::new()];
    lines.push(
        "A receipt file is local evidence only. This dashboard never queries ledger state or confirms a transaction."
            .to_owned(),
    );
    lines.push(String::new());

    let path = if let Some(receipt) = inputs.receipt.as_deref() {
        receipt.to_path_buf()
    } else if let Some(packet) = inputs.packet.as_deref() {
        let candidate = packet.join(FILE_RECEIPT);
        if !candidate.exists() {
            lines.push("No receipt.json was found in the --packet directory.".to_owned());
            lines.push("Pass --receipt <receipt.json> to view a standalone receipt.".to_owned());
            return lines;
        }
        candidate
    } else {
        lines.push("No --receipt file was supplied.".to_owned());
        lines.push(
            "Pass --receipt <receipt.json> or --packet <DIR> containing receipt.json.".to_owned(),
        );
        return lines;
    };
    kv(&mut lines, "Receipt path", path.display().to_string());
    let bytes = match read_bounded_file(&path, MAX_JSON_METADATA_BYTES) {
        Ok(bytes) => bytes,
        Err(err) => {
            lines.push(format!(
                "ERROR: cannot read receipt: {}",
                clean(&err.to_string())
            ));
            return lines;
        }
    };
    let receipt = match ReceiptRecord::from_json_bytes(&bytes) {
        Ok(receipt) => receipt,
        Err(err) => {
            lines.push(format!(
                "ERROR: invalid receipt JSON: {}",
                clean(&err.to_string())
            ));
            return lines;
        }
    };
    lines.push("RECEIPT RECORD (NOT LIVE VERIFICATION)".to_owned());
    kv(&mut lines, "Recorded network", receipt.network);
    kv(&mut lines, "Recorded tx hash", receipt.tx_hash);
    kv(&mut lines, "Recorded ledger", receipt.ledger.to_string());
    kv(
        &mut lines,
        "Recorded status",
        format!("{:?}", receipt.status),
    );
    kv(
        &mut lines,
        "Release sequence",
        receipt.release_seq.to_string(),
    );
    kv(&mut lines, "Policy epoch", receipt.policy_epoch.to_string());
    kv(
        &mut lines,
        "Target version",
        receipt.target_version.to_string(),
    );
    kv(
        &mut lines,
        "Manifest digest",
        hex::encode(receipt.manifest_digest),
    );
    kv(
        &mut lines,
        "Approved WASM",
        hex::encode(receipt.new_wasm_hash),
    );
    kv(
        &mut lines,
        "Report commitment",
        hex::encode(receipt.report_hash),
    );
    match receipt.observed_wasm_hash {
        Some(observed) => kv(&mut lines, "Recorded observed WASM", hex::encode(observed)),
        None => kv(&mut lines, "Recorded observed WASM", "not recorded"),
    }
    lines.push(String::new());
    lines.push(
        "Use chivyxgurad verify --network testnet --target <C...> --source <ALIAS> --tx <HASH> --packet <DIR> for live reconciliation."
            .to_owned(),
    );
    lines
}

/// Formats one key/value pair, wrapping long values to keep terminal lines readable.
fn kv(lines: &mut Vec<String>, key: &str, value: impl AsRef<str>) {
    let value = clean(value.as_ref());
    let width = 72usize;
    let mut chunk = String::new();
    let mut first = true;
    for character in value.chars() {
        if chunk.chars().count() >= width {
            if first {
                lines.push(format!("{key}: {chunk}"));
                first = false;
            } else {
                lines.push(format!("  {chunk}"));
            }
            chunk.clear();
        }
        chunk.push(character);
    }
    if first {
        lines.push(format!("{key}: {chunk}"));
    } else if !chunk.is_empty() {
        lines.push(format!("  {chunk}"));
    }
}

/// Removes terminal control characters, bidi overrides, and excessive untrusted text.
fn clean(text: &str) -> String {
    const MAX_CHARS: usize = 240;
    let mut out = String::new();
    for (index, mut character) in text.chars().enumerate() {
        if index >= MAX_CHARS {
            out.push('…');
            break;
        }
        if character.is_control() || is_bidi_control(character) {
            if matches!(character, '\n' | '\r' | '\t') {
                character = ' ';
            } else {
                continue;
            }
        }
        out.push(character);
    }
    out
}

const fn is_bidi_control(character: char) -> bool {
    matches!(
        character,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_terminal_escapes_and_bidi_controls() {
        let cleaned = clean("safe\u{1b}[31mred\u{202e}bidi\nnext");
        assert_eq!(cleaned, "safe[31mredbidi next");
        assert!(!cleaned.contains('\u{1b}'));
        assert!(!cleaned.contains('\u{202e}'));
    }

    #[test]
    fn missing_inputs_render_honest_empty_pages() {
        let pages = load(&Inputs {
            packet: None,
            report: None,
            receipt: None,
        });
        assert_eq!(pages.len(), 3);
        assert!(pages[0].join("\n").contains("No --packet"));
        assert!(pages[1].join("\n").contains("No --report"));
        assert!(
            pages[2]
                .join("\n")
                .contains("IMPORTED RECEIPT — UNVERIFIED")
        );
    }

    #[test]
    fn packet_report_is_shown_unless_report_override_is_supplied() {
        use std::collections::BTreeMap;

        use chivyxgurad_protocol::EvidenceVerdict;

        let dir = tempfile::tempdir().expect("temp packet");
        let report = DiffReport {
            schema_version: chivyxgurad_evidence::report::DIFF_REPORT_SCHEMA_VERSION,
            runner_version: "test-runner".to_owned(),
            suite_name: "packet-report-suite".to_owned(),
            suite_hash: [1; 32],
            baseline_wasm_hash: [2; 32],
            candidate_wasm_hash: [3; 32],
            baseline_label: "baseline".to_owned(),
            candidate_label: "candidate".to_owned(),
            verdict: EvidenceVerdict::Passed,
            scenarios: Vec::new(),
            skipped_checks: Vec::new(),
            environment: BTreeMap::new(),
            generated_at_utc: "2026-01-01T00:00:00Z".to_owned(),
        };
        let bytes = report.to_canonical_json().expect("canonical report");
        std::fs::write(dir.path().join(FILE_REPORT_JSON), bytes).expect("write report");

        let pages = load(&Inputs {
            packet: Some(dir.path().to_path_buf()),
            report: None,
            receipt: None,
        });
        let comparison = pages[1].join("\n");
        assert!(comparison.contains("packet-report-suite"));
        assert!(comparison.contains("Verdict: Passed"));

        let missing = tempfile::tempdir().expect("empty packet");
        let pages = load(&Inputs {
            packet: Some(missing.path().to_path_buf()),
            report: None,
            receipt: None,
        });
        assert!(
            pages[1]
                .join("\n")
                .contains("No report.json was found in the --packet directory.")
        );
    }
}
