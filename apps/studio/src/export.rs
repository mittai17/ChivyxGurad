//! Deterministic static HTML snapshot export for public P1 artifacts.
//!
//! By design (see `docs/p1-handoff.md`), public snapshots exclude local filesystem paths,
//! local submission journals (`submission.txt`), and free-form report detail text, and
//! produce byte-identical output for identical inputs.

use std::fs;
use std::path::Path;

use chivyxgurad_evidence::packet::read_bounded_file;
use chivyxgurad_evidence::{DiffReport, InterfaceReport, MAX_REPORT_BYTES, ScenarioStatus};
use chivyxgurad_verifier::verify_packet_offline;
use dioxus::prelude::*;

/// Exports a deterministic, read-only HTML snapshot for a packet directory, `report.json`,
/// or `interface-report.json`.
///
/// # Errors
///
/// Returns an error if `path` cannot be inspected safely, is a symlink, or fails to parse as
/// a valid release packet, differential report, or interface report.
pub(crate) fn export_html(path: &Path) -> anyhow::Result<String> {
    let meta = fs::symlink_metadata(path)?;
    anyhow::ensure!(
        !meta.file_type().is_symlink(),
        "refusing symlink evidence path"
    );

    let publication = if meta.file_type().is_dir() {
        render_packet_export(path)?
    } else {
        render_file_export(path)?
    };

    let body = dioxus::ssr::render_element(rsx! {
        main { class: "export-shell",
            header { class: "export-header",
                strong { "ChivyxGurad Studio" }
                span { class: "badge tone-neutral", "Public snapshot" }
            }
            h1 { "Release evidence" }
            p { class: "lead",
                "Read-only snapshot of local evidence. No live policy, ledger state, or release execution was checked."
            }
            {publication}
        }
    });

    Ok(format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Release evidence · ChivyxGurad Studio</title><style>{}</style></head><body>{body}</body></html>",
        include_str!("studio.css"),
    ))
}

fn render_packet_export(path: &Path) -> anyhow::Result<Element> {
    let report = verify_packet_offline(path)?;
    let manifest = report
        .manifest
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("no valid manifest in packet"))?;
    Ok(rsx! {
        section { class: "panel",
            h2 { "Release {manifest.release_seq} · {report.overall_status:?}" }
            dl { class: "kv-grid",
                dt { "Candidate SHA-256" }
                dd { code { "{hex::encode(manifest.new_wasm_hash)}" } }
                dt { "Policy epoch" }
                dd { "{manifest.policy_epoch}" }
                dt { "Target" }
                dd { code { "{hex::encode(manifest.target_contract_id)}" } }
                dt { "Target version" }
                dd { "v{manifest.target_version}" }
            }
        }
        section { class: "panel",
            h2 { "Offline checks" }
            ul { class: "check-list",
                for check in report.checks() {
                    li {
                        strong { "{check.status}" }
                        " "
                        "{check.name.replace('_', \" \")}"
                    }
                }
            }
        }
    })
}

fn render_file_export(path: &Path) -> anyhow::Result<Element> {
    let bytes = read_bounded_file(path, MAX_REPORT_BYTES)?;
    if let Ok(report) = DiffReport::from_json_bytes(&bytes) {
        let passed = report
            .scenarios
            .iter()
            .filter(|s| s.status == ScenarioStatus::Pass)
            .count();
        return Ok(rsx! {
            section { class: "panel",
                h2 { "Unsigned comparison · {report.verdict:?}" }
                dl { class: "kv-grid",
                    dt { "Suite" }
                    dd { "{report.suite_name}" }
                    dt { "Baseline SHA-256" }
                    dd { code { "{hex::encode(report.baseline_wasm_hash)}" } }
                    dt { "Candidate SHA-256" }
                    dd { code { "{hex::encode(report.candidate_wasm_hash)}" } }
                    dt { "Scenarios" }
                    dd { "{report.scenarios.len()}" }
                    dt { "Passed" }
                    dd { "{passed}" }
                }
            }
        });
    }
    if let Ok(iface) = InterfaceReport::from_json_bytes(&bytes) {
        return Ok(rsx! {
            section { class: "panel",
                h2 { "Static WASM interface · {iface.compatibility:?}" }
                dl { class: "kv-grid",
                    dt { "Baseline SHA-256" }
                    dd { code { "{hex::encode(iface.baseline_sha256)}" } }
                    dt { "Candidate SHA-256" }
                    dd { code { "{hex::encode(iface.candidate_sha256)}" } }
                    dt { "Size delta (bytes)" }
                    dd { "{iface.size_delta_bytes}" }
                    dt { "Removed exports" }
                    dd { "{iface.removed_exports.len()}" }
                    dt { "Changed spec functions" }
                    dd { "{iface.changed_spec_functions.len()}" }
                }
            }
        });
    }
    anyhow::bail!("invalid comparison or interface report");
}
