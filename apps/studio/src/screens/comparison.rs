//! Contract comparison screen: static WASM interface diff and differential runner output.

use chivyxgurad_evidence::{InterfaceCompatibility, ScenarioStatus};
use dioxus::prelude::*;

use crate::components::{EmptyPanel, HashCode, NoticeBanner, ScreenHeader};
use crate::model::{LoadedWorkspace, Screen, StatusTone};

/// Renders the Contract Comparison screen.
#[component]
pub(crate) fn ComparisonScreen(workspace: LoadedWorkspace) -> Element {
    let status = workspace.overall_status();
    let diff = workspace.active_diff_report();
    let iface = workspace.interface_report.as_ref();
    let build_info = workspace.active_build_info();

    rsx! {
        ScreenHeader { screen: Screen::Comparison, status }

        if diff.is_none() && iface.is_none() {
            EmptyPanel {
                title: "No comparison or interface report loaded".to_owned(),
                reason: "Load a packet containing report.json, a standalone differential report.json, or an interface-report.json file.".to_owned(),
                command_hint: "chivyxgurad compare --from <V1.wasm> --to <V2.wasm> --out report.json".to_owned(),
            }
        } else {
            if let Some(report) = diff {
                if workspace.verification.is_none() {
                    NoticeBanner {
                        tone: StatusTone::Warn,
                        title: "Unsigned behavioral comparison".to_owned(),
                        body: "This DiffReport is not bound to a verified ReleaseManifestV1. Unsigned test output cannot authorize an upgrade.".to_owned(),
                    }
                }

                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Behavioral differential suite · {report.verdict:?}" }
                        if let Ok(digest) = report.compute_report_hash() {
                            span { class: "mono-pill", "SHA-256 {hex::encode(digest.0)}" }
                        }
                    }
                    dl { class: "kv-grid",
                        dt { "Suite name" }
                        dd { "{report.suite_name} (runner v{report.runner_version})" }
                        dt { "Suite hash" }
                        dd { HashCode { hex_value: hex::encode(report.suite_hash) } }
                        dt { "Baseline ({report.baseline_label})" }
                        dd { HashCode { hex_value: hex::encode(report.baseline_wasm_hash) } }
                        dt { "Candidate ({report.candidate_label})" }
                        dd { HashCode { hex_value: hex::encode(report.candidate_wasm_hash) } }
                        dt { "Generated (UTC)" }
                        dd { "{report.generated_at_utc}" }
                        dt { "Scenario counts" }
                        dd {
                            {
                                let pass = report.scenarios.iter().filter(|s| s.status == ScenarioStatus::Pass).count();
                                let fail = report.scenarios.iter().filter(|s| s.status == ScenarioStatus::Fail).count();
                                let err = report.scenarios.iter().filter(|s| s.status == ScenarioStatus::Error).count();
                                let skip = report.scenarios.iter().filter(|s| s.status == ScenarioStatus::Skip).count();
                                format!("{pass} pass · {fail} fail · {err} error · {skip} skip ({} total)", report.scenarios.len())
                            }
                        }
                    }
                    if !report.environment.is_empty() {
                        details {
                            summary { "Runner environment metadata ({report.environment.len()} keys)" }
                            dl { class: "kv-grid",
                                for (k, v) in &report.environment {
                                    dt { "{k}" }
                                    dd { code { "{v}" } }
                                }
                            }
                        }
                    }
                }
            }

            if let Some(ir) = iface {
                {
                    let (compat_tone, compat_label) = match ir.compatibility {
                        InterfaceCompatibility::Compatible => ("tone-success", "COMPATIBLE"),
                        InterfaceCompatibility::Incompatible => ("tone-danger", "INCOMPATIBLE"),
                        InterfaceCompatibility::Unverified => ("tone-warn", "UNVERIFIED"),
                        _ => ("tone-neutral", "UNKNOWN"),
                    };
                    rsx! {
                        section { class: "panel",
                            div { class: "panel-header",
                                h2 { "Static WASM interface compatibility" }
                                span { class: "badge {compat_tone}", "{compat_label}" }
                            }
                            p { class: "muted",
                                "Static inspection of exports, imports, protocol metadata, and contractspecv0 signatures without executing WASM."
                            }
                            if workspace.active_interface_report().is_none() {
                                p { "Standalone report — not matched to the active WASM pair." }
                            }
                            dl { class: "kv-grid",
                                dt { "Baseline WASM" }
                                dd {
                                    HashCode { hex_value: hex::encode(ir.baseline_sha256) }
                                    span { class: "muted", {format!(" ({} bytes, protocol {:?}, pre-release {:?})", ir.baseline_size_bytes, ir.baseline_protocol_version, ir.baseline_pre_release)} }
                                }
                                dt { "Candidate WASM" }
                                dd {
                                    HashCode { hex_value: hex::encode(ir.candidate_sha256) }
                                    span { class: "muted", {format!(" ({} bytes, delta {:+} bytes, protocol {:?}, pre-release {:?})", ir.candidate_size_bytes, ir.size_delta_bytes, ir.candidate_protocol_version, ir.candidate_pre_release)} }
                                }
                                dt { "Exports" }
                                dd { "+{ir.added_exports.len()} added / -{ir.removed_exports.len()} removed / ~{ir.changed_exports.len()} changed" }
                                dt { "Spec functions" }
                                dd { "+{ir.added_spec_functions.len()} added / -{ir.removed_spec_functions.len()} removed / ~{ir.changed_spec_functions.len()} changed" }
                                dt { "Imports" }
                                dd { "+{ir.added_imports.len()} added / -{ir.removed_imports.len()} removed / ~{ir.changed_import_types.len()} type-changed / {ir.unverified_import_types.len()} unverified" }
                                dt { "Unverified spec types" }
                                dd { "{ir.unverified_spec_types.len()}" }
                            }
                            if !ir.added_exports.is_empty() || !ir.removed_exports.is_empty() || !ir.changed_exports.is_empty()
                                || !ir.added_spec_functions.is_empty() || !ir.removed_spec_functions.is_empty() || !ir.changed_spec_functions.is_empty()
                                || !ir.added_imports.is_empty() || !ir.removed_imports.is_empty() || !ir.unverified_spec_types.is_empty()
                            {
                                details { open: ir.compatibility != InterfaceCompatibility::Compatible,
                                    summary { "Inspect interface symbol deltas" }
                                    ul { class: "symbol-list",
                                        for name in &ir.added_exports { li { strong { "+ export: " } code { "{name}" } } }
                                        for name in &ir.removed_exports { li { strong { "- export: " } code { "{name}" } } }
                                        for name in &ir.changed_exports { li { strong { "~ export: " } code { "{name}" } } }
                                        for name in &ir.added_spec_functions { li { strong { "+ spec fn: " } code { "{name}" } } }
                                        for name in &ir.removed_spec_functions { li { strong { "- spec fn: " } code { "{name}" } } }
                                        for name in &ir.changed_spec_functions { li { strong { "~ spec fn: " } code { "{name}" } } }
                                        for imp in &ir.added_imports { li { strong { "+ import: " } code { "{imp.module}::{imp.name}" } } }
                                        for imp in &ir.removed_imports { li { strong { "- import: " } code { "{imp.module}::{imp.name}" } } }
                                        for name in &ir.unverified_spec_types { li { strong { "? spec type: " } code { "{name}" } } }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if let Some(bi) = build_info {
                section { class: "panel",
                    h2 { "Candidate build provenance (build-info.json)" }
                    p { class: "muted", "Self-reported build metadata bound to manifest.build_commitment; not an external builder attestation." }
                    dl { class: "kv-grid",
                        dt { "Git commit" }
                        dd { code { "{bi.git_commit}" } }
                        dt { "Rust compiler" }
                        dd { "{bi.rustc_version}" }
                        dt { "Stellar CLI" }
                        dd { {bi.stellar_cli_version.as_deref().unwrap_or("Not recorded")} }
                        dt { "Target / Profile" }
                        dd { "{bi.target_triple} · {bi.profile}" }
                        dt { "Cargo.lock SHA-256" }
                        dd { HashCode { hex_value: hex::encode(bi.cargo_lock_digest) } }
                        dt { "Artifact SHA-256" }
                        dd { HashCode { hex_value: hex::encode(bi.artifact_sha256) } }
                    }
                }
            }
        }
    }
}
