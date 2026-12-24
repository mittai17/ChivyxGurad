//! Contract comparison screen: static WASM interface diff and differential runner output.

use chivyxgurad_evidence::{InterfaceCompatibility, ScenarioStatus};
use chivyxgurad_protocol::EvidenceVerdict;
use dioxus::prelude::*;

use crate::components::{EmptyPanel, HashCode, HashDisplay, NoticeBanner, ScreenHeader};
use crate::model::{LoadedWorkspace, Screen, StatusTone};

/// Renders the Contract Intelligence screen.
#[component]
pub(crate) fn ComparisonScreen(workspace: LoadedWorkspace) -> Element {
    let status = workspace.overall_status();
    let diff = workspace.active_diff_report();
    let iface = workspace.interface_report.as_ref();
    let build_info = workspace.active_build_info();

    let (pass, fail, err, skip, total) = if let Some(report) = diff {
        let pass = report
            .scenarios
            .iter()
            .filter(|s| s.status == ScenarioStatus::Pass)
            .count();
        let fail = report
            .scenarios
            .iter()
            .filter(|s| s.status == ScenarioStatus::Fail)
            .count();
        let err = report
            .scenarios
            .iter()
            .filter(|s| s.status == ScenarioStatus::Error)
            .count();
        let skip = report
            .scenarios
            .iter()
            .filter(|s| s.status == ScenarioStatus::Skip)
            .count();
        (pass, fail, err, skip, report.scenarios.len())
    } else {
        (0, 0, 0, 0, 0)
    };

    rsx! {
        ScreenHeader { screen: Screen::Comparison, status }

        if diff.is_none() && iface.is_none() {
            EmptyPanel {
                title: "No comparison or interface report loaded".to_owned(),
                reason: "Load a packet containing report.json, a standalone differential report.json, or an interface-report.json file.".to_owned(),
                command_hint: "chivyxgurad compare --from <V1.wasm> --to <V2.wasm> --out report.json".to_owned(),
            }
        } else {
            if diff.is_some() && workspace.verification.is_none() {
                NoticeBanner {
                    tone: StatusTone::Warn,
                    title: "Unsigned behavioral comparison".to_owned(),
                    body: "This DiffReport is not bound to a verified ReleaseManifestV1. Unsigned test output cannot authorize an upgrade.".to_owned(),
                }
            }

            div { class: "metric-strip",
                div { class: "metric-tile accent-lav",
                    span { class: "metric-label", "Differential suite" }
                    div { class: "metric-value-row",
                        if let Some(report) = diff {
                            span { class: "metric-value", "{report.verdict:?}" }
                            span {
                                class: if report.verdict == EvidenceVerdict::Passed {
                                    "badge badge-sm tone-success"
                                } else {
                                    "badge badge-sm tone-danger"
                                },
                                "{pass}/{total} passed"
                            }
                        } else {
                            span { class: "metric-value muted", "Not loaded" }
                        }
                    }
                    span { class: "metric-sub",
                        if let Some(report) = diff {
                            "{report.baseline_label} -> {report.candidate_label}"
                        } else {
                            "No report.json loaded"
                        }
                    }
                }
                div { class: "metric-tile accent-cyan",
                    span { class: "metric-label", "Interface compatibility" }
                    div { class: "metric-value-row",
                        if let Some(ir) = iface {
                            span { class: "metric-value", "{ir.compatibility:?}" }
                        } else {
                            span { class: "metric-value muted", "Not loaded" }
                        }
                    }
                    span { class: "metric-sub",
                        if iface.is_some() {
                            if workspace.active_interface_report().is_none() {
                                "Standalone report — not matched to active pair"
                            } else {
                                "Exports, imports & contractspecv0 checked"
                            }
                        } else {
                            "No interface-report.json loaded"
                        }
                    }
                }
                div { class: "metric-tile",
                    span { class: "metric-label", "Candidate WASM delta" }
                    div { class: "metric-value-row",
                        if let Some(ir) = iface {
                            span { class: "metric-value", {format!("{:+} B", ir.size_delta_bytes)} }
                        } else {
                            span { class: "metric-value muted", "—" }
                        }
                    }
                    span { class: "metric-sub",
                        if let Some(ir) = iface {
                            "{ir.baseline_size_bytes} B -> {ir.candidate_size_bytes} B"
                        } else {
                            "Requires interface-report.json"
                        }
                    }
                }
                div { class: "metric-tile",
                    span { class: "metric-label", "Build commitment" }
                    div { class: "metric-value-row",
                        if let Some(bi) = build_info {
                            span { class: "metric-value", "{bi.profile}" }
                            span { class: "badge badge-sm tone-neutral", "{bi.target_triple}" }
                        } else {
                            span { class: "metric-value muted", "Absent" }
                        }
                    }
                    span { class: "metric-sub",
                        if let Some(bi) = build_info {
                            "rustc {bi.rustc_version}"
                        } else {
                            "No build-info.json loaded"
                        }
                    }
                }
            }

            if let Some(report) = diff {
                section { class: "panel",
                    div { class: "panel-header",
                        div { class: "panel-title-cluster",
                            h2 { "Behavioral differential suite · {report.verdict:?}" }
                            span { class: "panel-meta", "{report.suite_name} · runner v{report.runner_version}" }
                        }
                        if let Ok(digest) = report.compute_report_hash() {
                            HashCode { hex_value: hex::encode(digest.0), display: Some(HashDisplay::Compact) }
                        }
                    }
                    if total > 0 {
                        div { class: "ratio-block",
                            div { class: "ratio-track", role: "img", "aria-label": "Scenario outcome distribution: {pass} pass, {fail} fail, {err} error, {skip} skip",
                                if pass > 0 {
                                    div { class: "ratio-seg-pass", style: "flex: {pass} 0 0%" }
                                }
                                if fail + err > 0 {
                                    div { class: "ratio-seg-fail", style: "flex: {fail + err} 0 0%" }
                                }
                                if skip > 0 {
                                    div { class: "ratio-seg-neutral", style: "flex: {skip} 0 0%" }
                                }
                            }
                            div { class: "ratio-legend",
                                span { class: "legend-item",
                                    span { class: "legend-dot ratio-seg-pass", "aria-hidden": "true" }
                                    "{pass} pass"
                                }
                                span { class: "legend-item",
                                    span { class: "legend-dot ratio-seg-fail", "aria-hidden": "true" }
                                    "{fail} fail · {err} error"
                                }
                                span { class: "legend-item",
                                    span { class: "legend-dot ratio-seg-neutral", "aria-hidden": "true" }
                                    "{skip} skip ({total} total)"
                                }
                            }
                        }
                    }
                    dl { class: "kv-grid kv-dense",
                        dt { "Suite hash" }
                        dd { HashCode { hex_value: hex::encode(report.suite_hash), display: Some(HashDisplay::Full) } }
                        dt { "Baseline ({report.baseline_label})" }
                        dd { HashCode { hex_value: hex::encode(report.baseline_wasm_hash), display: Some(HashDisplay::Full) } }
                        dt { "Candidate ({report.candidate_label})" }
                        dd { HashCode { hex_value: hex::encode(report.candidate_wasm_hash), display: Some(HashDisplay::Full) } }
                        dt { "Generated (UTC)" }
                        dd { "{report.generated_at_utc}" }
                        dt { "Scenario counts" }
                        dd { "{pass} pass · {fail} fail · {err} error · {skip} skip ({total} total)" }
                    }
                    if !report.environment.is_empty() {
                        details {
                            summary { "Runner environment metadata ({report.environment.len()} keys)" }
                            dl { class: "kv-grid compact",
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
                                div { class: "panel-title-cluster",
                                    h2 { "Static WASM interface compatibility" }
                                    span { class: "panel-meta", "Exports, imports & contractspecv0 without WASM execution" }
                                }
                                span { class: "badge {compat_tone}", "{compat_label}" }
                            }
                            if workspace.active_interface_report().is_none() {
                                NoticeBanner {
                                    tone: StatusTone::Warn,
                                    title: "Standalone report — not matched to the active WASM pair.".to_owned(),
                                    body: "The loaded interface-report.json digests do not match the active manifest or differential report pair.".to_owned(),
                                }
                            }
                            dl { class: "kv-grid kv-dense",
                                dt { "Baseline WASM" }
                                dd {
                                    HashCode { hex_value: hex::encode(ir.baseline_sha256), display: Some(HashDisplay::Full) }
                                    span { class: "muted", {format!(" ({} bytes, protocol {:?}, pre-release {:?})", ir.baseline_size_bytes, ir.baseline_protocol_version, ir.baseline_pre_release)} }
                                }
                                dt { "Candidate WASM" }
                                dd {
                                    HashCode { hex_value: hex::encode(ir.candidate_sha256), display: Some(HashDisplay::Full) }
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
                                        for name in &ir.added_exports {
                                            li { span { class: "badge badge-sm tone-success", "+ export" } " " code { "{name}" } }
                                        }
                                        for name in &ir.removed_exports {
                                            li { span { class: "badge badge-sm tone-danger", "- export" } " " code { "{name}" } }
                                        }
                                        for name in &ir.changed_exports {
                                            li { span { class: "badge badge-sm tone-warn", "~ export" } " " code { "{name}" } }
                                        }
                                        for name in &ir.added_spec_functions {
                                            li { span { class: "badge badge-sm tone-success", "+ spec fn" } " " code { "{name}" } }
                                        }
                                        for name in &ir.removed_spec_functions {
                                            li { span { class: "badge badge-sm tone-danger", "- spec fn" } " " code { "{name}" } }
                                        }
                                        for name in &ir.changed_spec_functions {
                                            li { span { class: "badge badge-sm tone-warn", "~ spec fn" } " " code { "{name}" } }
                                        }
                                        for imp in &ir.added_imports {
                                            li { span { class: "badge badge-sm tone-accent", "+ import" } " " code { "{imp.module}::{imp.name}" } }
                                        }
                                        for imp in &ir.removed_imports {
                                            li { span { class: "badge badge-sm tone-danger", "- import" } " " code { "{imp.module}::{imp.name}" } }
                                        }
                                        for name in &ir.unverified_spec_types {
                                            li { span { class: "badge badge-sm tone-neutral", "? spec type" } " " code { "{name}" } }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if let Some(bi) = build_info {
                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Candidate build provenance (build-info.json)" }
                        span { class: "panel-meta", "Bound to manifest.build_commitment; not external attestation" }
                    }
                    dl { class: "kv-grid kv-dense",
                        dt { "Git commit" }
                        dd { HashCode { hex_value: bi.git_commit.clone(), display: Some(HashDisplay::Full) } }
                        dt { "Rust compiler" }
                        dd { "{bi.rustc_version}" }
                        dt { "Stellar CLI" }
                        dd { {bi.stellar_cli_version.as_deref().unwrap_or("Not recorded")} }
                        dt { "Target / Profile" }
                        dd { code { "{bi.target_triple}" } " · " code { "{bi.profile}" } }
                        dt { "Cargo.lock SHA-256" }
                        dd { HashCode { hex_value: hex::encode(bi.cargo_lock_digest), display: Some(HashDisplay::Full) } }
                        dt { "Artifact SHA-256" }
                        dd { HashCode { hex_value: hex::encode(bi.artifact_sha256), display: Some(HashDisplay::Full) } }
                    }
                }
            }
        }
    }
}
