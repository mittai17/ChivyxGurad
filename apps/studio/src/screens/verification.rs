//! Evidence verification screen: 7-check `VerificationReport`, packet files, and recomputed digests.

use chivyxgurad_evidence::{BuildInfo, DiffReport};
use chivyxgurad_verifier::CheckStatus;
use dioxus::prelude::*;

use crate::components::{
    CheckBadge, EmptyPanel, HashCode, HashDisplay, NoticeBanner, ScreenHeader,
};
use crate::icons::{UiIcon, UiIconKind};
use crate::model::{LoadedWorkspace, Screen, StatusTone};

/// Renders the Evidence Explorer screen.
#[component]
pub(crate) fn VerificationScreen(workspace: LoadedWorkspace) -> Element {
    let status = workspace.overall_status();
    let ver = workspace.verification.as_ref();
    let diff = workspace.active_diff_report();
    let build_info = workspace.active_build_info();

    rsx! {
        ScreenHeader { screen: Screen::Verification, status }

        if let Some(report) = ver {
            {
                let checks = report.checks();
                let pass_count = checks.iter().filter(|c| c.status == CheckStatus::Pass).count();
                let fail_count = checks.iter().filter(|c| c.status == CheckStatus::Fail).count();
                let artifact_rows = workspace.artifacts.rows();
                let present_count = artifact_rows.iter().filter(|(_, p, _)| p.is_present()).count();
                let total_artifacts = artifact_rows.len();

                rsx! {
                    NoticeBanner {
                        tone: if report.is_verified { StatusTone::Success } else { StatusTone::Warn },
                        title: if report.is_verified {
                            "All seven independent checks verified".to_owned()
                        } else {
                            "Offline verification only (is_verified = false)".to_owned()
                        },
                        body: if report.is_verified {
                            "Offline artifacts, hybrid signatures, policy bindings, and live ledger TxOutcome all passed.".to_owned()
                        } else {
                            "Studio runs verify_packet_offline without network access. Confirm live TxOutcome and ledger executable state using chivyxgurad verify."
                                .to_owned()
                        },
                    }

                    div { class: "metric-strip",
                        div { class: "metric-tile accent-lav",
                            span { class: "metric-label", "Checks passed" }
                            div { class: "metric-value-row",
                                span { class: "metric-value", "{pass_count} / 7" }
                                if fail_count > 0 {
                                    span { class: "badge badge-sm tone-danger", "{fail_count} failed" }
                                }
                            }
                            span { class: "metric-sub", "Independent packet checks" }
                        }
                        div { class: "metric-tile accent-cyan",
                            span { class: "metric-label", "Packet artifacts" }
                            div { class: "metric-value-row",
                                span { class: "metric-value", "{present_count} / {total_artifacts}" }
                            }
                            span { class: "metric-sub", "Canonical non-symlink files present" }
                        }
                        div { class: "metric-tile",
                            span { class: "metric-label", "Hybrid signatures" }
                            div { class: "metric-value-row",
                                span { class: "metric-value",
                                    if report.classical_signature.status == CheckStatus::Pass
                                        && report.pq_signature.status == CheckStatus::Pass
                                    {
                                        "Both pass"
                                    } else if report.classical_signature.status == CheckStatus::Fail
                                        || report.pq_signature.status == CheckStatus::Fail
                                    {
                                        "Failed"
                                    } else {
                                        "Pending"
                                    }
                                }
                            }
                            span { class: "metric-sub", "Ed25519 AND ML-DSA-65" }
                        }
                        div { class: "metric-tile",
                            span { class: "metric-label", "Live ledger check" }
                            div { class: "metric-value-row",
                                CheckBadge { status: report.ledger_receipt.status }
                            }
                            span { class: "metric-sub", "is_verified = {report.is_verified}" }
                        }
                    }

                    div { class: "grid-2",
                        section { class: "panel",
                            div { class: "panel-header",
                                h2 { "Seven-check verification ledger" }
                                span { class: "mono-pill", "overall_status: {report.overall_status:?}" }
                            }
                            div { class: "table-scroll", tabindex: "0",
                                table { class: "data-table",
                                    thead {
                                        tr {
                                            th { "Check" }
                                            th { "Outcome" }
                                            th { "Diagnostic detail" }
                                        }
                                    }
                                    tbody {
                                        for check in checks {
                                            tr {
                                                td { class: "nowrap",
                                                    div { class: "tx-inline",
                                                        span {
                                                            class: match check.status {
                                                                CheckStatus::Pass => "pipeline-node-icon complete",
                                                                CheckStatus::Fail => "pipeline-node-icon failed",
                                                                _ => "pipeline-node-icon pending",
                                                            },
                                                            "aria-hidden": "true",
                                                            match check.status {
                                                                CheckStatus::Pass => rsx! { UiIcon { kind: UiIconKind::CheckCircle } },
                                                                CheckStatus::Fail => rsx! { UiIcon { kind: UiIconKind::AlertTriangle } },
                                                                _ => rsx! { UiIcon { kind: UiIconKind::ClockPending } },
                                                            }
                                                        }
                                                        strong { "{check.name.replace('_', \" \")}" }
                                                    }
                                                }
                                                td { class: "nowrap", CheckBadge { status: check.status } }
                                                td { "{check.detail}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        section { class: "panel",
                            div { class: "panel-header",
                                h2 { "Packet artifact inventory" }
                                span { class: "mono-pill", "{present_count}/{total_artifacts} present" }
                            }
                            div { class: "table-scroll", tabindex: "0",
                                table { class: "data-table",
                                    thead {
                                        tr {
                                            th { "File" }
                                            th { "Presence" }
                                            th { "Bounded format rule" }
                                        }
                                    }
                                    tbody {
                                        for (filename, presence, constraint) in artifact_rows {
                                            tr {
                                                td { class: "nowrap", code { "{filename}" } }
                                                td { class: "nowrap",
                                                    if presence.is_present() {
                                                        span { class: "badge badge-sm tone-success", "Present" }
                                                    } else {
                                                        span { class: "badge badge-sm tone-neutral", "Absent" }
                                                    }
                                                }
                                                td { "{constraint}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if let Some(m) = &report.manifest {
                        section { class: "panel",
                            div { class: "panel-header",
                                div { class: "panel-title-cluster",
                                    h2 { "Recomputed digest commitments" }
                                    span { class: "panel-meta", "SHA-256 recomputation from raw packet files" }
                                }
                            }
                            div { class: "digest-compare-list",
                                div { class: "digest-compare-row",
                                    div { class: "digest-compare-head",
                                        span { class: "digest-compare-title", "Manifest SHA-256" }
                                        CheckBadge { status: report.manifest_decode.status }
                                    }
                                    HashCode { hex_value: hex::encode(m.manifest_digest), display: Some(HashDisplay::Full) }
                                }

                                div { class: "digest-compare-row",
                                    div { class: "digest-compare-head",
                                        span { class: "digest-compare-title", "Differential report commitment (report_hash)" }
                                        if let Some(d) = diff.and_then(|r| DiffReport::compute_report_hash(r).ok()) {
                                            CheckBadge {
                                                status: if d.0 == m.report_hash { CheckStatus::Pass } else { CheckStatus::Fail }
                                            }
                                        } else {
                                            CheckBadge { status: CheckStatus::NotChecked }
                                        }
                                    }
                                    dl { class: "kv-grid compact",
                                        dt { "Declared" }
                                        dd { HashCode { hex_value: hex::encode(m.report_hash), display: Some(HashDisplay::Full) } }
                                        if let Some(d) = diff.and_then(|r| DiffReport::compute_report_hash(r).ok()) {
                                            dt { "Recomputed" }
                                            dd { HashCode { hex_value: hex::encode(d.0), display: Some(HashDisplay::Full) } }
                                        }
                                    }
                                }

                                div { class: "digest-compare-row",
                                    div { class: "digest-compare-head",
                                        span { class: "digest-compare-title", "Build provenance commitment (build_commitment)" }
                                        if let Some(c) = build_info.and_then(|b| BuildInfo::compute_commitment(b).ok()) {
                                            CheckBadge {
                                                status: if c.0 == m.build_commitment { CheckStatus::Pass } else { CheckStatus::Fail }
                                            }
                                        } else {
                                            CheckBadge { status: CheckStatus::NotChecked }
                                        }
                                    }
                                    dl { class: "kv-grid compact",
                                        dt { "Declared" }
                                        dd { HashCode { hex_value: hex::encode(m.build_commitment), display: Some(HashDisplay::Full) } }
                                        if let Some(c) = build_info.and_then(|b| BuildInfo::compute_commitment(b).ok()) {
                                            dt { "Recomputed" }
                                            dd { HashCode { hex_value: hex::encode(c.0), display: Some(HashDisplay::Full) } }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        } else {
            EmptyPanel {
                title: "No release packet directory loaded".to_owned(),
                reason: "Provide a packet directory containing manifest.bin, candidate.wasm, report.json, signatures, and policy-public.json to run independent seven-check verification.".to_owned(),
                command_hint: "chivyxgurad verify --packet <PACKET_DIR>".to_owned(),
            }
        }
    }
}
