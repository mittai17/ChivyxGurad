//! Evidence verification screen: 7-check `VerificationReport`, packet files, and recomputed digests.

use chivyxgurad_evidence::{BuildInfo, DiffReport};
use chivyxgurad_verifier::CheckStatus;
use dioxus::prelude::*;

use crate::components::{CheckBadge, EmptyPanel, HashCode, NoticeBanner, ScreenHeader};
use crate::model::{LoadedWorkspace, Screen, StatusTone};

/// Renders the Evidence Verification screen.
#[component]
pub(crate) fn VerificationScreen(workspace: LoadedWorkspace) -> Element {
    let status = workspace.overall_status();
    let ver = workspace.verification.as_ref();
    let diff = workspace.active_diff_report();
    let build_info = workspace.active_build_info();

    rsx! {
        ScreenHeader { screen: Screen::Verification, status }

        if let Some(report) = ver {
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
                    "Studio runs verify_packet_offline without network access. Confirm live TxOutcome and ledger executable state using chivyxgurad-cli verify."
                        .to_owned()
                },
            }

            section { class: "panel",
                div { class: "panel-header",
                    h2 { "Seven-check verification ledger" }
                    span { class: "mono-pill", "overall_status: {report.overall_status:?}" }
                }
                table { class: "data-table",
                    thead {
                        tr {
                            th { "Check" }
                            th { "Outcome" }
                            th { "Diagnostic detail" }
                        }
                    }
                    tbody {
                        for check in report.checks() {
                            tr {
                                td { strong { "{check.name.replace('_', \" \")}" } }
                                td { CheckBadge { status: check.status } }
                                td { "{check.detail}" }
                            }
                        }
                    }
                }
            }

            section { class: "panel",
                h2 { "Packet artifact inventory" }
                table { class: "data-table",
                    thead {
                        tr {
                            th { "File" }
                            th { "Presence" }
                            th { "Bounded format rule" }
                        }
                    }
                    tbody {
                        for (filename, presence, constraint) in workspace.artifacts.rows() {
                            tr {
                                td { code { "{filename}" } }
                                td {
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

            if let Some(m) = &report.manifest {
                section { class: "panel",
                    h2 { "Recomputed digest commitments" }
                    dl { class: "kv-grid",
                        dt { "Manifest SHA-256" }
                        dd { HashCode { hex_value: hex::encode(m.manifest_digest) } }
                        dt { "Declared report_hash" }
                        dd { HashCode { hex_value: hex::encode(m.report_hash) } }
                        if let Some(d) = diff.and_then(|r| DiffReport::compute_report_hash(r).ok()) {
                            dt { "Recomputed report_hash" }
                            dd {
                                HashCode { hex_value: hex::encode(d.0) }
                                " "
                                CheckBadge {
                                    status: if d.0 == m.report_hash { CheckStatus::Pass } else { CheckStatus::Fail }
                                }
                            }
                        }
                        dt { "Declared build_commitment" }
                        dd { HashCode { hex_value: hex::encode(m.build_commitment) } }
                        if let Some(c) = build_info.and_then(|b| BuildInfo::compute_commitment(b).ok()) {
                            dt { "Recomputed build_commitment" }
                            dd {
                                HashCode { hex_value: hex::encode(c.0) }
                                " "
                                CheckBadge {
                                    status: if c.0 == m.build_commitment { CheckStatus::Pass } else { CheckStatus::Fail }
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
                command_hint: "chivyxgurad-cli verify --packet <PACKET_DIR>".to_owned(),
            }
        }
    }
}
