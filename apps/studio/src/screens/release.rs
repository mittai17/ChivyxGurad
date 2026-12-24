//! Release management screen: lifecycle state matrix, canonical manifest fields, and submission journal.

use chivyxgurad_protocol::EvidenceVerdict;
use dioxus::prelude::*;

use crate::components::{
    EmptyPanel, ExplorerIdentifier, ExplorerTarget, HashCode, HashDisplay, ScreenHeader,
    StatusBadge,
};
use crate::model::{
    LoadedWorkspace, Screen, StudioStatus, SubmissionJournal, format_operation, format_role,
};

/// Renders the Release Management screen.
#[component]
pub(crate) fn ReleaseScreen(workspace: LoadedWorkspace) -> Element {
    let status = workspace.overall_status();
    let network = workspace.network_label();
    let manifest_view = workspace
        .verification
        .as_ref()
        .and_then(|v| v.manifest.as_ref());
    let raw_manifest = workspace.packet.as_ref().map(|p| &p.manifest);

    rsx! {
        ScreenHeader { screen: Screen::Release, status }

        if let Some(m) = manifest_view {
            div { class: "metric-strip",
                div { class: "metric-tile accent-lav",
                    span { class: "metric-label", "Operation" }
                    div { class: "metric-value-row",
                        span { class: "metric-value", "{format_operation(m.operation)}" }
                    }
                    span { class: "metric-sub", "Manifest v{m.format_version} · 340 bytes" }
                }
                div { class: "metric-tile accent-cyan",
                    span { class: "metric-label", "Sequence & epoch" }
                    div { class: "metric-value-row",
                        span { class: "metric-value", "#{m.release_seq}" }
                        span { class: "badge badge-sm tone-neutral", "epoch {m.policy_epoch}" }
                    }
                    span { class: "metric-sub", "Target version v{m.target_version}" }
                }
                div { class: "metric-tile",
                    span { class: "metric-label", "Evidence verdict" }
                    div { class: "metric-value-row",
                        span { class: "metric-value", "{m.verdict:?}" }
                        span {
                            class: if m.verdict == EvidenceVerdict::Passed {
                                "badge badge-sm tone-success"
                            } else {
                                "badge badge-sm tone-danger"
                            },
                            "Committed"
                        }
                    }
                    span { class: "metric-sub", "Bound to manifest.report_hash" }
                }
                div { class: "metric-tile",
                    span { class: "metric-label", "Expiry ledger" }
                    div { class: "metric-value-row",
                        span { class: "metric-value", "{m.expires_at_ledger}" }
                    }
                    span { class: "metric-sub", "{network}" }
                }
            }
        }

        section { class: "panel",
            div { class: "panel-header",
                div { class: "panel-title-cluster",
                    h2 { "Release lifecycle states" }
                    span { class: "panel-meta", "Current posture highlighted" }
                }
                StatusBadge { status }
            }
            p { class: "muted", "{status.explanation()}" }
            div { class: "lifecycle-grid",
                for item in StudioStatus::ALL {
                    {
                        let active_cls = if item == status { "lifecycle-step active" } else { "lifecycle-step" };
                        rsx! {
                            div { class: "{active_cls}",
                                StatusBadge { status: item }
                                p { class: "step-note", "{item.explanation()}" }
                            }
                        }
                    }
                }
            }
        }

        if manifest_view.is_none() && raw_manifest.is_none() {
            EmptyPanel {
                title: "No ReleaseManifestV1 loaded".to_owned(),
                reason: "Load a release packet directory containing a valid 340-byte manifest.bin to inspect release sequence, expiry ledger, and committed artifact digests.".to_owned(),
                command_hint: "chivyxgurad --network testnet --target <C...> --source <ALIAS> release prepare --candidate <WASM> --expiry-ledger <N> --out <PACKET_DIR>".to_owned(),
            }
        } else if let Some(m) = manifest_view {
            section { class: "panel",
                div { class: "panel-header",
                    div { class: "panel-title-cluster",
                        h2 { "Canonical 340-byte ReleaseManifestV1" }
                        span { class: "panel-meta", "Deterministic wire format" }
                    }
                    span { class: "badge badge-sm tone-accent", "{format_operation(m.operation)}" }
                }
                div { class: "grid-2",
                    dl { class: "kv-grid kv-dense",
                        dt { "Format version" } dd { "v{m.format_version}" }
                        dt { "Operation" } dd { strong { "{format_operation(m.operation)}" } }
                        dt { "Manifest SHA-256" } dd { HashCode { hex_value: hex::encode(m.manifest_digest), display: Some(HashDisplay::Full) } }
                        dt { "Network" } dd { "{network}" }
                        dt { "Network ID" } dd { HashCode { hex_value: hex::encode(m.network_id), display: Some(HashDisplay::Full) } }
                        dt { "Gate contract ID" } dd { HashCode { hex_value: hex::encode(m.gate_contract_id), display: Some(HashDisplay::Full) } }
                        dt { "Target contract ID" } dd { HashCode { hex_value: hex::encode(m.target_contract_id), display: Some(HashDisplay::Full) } }
                        dt { "Target version" } dd { "v{m.target_version}" }
                        dt { "Evidence verdict" } dd { "{m.verdict:?}" }
                    }
                    dl { class: "kv-grid kv-dense",
                        dt { "Expected prev WASM" } dd { HashCode { hex_value: hex::encode(m.expected_prev_wasm_hash), display: Some(HashDisplay::Full) } }
                        dt { "Candidate WASM" } dd { HashCode { hex_value: hex::encode(m.new_wasm_hash), display: Some(HashDisplay::Full) } }
                        dt { "Report hash" } dd { HashCode { hex_value: hex::encode(m.report_hash), display: Some(HashDisplay::Full) } }
                        dt { "Build commitment" } dd { HashCode { hex_value: hex::encode(m.build_commitment), display: Some(HashDisplay::Full) } }
                        dt { "Policy epoch" } dd { "{m.policy_epoch}" }
                        dt { "Release sequence" } dd { "#{m.release_seq}" }
                        dt { "Expires at ledger" } dd { "{m.expires_at_ledger}" }
                        dt { "Classical KeyId" }
                        dd {
                            HashCode { hex_value: hex::encode(m.classical_key_id), display: Some(HashDisplay::Full) }
                            span { class: "muted", " ({format_role(m.classical_role)})" }
                        }
                        dt { "PQ KeyId" }
                        dd {
                            HashCode { hex_value: hex::encode(m.pq_key_id), display: Some(HashDisplay::Full) }
                            span { class: "muted", " ({format_role(m.pq_role)})" }
                        }
                    }
                }
            }
        }

        if let Some(journal) = &workspace.submission_journal {
            section { class: "panel",
                div { class: "panel-header",
                    h2 { "Local submission journal (submission.txt)" }
                    span { class: "panel-meta", "Local broadcast log" }
                }
                match journal {
                    SubmissionJournal::Pending { tx_hash } => rsx! {
                        div { class: "inline-status-row",
                            StatusBadge { status: StudioStatus::Pending }
                            span { "Transaction broadcast recorded; final ledger result requires reconciliation." }
                        }
                        dl { class: "kv-grid kv-dense",
                            dt { "Transaction hash" }
                            dd {
                                ExplorerIdentifier {
                                    network,
                                    value: tx_hash.clone(),
                                    target: ExplorerTarget::Transaction,
                                    display: Some(HashDisplay::Full),
                                }
                            }
                        }
                    },
                    SubmissionJournal::Failed { tx_hash } => rsx! {
                        div { class: "inline-status-row",
                            StatusBadge { status: StudioStatus::Rejected }
                            span { "Local submission journal marked FAILED." }
                        }
                        dl { class: "kv-grid kv-dense",
                            dt { "Failed tx hash" }
                            dd { HashCode { hex_value: tx_hash.clone(), display: Some(HashDisplay::Full) } }
                        }
                    },
                    SubmissionJournal::Malformed { raw_preview } => rsx! {
                        div { class: "inline-status-row",
                            StatusBadge { status: StudioStatus::Rejected }
                            span { "Malformed submission.txt requires manual on-chain reconciliation before retry." }
                        }
                        dl { class: "kv-grid kv-dense",
                            dt { "Raw preview" }
                            dd { code { "{raw_preview}" } }
                        }
                    },
                }
            }
        }

        if !workspace.release_history.is_empty() {
            section { class: "panel",
                div { class: "panel-header",
                    h2 { "Discovered releases in workspace ({workspace.release_history.len()})" }
                    span { class: "mono-pill", "{workspace.release_history.len()} record(s)" }
                }
                div { class: "table-scroll", tabindex: "0",
                    table { class: "data-table",
                        thead {
                            tr {
                                th { "Packet" }
                                th { "Seq" }
                                th { "Epoch" }
                                th { "Ver" }
                                th { "Status" }
                                th { "Candidate digest" }
                            }
                        }
                        tbody {
                            for item in &workspace.release_history {
                                tr {
                                    td { "{item.label}" }
                                    td { class: "nowrap",
                                        if let Some(s) = item.release_seq { "#{s}" } else { span { class: "muted", "—" } }
                                    }
                                    td { class: "nowrap",
                                        if let Some(e) = item.policy_epoch { "{e}" } else { span { class: "muted", "—" } }
                                    }
                                    td { class: "nowrap",
                                        if let Some(v) = item.target_version { "v{v}" } else { span { class: "muted", "—" } }
                                    }
                                    td { class: "nowrap", StatusBadge { status: item.status } }
                                    td {
                                        if let Some(h) = &item.wasm_hash_hex {
                                            HashCode { hex_value: h.clone(), display: Some(HashDisplay::Compact) }
                                        } else {
                                            span { class: "muted", "—" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
