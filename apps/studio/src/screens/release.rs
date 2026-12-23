//! Release management screen: lifecycle state matrix, canonical manifest fields, and submission journal.

use dioxus::prelude::*;

use crate::components::{EmptyPanel, HashCode, ScreenHeader, StatusBadge};
use crate::model::{
    LoadedWorkspace, Screen, StudioStatus, SubmissionJournal, format_operation, format_role,
    testnet_tx_url,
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

        section { class: "panel",
            h2 { "Release lifecycle states" }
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
                command_hint: "chivyxgurad-cli --network testnet --target <C...> --source <ALIAS> release prepare --candidate <WASM> --expiry-ledger <N> --out <PACKET_DIR>".to_owned(),
            }
        } else if let Some(m) = manifest_view {
            section { class: "panel",
                h2 { "Canonical 340-byte ReleaseManifestV1" }
                dl { class: "kv-grid",
                    dt { "Format version" } dd { "v{m.format_version}" }
                    dt { "Operation" } dd { strong { "{format_operation(m.operation)}" } }
                    dt { "Manifest SHA-256" } dd { HashCode { hex_value: hex::encode(m.manifest_digest) } }
                    dt { "Network" } dd { "{network}" }
                    dt { "Network ID" } dd { HashCode { hex_value: hex::encode(m.network_id) } }
                    dt { "Gate contract ID" } dd { HashCode { hex_value: hex::encode(m.gate_contract_id) } }
                    dt { "Target contract ID" } dd { HashCode { hex_value: hex::encode(m.target_contract_id) } }
                    dt { "Expected prev WASM" } dd { HashCode { hex_value: hex::encode(m.expected_prev_wasm_hash) } }
                    dt { "Candidate WASM" } dd { HashCode { hex_value: hex::encode(m.new_wasm_hash) } }
                    dt { "Target version" } dd { "v{m.target_version}" }
                    dt { "Evidence verdict" } dd { "{m.verdict:?}" }
                    dt { "Report hash" } dd { HashCode { hex_value: hex::encode(m.report_hash) } }
                    dt { "Build commitment" } dd { HashCode { hex_value: hex::encode(m.build_commitment) } }
                    dt { "Policy epoch" } dd { "{m.policy_epoch}" }
                    dt { "Release sequence" } dd { "#{m.release_seq}" }
                    dt { "Expires at ledger" } dd { "{m.expires_at_ledger}" }
                    dt { "Classical KeyId" }
                    dd {
                        HashCode { hex_value: hex::encode(m.classical_key_id) }
                        span { class: "muted", " ({format_role(m.classical_role)})" }
                    }
                    dt { "PQ KeyId" }
                    dd {
                        HashCode { hex_value: hex::encode(m.pq_key_id) }
                        span { class: "muted", " ({format_role(m.pq_role)})" }
                    }
                }
            }
        }

        if let Some(journal) = &workspace.submission_journal {
            section { class: "panel",
                h2 { "Local submission journal (submission.txt)" }
                match journal {
                    SubmissionJournal::Pending { tx_hash } => rsx! {
                        div { class: "inline-status-row",
                            StatusBadge { status: StudioStatus::Pending }
                            span { "Transaction broadcast recorded; final ledger result requires reconciliation." }
                        }
                        dl { class: "kv-grid",
                            dt { "Transaction hash" }
                            dd {
                                if let Some(url) = testnet_tx_url(&network, tx_hash) {
                                    a { href: "{url}", target: "_blank", rel: "noopener noreferrer",
                                        HashCode { hex_value: tx_hash.clone() }
                                    }
                                } else {
                                    HashCode { hex_value: tx_hash.clone() }
                                }
                            }
                        }
                    },
                    SubmissionJournal::Failed { tx_hash } => rsx! {
                        div { class: "inline-status-row",
                            StatusBadge { status: StudioStatus::Rejected }
                            span { "Local submission journal marked FAILED." }
                        }
                        dl { class: "kv-grid",
                            dt { "Failed tx hash" }
                            dd { HashCode { hex_value: tx_hash.clone() } }
                        }
                    },
                    SubmissionJournal::Malformed { raw_preview } => rsx! {
                        div { class: "inline-status-row",
                            StatusBadge { status: StudioStatus::Rejected }
                            span { "Malformed submission.txt requires manual on-chain reconciliation before retry." }
                        }
                        dl { class: "kv-grid",
                            dt { "Raw preview" }
                            dd { code { "{raw_preview}" } }
                        }
                    },
                }
            }
        }

        if !workspace.release_history.is_empty() {
            section { class: "panel",
                h2 { "Discovered releases in workspace ({workspace.release_history.len()})" }
                table { class: "data-table",
                    thead {
                        tr {
                            th { "Packet" }
                            th { "Sequence" }
                            th { "Epoch" }
                            th { "Version" }
                            th { "Status" }
                            th { "Candidate digest" }
                        }
                    }
                    tbody {
                        for item in &workspace.release_history {
                            tr {
                                td { "{item.label}" }
                                td {
                                    if let Some(s) = item.release_seq { "#{s}" } else { "—" }
                                }
                                td {
                                    if let Some(e) = item.policy_epoch { "{e}" } else { "—" }
                                }
                                td {
                                    if let Some(v) = item.target_version { "v{v}" } else { "—" }
                                }
                                td { StatusBadge { status: item.status } }
                                td {
                                    if let Some(h) = &item.wasm_hash_hex {
                                        HashCode { hex_value: h.clone() }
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
