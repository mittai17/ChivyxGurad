//! Testnet transaction history screen: indexed `EventPage` batches, stored receipts, and tx journals.

use dioxus::prelude::*;

use crate::components::{
    EmptyPanel, ExplorerIdentifier, ExplorerTarget, HashCode, HashDisplay, NoticeBanner,
    ScreenHeader, StatusBadge,
};
use crate::model::{LoadedWorkspace, Screen, StatusTone, StudioStatus, SubmissionJournal};

/// Renders the Transaction Explorer screen.
#[component]
pub(crate) fn HistoryScreen(workspace: LoadedWorkspace) -> Element {
    let status = workspace.overall_status();
    let network = workspace.network_label();
    let receipt = workspace.active_receipt();
    let has_events = !workspace.event_pages.is_empty();
    let has_any = receipt.is_some() || has_events || workspace.submission_journal.is_some();

    let total_events: usize = workspace.event_pages.iter().map(|p| p.events.len()).sum();

    rsx! {
        ScreenHeader { screen: Screen::History, status }

        NoticeBanner {
            tone: StatusTone::Neutral,
            title: "Ledger observation vs independent release verification".to_owned(),
            body: "Studio imports local event and receipt files. It does not confirm their finality. For independent verification, run chivyxgurad verify against live Testnet RPC.".to_owned(),
        }

        if !has_any {
            EmptyPanel {
                title: "No Testnet receipts or indexed event pages loaded".to_owned(),
                reason: "Load a packet with receipt.json / submission.txt, or supply an EventPage JSON produced by chivyxgurad index-events.".to_owned(),
                command_hint: "chivyxgurad --network testnet --target <C...> index-events --start-ledger <N> --out event-page.json".to_owned(),
            }
        } else {
            div { class: "metric-strip",
                div { class: "metric-tile accent-lav",
                    span { class: "metric-label", "Stored receipt" }
                    div { class: "metric-value-row",
                        if let Some(rec) = receipt {
                            span { class: "metric-value", "{rec.ledger}" }
                            span { class: "badge badge-sm tone-neutral", "v{rec.target_version}" }
                        } else {
                            span { class: "metric-value muted", "Absent" }
                        }
                    }
                    span { class: "metric-sub",
                        if let Some(rec) = receipt {
                            "seq #{rec.release_seq} · epoch {rec.policy_epoch}"
                        } else {
                            "No receipt.json loaded"
                        }
                    }
                }
                div { class: "metric-tile accent-cyan",
                    span { class: "metric-label", "Submission journal" }
                    div { class: "metric-value-row",
                        match &workspace.submission_journal {
                            Some(SubmissionJournal::Pending { .. }) => rsx! { StatusBadge { status: StudioStatus::Pending } },
                            Some(SubmissionJournal::Failed { .. } | SubmissionJournal::Malformed { .. }) => rsx! { StatusBadge { status: StudioStatus::Rejected } },
                            None => rsx! { span { class: "metric-value muted", "None" } },
                        }
                    }
                    span { class: "metric-sub", "Local submission.txt broadcast state" }
                }
                div { class: "metric-tile",
                    span { class: "metric-label", "Event batches" }
                    div { class: "metric-value-row",
                        span { class: "metric-value", "{workspace.event_pages.len()}" }
                    }
                    span { class: "metric-sub", "Imported EventPage JSON files" }
                }
                div { class: "metric-tile",
                    span { class: "metric-label", "Indexed events" }
                    div { class: "metric-value-row",
                        span { class: "metric-value", "{total_events}" }
                    }
                    span { class: "metric-sub", "Finalized contract events in loaded pages" }
                }
            }

            if let Some(rec) = receipt {
                {
                    let rec_status = if status == StudioStatus::Executed {
                        StudioStatus::Executed
                    } else {
                        StudioStatus::ImportedReceipt
                    };
                    let wasm_matches = rec
                        .observed_wasm_hash
                        .map(|obs| obs == rec.new_wasm_hash);
                    rsx! {
                        section { class: "panel",
                            div { class: "panel-header",
                                div { class: "panel-title-cluster",
                                    h2 { "Stored receipt (receipt.json)" }
                                    span { class: "mono-pill", "ledger {rec.ledger}" }
                                }
                                StatusBadge { status: rec_status }
                            }
                            dl { class: "kv-grid kv-dense",
                                dt { "Network" }
                                dd { "{rec.network}" }
                                dt { "Ledger sequence" }
                                dd { code { "{rec.ledger}" } }
                                dt { "Release / Epoch / Version" }
                                dd { "seq #{rec.release_seq} · epoch {rec.policy_epoch} · v{rec.target_version}" }
                                dt { "Transaction hash" }
                                dd {
                                    ExplorerIdentifier {
                                        network: rec.network.clone(),
                                        value: rec.tx_hash.clone(),
                                        target: ExplorerTarget::Transaction,
                                        display: Some(HashDisplay::Full),
                                    }
                                }
                                dt { "Manifest digest" }
                                dd { HashCode { hex_value: hex::encode(rec.manifest_digest), display: Some(HashDisplay::Full) } }
                                dt { "Approved WASM" }
                                dd { HashCode { hex_value: hex::encode(rec.new_wasm_hash), display: Some(HashDisplay::Full) } }
                                dt { "Observed WASM" }
                                dd {
                                    if let Some(obs) = rec.observed_wasm_hash {
                                        div { class: "tx-inline",
                                            HashCode { hex_value: hex::encode(obs), display: Some(HashDisplay::Full) }
                                            if wasm_matches == Some(true) {
                                                span { class: "badge badge-sm tone-success", "Matches approved" }
                                            } else {
                                                span { class: "badge badge-sm tone-danger", "Mismatch" }
                                            }
                                        }
                                    } else {
                                        span { class: "muted", "Not recorded in receipt" }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if let Some(journal) = &workspace.submission_journal {
                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Submission journal status" }
                        span { class: "panel-meta", "submission.txt" }
                    }
                    match journal {
                        SubmissionJournal::Pending { tx_hash } => rsx! {
                            div { class: "inline-status-row",
                                StatusBadge { status: StudioStatus::Pending }
                                span { "Pending finality confirmation for transaction:" }
                            }
                            ExplorerIdentifier {
                                network,
                                value: tx_hash.clone(),
                                target: ExplorerTarget::Transaction,
                                display: Some(HashDisplay::Full),
                            }
                        },
                        SubmissionJournal::Failed { tx_hash } => rsx! {
                            div { class: "inline-status-row",
                                StatusBadge { status: StudioStatus::Rejected }
                                span { "Transaction recorded as FAILED:" }
                            }
                            HashCode { hex_value: tx_hash.clone(), display: Some(HashDisplay::Full) }
                        },
                        SubmissionJournal::Malformed { raw_preview } => rsx! {
                            div { class: "inline-status-row",
                                StatusBadge { status: StudioStatus::Rejected }
                                span { "Malformed submission.txt: " }
                                code { "{raw_preview}" }
                            }
                        },
                    }
                }
            }

            for (idx, page) in workspace.event_pages.iter().enumerate() {
                section { class: "panel",
                    div { class: "panel-header",
                        div { class: "panel-title-cluster",
                            h2 { "Indexed event page #{idx + 1} · {page.network}" }
                            span { class: "panel-meta", "ledgers {page.oldest_ledger} .. {page.latest_ledger}" }
                        }
                        span { class: "mono-pill", "{page.events.len()} events" }
                    }
                    if !workspace.event_page_in_scope(page) {
                        NoticeBanner {
                            tone: StatusTone::Neutral,
                            title: "Standalone event page — not matched to the active target and network.".to_owned(),
                            body: "This event batch targets a different contract or network than the active release packet and is shown for reference only.".to_owned(),
                        }
                    }
                    dl { class: "kv-grid kv-dense",
                        dt { "Contract ID" }
                        dd {
                            ExplorerIdentifier {
                                network: page.network.clone(),
                                value: page.contract_id.clone(),
                                target: ExplorerTarget::Contract,
                                display: Some(HashDisplay::Full),
                            }
                        }
                        dt { "RPC URL" } dd { code { "{page.rpc_url}" } }
                        dt { "Ledger window" } dd { "{page.oldest_ledger} .. {page.latest_ledger}" }
                        dt { "Cursor" } dd { code { "{page.cursor}" } }
                    }
                    if page.events.is_empty() {
                        p { class: "muted", "No finalized events were emitted in this ledger page." }
                    } else {
                        div { class: "table-scroll", tabindex: "0",
                            table { class: "data-table",
                                thead {
                                    tr {
                                        th { "Ledger" }
                                        th { "Event ID" }
                                        th { "Transaction hash" }
                                        th { "Payload (XDR base64)" }
                                    }
                                }
                                tbody {
                                    for ev in &page.events {
                                        tr {
                                            td { class: "nowrap", "{ev.ledger}" }
                                            td { class: "nowrap", code { "{ev.id}" } }
                                            td {
                                                ExplorerIdentifier {
                                                    network: page.network.clone(),
                                                    value: ev.tx_hash.clone(),
                                                    target: ExplorerTarget::Transaction,
                                                    display: Some(HashDisplay::Compact),
                                                }
                                            }
                                            td {
                                                details {
                                                    summary { "{ev.topic.len()} topic(s)" }
                                                    ul { class: "symbol-list",
                                                        for t in &ev.topic {
                                                            li { code { "{t}" } }
                                                        }
                                                    }
                                                    p { strong { "Value: " } code { "{ev.value}" } }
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
    }
}
