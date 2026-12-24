//! Testnet transaction history screen: indexed `EventPage` batches, stored receipts, and tx journals.

use dioxus::prelude::*;

use crate::components::{EmptyPanel, HashCode, NoticeBanner, ScreenHeader, StatusBadge};
use crate::model::{
    LoadedWorkspace, Screen, StatusTone, StudioStatus, SubmissionJournal, testnet_tx_url,
};

/// Renders the Testnet Transaction History screen.
#[component]
pub(crate) fn HistoryScreen(workspace: LoadedWorkspace) -> Element {
    let status = workspace.overall_status();
    let network = workspace.network_label();
    let receipt = workspace.active_receipt();
    let has_events = !workspace.event_pages.is_empty();
    let has_any = receipt.is_some() || has_events || workspace.submission_journal.is_some();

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
            if let Some(rec) = receipt {
                {
                    let rec_status = if status == StudioStatus::Executed {
                        StudioStatus::Executed
                    } else {
                        StudioStatus::ImportedReceipt
                    };
                    rsx! {
                        section { class: "panel",
                            div { class: "panel-header",
                                h2 { "Stored receipt (receipt.json)" }
                                StatusBadge { status: rec_status }
                            }
                            dl { class: "kv-grid",
                                dt { "Network" }
                                dd { "{rec.network}" }
                                dt { "Ledger sequence" }
                                dd { "{rec.ledger}" }
                                dt { "Release / Epoch / Version" }
                                dd { "seq #{rec.release_seq} · epoch {rec.policy_epoch} · v{rec.target_version}" }
                                dt { "Transaction hash" }
                                dd {
                                    if let Some(url) = testnet_tx_url(&rec.network, &rec.tx_hash) {
                                        a { href: "{url}", target: "_blank", rel: "noopener noreferrer",
                                            HashCode { hex_value: rec.tx_hash.clone() }
                                        }
                                    } else {
                                        HashCode { hex_value: rec.tx_hash.clone() }
                                    }
                                }
                                dt { "Manifest digest" }
                                dd { HashCode { hex_value: hex::encode(rec.manifest_digest) } }
                                dt { "Approved WASM" }
                                dd { HashCode { hex_value: hex::encode(rec.new_wasm_hash) } }
                                dt { "Observed WASM" }
                                dd {
                                    if let Some(obs) = rec.observed_wasm_hash {
                                        HashCode { hex_value: hex::encode(obs) }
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
                    h2 { "Submission journal status" }
                    match journal {
                        SubmissionJournal::Pending { tx_hash } => rsx! {
                            div { class: "inline-status-row",
                                StatusBadge { status: StudioStatus::Pending }
                                span { "Pending finality confirmation for transaction:" }
                            }
                            p {
                                if let Some(url) = testnet_tx_url(&network, tx_hash) {
                                    a { href: "{url}", target: "_blank", rel: "noopener noreferrer",
                                        HashCode { hex_value: tx_hash.clone() }
                                    }
                                } else {
                                    HashCode { hex_value: tx_hash.clone() }
                                }
                            }
                        },
                        SubmissionJournal::Failed { tx_hash } => rsx! {
                            div { class: "inline-status-row",
                                StatusBadge { status: StudioStatus::Rejected }
                                span { "Transaction recorded as FAILED:" }
                            }
                            p { HashCode { hex_value: tx_hash.clone() } }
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
                        h2 { "Indexed event page #{idx + 1} · {page.network}" }
                        span { class: "mono-pill", "{page.events.len()} events" }
                    }
                    if !workspace.event_page_in_scope(page) {
                        p { "Standalone event page — not matched to the active target and network." }
                    }
                    dl { class: "kv-grid",
                        dt { "Contract ID" } dd { HashCode { hex_value: page.contract_id.clone() } }
                        dt { "RPC URL" } dd { code { "{page.rpc_url}" } }
                        dt { "Ledger window" } dd { "{page.oldest_ledger} .. {page.latest_ledger}" }
                        dt { "Cursor" } dd { code { "{page.cursor}" } }
                    }
                    if page.events.is_empty() {
                        p { class: "muted", "No finalized events were emitted in this ledger page." }
                    } else {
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
                                        td { "{ev.ledger}" }
                                        td { code { "{ev.id}" } }
                                        td {
                                            if let Some(url) = testnet_tx_url(&page.network, &ev.tx_hash) {
                                                a { href: "{url}", target: "_blank", rel: "noopener noreferrer",
                                                    HashCode { hex_value: ev.tx_hash.clone() }
                                                }
                                            } else {
                                                HashCode { hex_value: ev.tx_hash.clone() }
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
