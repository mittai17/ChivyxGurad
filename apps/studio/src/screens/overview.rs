//! Overview screen: network, contract identifiers, active algorithms, history, and verification.

use chivyxgurad_evidence::{InterfaceCompatibility, ScenarioStatus};
use chivyxgurad_verifier::CheckStatus;
use dioxus::prelude::*;

use crate::components::{
    CheckBadge, EmptyPanel, HashCode, NoticeBanner, ReadinessBadge, ScreenHeader, StatusBadge,
};
use crate::model::{
    LoadedWorkspace, Screen, StatusTone, StudioStatus, format_role, testnet_tx_url,
};

/// Renders the Overview workspace screen.
#[component]
pub(crate) fn OverviewScreen(
    workspace: LoadedWorkspace,
    on_navigate: EventHandler<Screen>,
) -> Element {
    let status = workspace.overall_status();
    let network = workspace.network_label();
    let policy = workspace.active_policy();
    let manifest = workspace
        .verification
        .as_ref()
        .and_then(|v| v.manifest.as_ref());
    let diff = workspace.active_diff_report();
    let iface = workspace.interface_report.as_ref();
    let inventory = workspace.algorithm_inventory();

    let contract_id_display = policy
        .and_then(|p| p.target_contract_strkey.clone())
        .or_else(|| policy.map(|p| hex::encode(p.target_contract_id)))
        .or_else(|| manifest.map(|m| hex::encode(m.target_contract_id)))
        .or_else(|| workspace.event_pages.first().map(|p| p.contract_id.clone()));

    let gate_id_display = policy
        .and_then(|p| p.gate_contract_strkey.clone())
        .or_else(|| policy.map(|p| hex::encode(p.gate_contract_id)))
        .or_else(|| manifest.map(|m| hex::encode(m.gate_contract_id)));

    rsx! {
        ScreenHeader { screen: Screen::Overview, status }

        NoticeBanner {
            tone: if status == StudioStatus::Verified { StatusTone::Success } else { StatusTone::Neutral },
            title: "Offline evidence workspace".to_owned(),
            body: status.explanation().to_owned(),
        }

        if status == StudioStatus::Unavailable {
            EmptyPanel {
                title: "No evidence loaded".to_owned(),
                reason: "Enter a release packet directory, comparison report (report.json), interface report, or indexed event page in the source bar above to inspect real verification state.".to_owned(),
                command_hint: "chivyxgurad-cli --network testnet --target <C...> --source <ALIAS> release prepare --candidate <WASM> --expiry-ledger <N> --out <PACKET_DIR>".to_owned(),
            }
        } else {
            div { class: "grid-2",
                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Target & policy posture" }
                        button {
                            class: "btn-link",
                            r#type: "button",
                            onclick: move |_| on_navigate.call(Screen::Policy),
                            "Open policy"
                        }
                    }
                    dl { class: "kv-grid",
                        dt { "Network" }
                        dd { "{network}" }
                        dt { "Target contract" }
                        dd {
                            if let Some(target) = &contract_id_display {
                                HashCode { hex_value: target.clone() }
                            } else {
                                span { class: "muted", "Unavailable" }
                            }
                        }
                        dt { "Gate contract" }
                        dd {
                            if let Some(gate) = &gate_id_display {
                                HashCode { hex_value: gate.clone() }
                            } else {
                                span { class: "muted", "Unavailable" }
                            }
                        }
                        dt { "Policy epoch" }
                        dd {
                            if let Some(p) = policy {
                                "{p.policy_epoch} (last seq {p.last_release_seq}, version v{p.current_version})"
                            } else if let Some(m) = manifest {
                                "{m.policy_epoch} (manifest seq {m.release_seq}, target v{m.target_version})"
                            } else {
                                span { class: "muted", "Unavailable" }
                            }
                        }
                        dt { "Freeze state" }
                        dd {
                            if let Some(p) = policy {
                                if p.frozen {
                                    span { class: "badge badge-sm tone-danger", "Frozen" }
                                } else {
                                    span { class: "badge badge-sm tone-success", "Active" }
                                }
                            } else {
                                span { class: "muted", "Unknown (no policy-public.json)" }
                            }
                        }
                    }
                }

                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Active signer algorithms" }
                        button {
                            class: "btn-link",
                            r#type: "button",
                            onclick: move |_| on_navigate.call(Screen::Quantum),
                            "Quantum posture"
                        }
                    }
                    table { class: "data-table",
                        thead {
                            tr {
                                th { "Algorithm" }
                                th { "Role" }
                                th { "Readiness" }
                            }
                        }
                        tbody {
                            tr {
                                td { "Ed25519 (classical)" }
                                td {
                                    if let Some(p) = policy {
                                        "{format_role(p.classical_role)}"
                                    } else if let Some(m) = manifest {
                                        "{format_role(m.classical_role)}"
                                    } else {
                                        "Maintainer (default)"
                                    }
                                }
                                td {
                                    if let Some(row) = inventory.first() {
                                        ReadinessBadge { level: row.readiness }
                                    }
                                }
                            }
                            tr {
                                td { "ML-DSA-65 (FIPS 204)" }
                                td {
                                    if let Some(p) = policy {
                                        "{format_role(p.pq_role)}"
                                    } else if let Some(m) = manifest {
                                        "{format_role(m.pq_role)}"
                                    } else {
                                        "SecurityReviewer (default)"
                                    }
                                }
                                td {
                                    if let Some(row) = inventory.get(1) {
                                        ReadinessBadge { level: row.readiness }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            div { class: "grid-2",
                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Latest verification" }
                        button {
                            class: "btn-link",
                            r#type: "button",
                            onclick: move |_| on_navigate.call(Screen::Verification),
                            "Inspect checks"
                        }
                    }
                    if let Some(ver) = &workspace.verification {
                        ul { class: "check-list",
                            for check in ver.checks() {
                                li { class: "check-row",
                                    span { class: "check-name", "{check.name.replace('_', \" \")}" }
                                    CheckBadge { status: check.status }
                                }
                            }
                        }
                    } else {
                        p { class: "muted",
                            "No signed release packet loaded. Verification checks require manifest.bin and supporting packet files."
                        }
                    }
                }

                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Comparison & findings summary" }
                        button {
                            class: "btn-link",
                            r#type: "button",
                            onclick: move |_| on_navigate.call(Screen::Comparison),
                            "Open comparison"
                        }
                    }
                    dl { class: "kv-grid",
                        dt { "Differential suite" }
                        dd {
                            if let Some(report) = diff {
                                {
                                    let total = report.scenarios.len();
                                    let passed = report.scenarios.iter().filter(|s| s.status == ScenarioStatus::Pass).count();
                                    let failed = report.scenarios.iter().filter(|s| matches!(s.status, ScenarioStatus::Fail | ScenarioStatus::Error)).count();
                                    format!("{:?} · {passed}/{total} passed, {failed} failed/error", report.verdict)
                                }
                            } else {
                                span { class: "muted", "No report.json loaded" }
                            }
                        }
                        dt { "WASM interface" }
                        dd {
                            if let Some(ir) = iface {
                                match ir.compatibility {
                                    InterfaceCompatibility::Compatible => "COMPATIBLE (exports & spec preserved)".to_owned(),
                                    InterfaceCompatibility::Incompatible => "INCOMPATIBLE (breaking change)".to_owned(),
                                    InterfaceCompatibility::Unverified => "UNVERIFIED (review required)".to_owned(),
                                    _ => "UNVERIFIED".to_owned(),
                                }
                            } else {
                                span { class: "muted", "No interface-report.json loaded" }
                            }
                        }
                        dt { "Offline check pass count" }
                        dd {
                            if let Some(ver) = &workspace.verification {
                                {
                                    let passed = ver.checks().iter().filter(|c| c.status == CheckStatus::Pass).count();
                                    format!("{passed} of 7 checks passed (is_verified = {})", ver.is_verified)
                                }
                            } else {
                                span { class: "muted", "Not checked" }
                            }
                        }
                    }
                }
            }

            section { class: "panel",
                div { class: "panel-header",
                    h2 { "Observed release & event history" }
                    button {
                        class: "btn-link",
                        r#type: "button",
                        onclick: move |_| on_navigate.call(Screen::History),
                        "Open history"
                    }
                }
                if workspace.release_history.is_empty() {
                    p { class: "muted",
                        "No release receipts or indexed ledger events were found in the loaded evidence."
                    }
                } else {
                    table { class: "data-table",
                        thead {
                            tr {
                                th { "Source" }
                                th { "Release seq" }
                                th { "Version" }
                                th { "Status" }
                                th { "Ledger" }
                                th { "Transaction hash" }
                            }
                        }
                        tbody {
                            for entry in &workspace.release_history {
                                tr {
                                    td { "{entry.label}" }
                                    td {
                                        if let Some(seq) = entry.release_seq {
                                            "#{seq}"
                                        } else {
                                            span { class: "muted", "—" }
                                        }
                                    }
                                    td {
                                        if let Some(ver) = entry.target_version {
                                            "v{ver}"
                                        } else {
                                            span { class: "muted", "—" }
                                        }
                                    }
                                    td { StatusBadge { status: entry.status } }
                                    td {
                                        if let Some(l) = entry.ledger {
                                            "{l}"
                                        } else {
                                            span { class: "muted", "Unconfirmed" }
                                        }
                                    }
                                    td {
                                        if let Some(tx) = &entry.tx_hash {
                                            if let Some(url) = testnet_tx_url(&network, tx) {
                                                a { href: "{url}", target: "_blank", rel: "noopener noreferrer",
                                                    HashCode { hex_value: tx.clone() }
                                                }
                                            } else {
                                                HashCode { hex_value: tx.clone() }
                                            }
                                        } else {
                                            span { class: "muted", "Not submitted" }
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
