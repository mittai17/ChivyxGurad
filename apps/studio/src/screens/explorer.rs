//! Smart Contract Explorer: contract identity, WASM commitments, interface deltas, and releases.

use chivyxgurad_evidence::InterfaceCompatibility;
use dioxus::prelude::*;

use crate::components::{EmptyPanel, HashCode, NoticeBanner, ScreenHeader, StatusBadge};
use crate::model::{
    LoadedWorkspace, Screen, StatusTone, StudioStatus, format_operation, testnet_contract_url,
    testnet_tx_url,
};

/// Renders the Smart Contract Explorer from loaded local evidence only.
#[component]
pub(crate) fn ExplorerScreen(workspace: LoadedWorkspace) -> Element {
    let status = workspace.overall_status();
    let network = workspace.network_label();
    let policy = workspace.active_policy();
    let manifest = workspace
        .verification
        .as_ref()
        .and_then(|verification| verification.manifest.as_ref());
    let receipt = workspace.active_receipt();
    let diff = workspace.active_diff_report();
    let interface = workspace.active_interface_report();
    let build_info = workspace.active_build_info();

    let target_contract = policy
        .map(|policy| {
            policy.target_contract_strkey.clone().unwrap_or_else(|| {
                format!("{}", stellar_strkey::Contract(policy.target_contract_id))
            })
        })
        .or_else(|| {
            manifest.map(|manifest| {
                format!("{}", stellar_strkey::Contract(manifest.target_contract_id))
            })
        })
        .or_else(|| {
            workspace
                .event_pages
                .iter()
                .find(|page| workspace.event_page_in_scope(page))
                .map(|page| page.contract_id.clone())
        });
    let gate_contract = policy
        .map(|policy| {
            policy
                .gate_contract_strkey
                .clone()
                .unwrap_or_else(|| format!("{}", stellar_strkey::Contract(policy.gate_contract_id)))
        })
        .or_else(|| {
            manifest
                .map(|manifest| format!("{}", stellar_strkey::Contract(manifest.gate_contract_id)))
        });
    let target_url = target_contract
        .as_deref()
        .and_then(|contract| testnet_contract_url(&network, contract));
    let gate_url = gate_contract
        .as_deref()
        .and_then(|contract| testnet_contract_url(&network, contract));

    let scoped_events: Vec<(String, u32, String, String)> = workspace
        .event_pages
        .iter()
        .filter(|page| workspace.event_page_in_scope(page))
        .flat_map(|page| {
            page.events.iter().map(move |event| {
                (
                    page.network.clone(),
                    event.ledger,
                    event.id.clone(),
                    event.tx_hash.clone(),
                )
            })
        })
        .collect();

    rsx! {
        ScreenHeader { screen: Screen::Explorer, status }

        NoticeBanner {
            tone: StatusTone::Neutral,
            title: "Local contract evidence — not a live chain query".to_owned(),
            body: "This view joins only the policy snapshots, manifests, build metadata, interface deltas, and event pages you loaded. Missing fields are left unavailable instead of inferred from a network."
                .to_owned(),
        }

        if status == StudioStatus::Unavailable {
            EmptyPanel {
                title: "No contract context loaded".to_owned(),
                reason: "Load a policy snapshot, release packet, interface report, or indexed event page to inspect a target contract. The explorer does not connect to Testnet on its own."
                    .to_owned(),
                command_hint: "chivyxgurad init --network testnet --target <C...> --source <ALIAS> --out policy-public.json"
                    .to_owned(),
            }
        } else {
            div { class: "grid-2",
                section { class: "panel",
                    h2 { "Contract identity" }
                    dl { class: "kv-grid",
                        dt { "Network context" }
                        dd { "{network}" }
                        dt { "Target contract" }
                        dd {
                            if let Some(contract) = &target_contract {
                                HashCode { hex_value: contract.clone() }
                                if let Some(url) = &target_url {
                                    " "
                                    a {
                                        href: "{url}",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        "Open in Stellar Expert"
                                    }
                                }
                            } else {
                                span { class: "muted", "Unavailable in loaded evidence" }
                            }
                        }
                        dt { "Release gate contract" }
                        dd {
                            if let Some(contract) = &gate_contract {
                                HashCode { hex_value: contract.clone() }
                                if let Some(url) = &gate_url {
                                    " "
                                    a {
                                        href: "{url}",
                                        target: "_blank",
                                        rel: "noopener noreferrer",
                                        "Open in Stellar Expert"
                                    }
                                }
                            } else {
                                span { class: "muted", "Unavailable in loaded evidence" }
                            }
                        }
                        dt { "Manifest operation" }
                        dd {
                            if let Some(manifest) = manifest {
                                "{format_operation(manifest.operation)}"
                            } else {
                                span { class: "muted", "No manifest loaded" }
                            }
                        }
                        dt { "Policy / version" }
                        dd {
                            if let Some(policy) = policy {
                                "epoch {policy.policy_epoch} · last release seq {policy.last_release_seq} · target v{policy.current_version}"
                            } else if let Some(manifest) = manifest {
                                "epoch {manifest.policy_epoch} (manifest) · release seq {manifest.release_seq} · v{manifest.target_version}"
                            } else {
                                span { class: "muted", "Unavailable" }
                            }
                        }
                        dt { "Freeze state" }
                        dd {
                            if let Some(policy) = policy {
                                if policy.frozen {
                                    span { class: "badge badge-sm tone-danger", "Frozen" }
                                } else {
                                    span { class: "badge badge-sm tone-success", "Active" }
                                }
                            } else {
                                span { class: "muted", "Policy snapshot not loaded" }
                            }
                        }
                    }
                }

                section { class: "panel",
                    h2 { "Executable WASM commitments" }
                    dl { class: "kv-grid",
                        dt { "Policy snapshot executable" }
                        dd {
                            if let Some(policy) = policy {
                                HashCode { hex_value: hex::encode(policy.current_wasm_hash) }
                            } else {
                                span { class: "muted", "No policy-public.json loaded" }
                            }
                        }
                        dt { "Manifest expected prior WASM" }
                        dd {
                            if let Some(manifest) = manifest {
                                HashCode { hex_value: hex::encode(manifest.expected_prev_wasm_hash) }
                            } else {
                                span { class: "muted", "No manifest loaded" }
                            }
                        }
                        dt { "Manifest candidate WASM" }
                        dd {
                            if let Some(manifest) = manifest {
                                HashCode { hex_value: hex::encode(manifest.new_wasm_hash) }
                            } else {
                                span { class: "muted", "No manifest loaded" }
                            }
                        }
                        dt { "Receipt-recorded observed WASM" }
                        dd {
                            if let Some(observed) = receipt.and_then(|receipt| receipt.observed_wasm_hash) {
                                HashCode { hex_value: hex::encode(observed) }
                            } else {
                                span { class: "muted", "Not recorded in loaded evidence" }
                            }
                        }
                        dt { "Comparison baseline / candidate" }
                        dd {
                            if let Some(diff) = diff {
                                div { class: "digest-stack",
                                    span { class: "muted", "{diff.baseline_label}" }
                                    HashCode { hex_value: hex::encode(diff.baseline_wasm_hash) }
                                    span { class: "muted", "{diff.candidate_label}" }
                                    HashCode { hex_value: hex::encode(diff.candidate_wasm_hash) }
                                }
                            } else {
                                span { class: "muted", "No report.json loaded" }
                            }
                        }
                    }
                }
            }

            section { class: "panel",
                div { class: "panel-header",
                    h2 { "Contract function surface (static WASM interface)" }
                    if let Some(report) = interface {
                        span { class: "badge badge-sm tone-neutral", "{report.compatibility:?}" }
                    }
                }
                if let Some(report) = interface {
                    dl { class: "kv-grid compact",
                        dt { "Compatibility" }
                        dd {
                            match report.compatibility {
                                InterfaceCompatibility::Compatible => {
                                    "COMPATIBLE — baseline exports and spec signatures preserved".to_owned()
                                }
                                InterfaceCompatibility::Incompatible => {
                                    "INCOMPATIBLE — removed or changed baseline interface elements".to_owned()
                                }
                                InterfaceCompatibility::Unverified => {
                                    "UNVERIFIED — review required before relying on compatibility".to_owned()
                                }
                                _ => "UNKNOWN".to_owned(),
                            }
                        }
                        dt { "WASM size" }
                        dd {
                            {format!(
                                "baseline {} bytes · candidate {} bytes · delta {:+} bytes",
                                report.baseline_size_bytes,
                                report.candidate_size_bytes,
                                report.size_delta_bytes
                            )}
                        }
                        dt { "Protocol version" }
                        dd {
                            match (report.baseline_protocol_version, report.candidate_protocol_version) {
                                (Some(a), Some(b)) => format!("baseline {a} · candidate {b}"),
                                (Some(a), None) => format!("baseline {a} · candidate unavailable"),
                                (None, Some(b)) => format!("baseline unavailable · candidate {b}"),
                                (None, None) => "Unavailable in both binaries".to_owned(),
                            }
                        }
                    }
                    p { class: "muted",
                        "interface-report.json records differences only. Unchanged exported functions are not enumerated in the report and are not inferred here."
                    }
                    div { class: "change-grid",
                        div { class: "change-group",
                            h3 { "Spec functions added" }
                            if report.added_spec_functions.is_empty() {
                                span { class: "muted", "None reported" }
                            } else {
                                ul { class: "symbol-list",
                                    for item in &report.added_spec_functions {
                                        li { code { "{item}" } }
                                    }
                                }
                            }
                        }
                        div { class: "change-group",
                            h3 { "Spec functions changed" }
                            if report.changed_spec_functions.is_empty() {
                                span { class: "muted", "None reported" }
                            } else {
                                ul { class: "symbol-list",
                                    for item in &report.changed_spec_functions {
                                        li { code { "{item}" } }
                                    }
                                }
                            }
                        }
                        div { class: "change-group",
                            h3 { "Spec functions removed" }
                            if report.removed_spec_functions.is_empty() {
                                span { class: "muted", "None reported" }
                            } else {
                                ul { class: "symbol-list",
                                    for item in &report.removed_spec_functions {
                                        li { code { "{item}" } }
                                    }
                                }
                            }
                        }
                        div { class: "change-group",
                            h3 { "Exports added / changed / removed" }
                            if report.added_exports.is_empty()
                                && report.changed_exports.is_empty()
                                && report.removed_exports.is_empty()
                            {
                                span { class: "muted", "No export differences reported" }
                            } else {
                                ul { class: "symbol-list",
                                    for item in &report.added_exports {
                                        li { span { class: "badge badge-sm tone-success", "Added" } " " code { "{item}" } }
                                    }
                                    for item in &report.changed_exports {
                                        li { span { class: "badge badge-sm tone-warn", "Changed" } " " code { "{item}" } }
                                    }
                                    for item in &report.removed_exports {
                                        li { span { class: "badge badge-sm tone-danger", "Removed" } " " code { "{item}" } }
                                    }
                                }
                            }
                        }
                        div { class: "change-group",
                            h3 { "Imports added / removed" }
                            if report.added_imports.is_empty() && report.removed_imports.is_empty() {
                                span { class: "muted", "No import differences reported" }
                            } else {
                                ul { class: "symbol-list",
                                    for import in &report.added_imports {
                                        li { span { class: "badge badge-sm tone-success", "Added" } " " code { "{import.module}::{import.name}" } }
                                    }
                                    for import in &report.removed_imports {
                                        li { span { class: "badge badge-sm tone-danger", "Removed" } " " code { "{import.module}::{import.name}" } }
                                    }
                                }
                            }
                        }
                        div { class: "change-group",
                            h3 { "Import type or spec review flags" }
                            if report.changed_import_types.is_empty()
                                && report.unverified_import_types.is_empty()
                                && report.unverified_spec_types.is_empty()
                            {
                                span { class: "muted", "None reported" }
                            } else {
                                ul { class: "symbol-list",
                                    for change in &report.changed_import_types {
                                        li { span { class: "badge badge-sm tone-warn", "Type change" } " " code { "{change.import.module}::{change.import.name}" } }
                                    }
                                    for import in &report.unverified_import_types {
                                        li { span { class: "badge badge-sm tone-neutral", "Unverified import" } " " code { "{import.module}::{import.name}" } }
                                    }
                                    for item in &report.unverified_spec_types {
                                        li { span { class: "badge badge-sm tone-neutral", "Unverified spec type" } " " code { "{item}" } }
                                    }
                                }
                            }
                        }
                    }
                } else {
                    p { class: "muted",
                        "No matching interface-report.json is loaded. Generate one with chivyxgurad interface to inspect static export and spec-signature differences."
                    }
                    div { class: "command-hint",
                        span { class: "hint-label", "CLI source command:" }
                        code { "chivyxgurad interface --from baseline.wasm --to candidate.wasm --out interface-report.json" }
                    }
                }
            }

            div { class: "panel-stack",
                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Release history in loaded evidence" }
                        span { class: "mono-pill", "{workspace.release_history.len()} record(s)" }
                    }
                    if workspace.release_history.is_empty() {
                        p { class: "muted",
                            "No releases, receipts, or scoped indexed events are loaded for this contract."
                        }
                    } else {
                        div { class: "table-scroll", tabindex: "0",
                            table { class: "data-table table-fit",
                                thead {
                                    tr {
                                        th { "Source" }
                                        th { "Seq" }
                                        th { "Version" }
                                        th { "Status" }
                                        th { "Transaction" }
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
                                                if let Some(version) = entry.target_version {
                                                    "v{version}"
                                                } else {
                                                    span { class: "muted", "—" }
                                                }
                                            }
                                            td { StatusBadge { status: entry.status } }
                                            td {
                                                if let Some(tx_hash) = &entry.tx_hash {
                                                    if let Some(url) = testnet_tx_url(&network, tx_hash) {
                                                        a {
                                                            href: "{url}",
                                                            target: "_blank",
                                                            rel: "noopener noreferrer",
                                                            HashCode { hex_value: tx_hash.clone() }
                                                        }
                                                    } else {
                                                        HashCode { hex_value: tx_hash.clone() }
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

                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Observed contract events" }
                        span { class: "mono-pill", "{scoped_events.len()} event(s)" }
                    }
                    if scoped_events.is_empty() {
                        p { class: "muted",
                            "No indexed event page matches this contract and network. Load an event page produced by chivyxgurad index-events."
                        }
                    } else {
                        div { class: "table-scroll", tabindex: "0",
                            table { class: "data-table table-fit",
                                thead {
                                    tr {
                                        th { "Ledger" }
                                        th { "Event ID" }
                                        th { "Transaction hash" }
                                    }
                                }
                                tbody {
                                    for (event_network, ledger, event_id, tx_hash) in &scoped_events {
                                        tr {
                                            td { "{ledger}" }
                                            td { code { "{event_id}" } }
                                            td {
                                                if let Some(url) = testnet_tx_url(event_network, tx_hash) {
                                                    a {
                                                        href: "{url}",
                                                        target: "_blank",
                                                        rel: "noopener noreferrer",
                                                        HashCode { hex_value: tx_hash.clone() }
                                                    }
                                                } else {
                                                    HashCode { hex_value: tx_hash.clone() }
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

            if let Some(info) = build_info {
                section { class: "panel",
                    h2 { "Candidate build provenance" }
                    dl { class: "kv-grid",
                        dt { "Git commit" }
                        dd { HashCode { hex_value: info.git_commit.clone() } }
                        dt { "Toolchain" }
                        dd {
                            "{info.rustc_version}"
                            if let Some(stellar) = &info.stellar_cli_version {
                                " · {stellar}"
                            }
                        }
                        dt { "Target / profile" }
                        dd { code { "{info.target_triple}" } " · " code { "{info.profile}" } }
                        dt { "Artifact SHA-256" }
                        dd { HashCode { hex_value: hex::encode(info.artifact_sha256) } }
                        dt { "Cargo.lock SHA-256" }
                        dd { HashCode { hex_value: hex::encode(info.cargo_lock_digest) } }
                    }
                }
            }
        }
    }
}
