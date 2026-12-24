//! Policy and authorization screen: pinned policy, key roles, reviewer threshold, and anti-replay bounds.

use chivyxgurad_protocol::OperationKind;
use chivyxgurad_verifier::CheckStatus;
use dioxus::prelude::*;

use crate::components::{
    CheckBadge, EmptyPanel, ExplorerIdentifier, ExplorerTarget, HashCode, HashDisplay,
    NoticeBanner, ScreenHeader, hex_bytes_preview,
};
use crate::model::{LoadedWorkspace, Screen, StatusTone, format_role};

/// Renders the Policy and Authorization screen.
#[component]
pub(crate) fn PolicyScreen(workspace: LoadedWorkspace) -> Element {
    let status = workspace.overall_status();
    let network = workspace.network_label();
    let policy = workspace.active_policy();
    let auth = workspace.active_policy_authorization();
    let manifest = workspace
        .verification
        .as_ref()
        .and_then(|v| v.manifest.as_ref());

    rsx! {
        ScreenHeader { screen: Screen::Policy, status }

        if let Some(p) = policy {
            {
                let key_id_validation = p.validate_key_ids();
                let attached_reviewers = auth.map_or(0, |a| a.reviewers.len());
                rsx! {
                    div { class: "metric-strip",
                        div { class: "metric-tile accent-lav",
                            span { class: "metric-label", "Policy epoch" }
                            div { class: "metric-value-row",
                                span { class: "metric-value", "{p.policy_epoch}" }
                                if p.frozen {
                                    span { class: "badge badge-sm tone-danger", "Frozen in snapshot" }
                                } else {
                                    span { class: "badge badge-sm tone-neutral", "Not frozen in snapshot" }
                                }
                            }
                            span { class: "metric-sub", "Monotonic replay epoch" }
                        }
                        div { class: "metric-tile accent-cyan",
                            span { class: "metric-label", "Release sequence" }
                            div { class: "metric-value-row",
                                span { class: "metric-value", "#{p.last_release_seq}" }
                                span { class: "badge badge-sm tone-neutral", "v{p.current_version}" }
                            }
                            span { class: "metric-sub", "Last sequence in stored policy snapshot" }
                        }
                        div { class: "metric-tile",
                            span { class: "metric-label", "KeyId validation" }
                            div { class: "metric-value-row",
                                if key_id_validation.is_ok() {
                                    span { class: "metric-value", "Valid" }
                                    span { class: "badge badge-sm tone-success", "Match" }
                                } else {
                                    span { class: "metric-value", "Mismatch" }
                                    span { class: "badge badge-sm tone-danger", "Invalid" }
                                }
                            }
                            span { class: "metric-sub", "Ed25519 & ML-DSA-65 KeyId digests" }
                        }
                        div { class: "metric-tile",
                            span { class: "metric-label", "Reviewer threshold" }
                            div { class: "metric-value-row",
                                span { class: "metric-value", "{p.reviewer_threshold} / {p.reviewer_pubkeys.len()}" }
                                if auth.is_some() {
                                    span { class: "badge badge-sm tone-accent", "{attached_reviewers} attached" }
                                }
                            }
                            span { class: "metric-sub", "Independent reviewer Ed25519 keys" }
                        }
                    }

                    if let Err(err) = &key_id_validation {
                        NoticeBanner {
                            tone: StatusTone::Danger,
                            title: "KeyId validation failed".to_owned(),
                            body: err.to_string(),
                        }
                    }

                    div { class: "grid-2",
                        section { class: "panel",
                            div { class: "panel-header",
                                h2 { "Pinned gate & target policy (policy-public.json)" }
                                if key_id_validation.is_ok() {
                                    span { class: "badge badge-sm tone-success", "KeyIds valid" }
                                } else {
                                    span { class: "badge badge-sm tone-danger", "KeyId mismatch" }
                                }
                            }
                            dl { class: "kv-grid kv-dense",
                                dt { "Network" }
                                dd { "{network}" }
                                dt { "Network ID" }
                                dd { HashCode { hex_value: hex::encode(p.network_id), display: Some(HashDisplay::Compact) } }
                                dt { "Gate contract" }
                                dd {
                                    if let Some(s) = &p.gate_contract_strkey {
                                        ExplorerIdentifier {
                                            network: network.clone(),
                                            value: s.clone(),
                                            target: ExplorerTarget::Contract,
                                            display: Some(HashDisplay::Full),
                                        }
                                    } else {
                                        HashCode { hex_value: hex::encode(p.gate_contract_id), display: Some(HashDisplay::Full) }
                                    }
                                }
                                dt { "Target contract" }
                                dd {
                                    if let Some(s) = &p.target_contract_strkey {
                                        ExplorerIdentifier {
                                            network,
                                            value: s.clone(),
                                            target: ExplorerTarget::Contract,
                                            display: Some(HashDisplay::Full),
                                        }
                                    } else {
                                        HashCode { hex_value: hex::encode(p.target_contract_id), display: Some(HashDisplay::Full) }
                                    }
                                }
                                dt { "Policy epoch" }
                                dd { "{p.policy_epoch}" }
                                dt { "Last release seq" }
                                dd { "#{p.last_release_seq}" }
                                dt { "Snapshot version" }
                                dd { "v{p.current_version}" }
                                dt { "Snapshot WASM hash" }
                                dd { HashCode { hex_value: hex::encode(p.current_wasm_hash), display: Some(HashDisplay::Full) } }
                                dt { "Snapshot freeze state" }
                                dd {
                                    if p.frozen {
                                        span { class: "badge badge-sm tone-danger", "Frozen in snapshot" }
                                    } else {
                                        span { class: "badge badge-sm tone-neutral", "Not frozen in snapshot" }
                                    }
                                }
                            }
                        }

                        if let Some(ver) = &workspace.verification {
                            section { class: "panel",
                                div { class: "panel-header",
                                    h2 { "Anti-replay & policy binding checks" }
                                    CheckBadge { status: ver.policy_binding.status }
                                }
                                p { class: "muted", "{ver.policy_binding.detail}" }
                                if let Some(m) = manifest {
                                    ul { class: "check-list",
                                        li { class: "check-row",
                                            span { class: "check-name", "Network & contract ID binding" }
                                            CheckBadge {
                                                status: if m.network_id == p.network_id
                                                    && m.gate_contract_id == p.gate_contract_id
                                                    && m.target_contract_id == p.target_contract_id
                                                {
                                                    CheckStatus::Pass
                                                } else {
                                                    CheckStatus::Fail
                                                }
                                            }
                                        }
                                        li { class: "check-row",
                                            span { class: "check-name", "Monotonic policy epoch ({m.policy_epoch} == {p.policy_epoch})" }
                                            CheckBadge {
                                                status: if m.policy_epoch == p.policy_epoch && p.policy_epoch > 0 {
                                                    CheckStatus::Pass
                                                } else {
                                                    CheckStatus::Fail
                                                }
                                            }
                                        }
                                        li { class: "check-row",
                                            span { class: "check-name", "Release sequence (manifest #{m.release_seq} vs policy last #{p.last_release_seq})" }
                                            CheckBadge {
                                                status: if p.last_release_seq.checked_add(1) == Some(m.release_seq)
                                                    || (m.operation == OperationKind::ContractUpgrade && p.last_release_seq == m.release_seq)
                                                {
                                                    CheckStatus::Pass
                                                } else {
                                                    CheckStatus::Fail
                                                }
                                            }
                                        }
                                        li { class: "check-row",
                                            span { class: "check-name", "Expiry ledger bound (expires at {m.expires_at_ledger})" }
                                            span { class: "badge badge-sm tone-neutral", "Enforced on-chain" }
                                        }
                                    }
                                }
                            }
                        } else {
                            section { class: "panel",
                                div { class: "panel-header",
                                    h2 { "Anti-replay & policy binding checks" }
                                    span { class: "badge badge-sm tone-neutral", "No packet manifest" }
                                }
                                p { class: "muted",
                                    "Loaded policy-public.json standalone. Load a full release packet directory with manifest.bin to verify epoch, sequence, and contract bindings."
                                }
                            }
                        }
                    }

                    section { class: "panel",
                        div { class: "panel-header",
                            div { class: "panel-title-cluster",
                                h2 { "Hybrid signer policy & independent reviewers" }
                                span { class: "panel-meta", "Mandatory AND-policy across independent roles" }
                            }
                            span { class: "mono-pill", "{p.reviewer_threshold} of {p.reviewer_pubkeys.len()} reviewers" }
                        }
                        div { class: "split-cards",
                            div { class: "key-card key-card-lav",
                                div { class: "key-card-head",
                                    span { class: "key-card-title",
                                        span { class: "trust-dot trust-dot-lav", "aria-hidden": "true" }
                                        "Classical Ed25519"
                                    }
                                    span { class: "badge badge-sm tone-neutral", "{format_role(p.classical_role)}" }
                                }
                                dl { class: "kv-grid kv-dense",
                                    dt { "KeyId" }
                                    dd { HashCode { hex_value: hex::encode(p.classical_key_id), display: Some(HashDisplay::Full) } }
                                    dt { "Public key" }
                                    dd { HashCode { hex_value: hex::encode(p.classical_pubkey), display: Some(HashDisplay::Full) } }
                                }
                            }
                            div { class: "key-card key-card-cyan",
                                div { class: "key-card-head",
                                    span { class: "key-card-title",
                                        span { class: "trust-dot trust-dot-cyan", "aria-hidden": "true" }
                                        "Post-quantum ML-DSA-65"
                                    }
                                    span { class: "badge badge-sm tone-neutral", "{format_role(p.pq_role)}" }
                                }
                                dl { class: "kv-grid kv-dense",
                                    dt { "KeyId" }
                                    dd { HashCode { hex_value: hex::encode(p.pq_key_id), display: Some(HashDisplay::Full) } }
                                    dt { "Public key" }
                                    dd { code { "{hex_bytes_preview(&p.pq_pubkey)}" } }
                                }
                            }
                        }

                        if !p.reviewer_pubkeys.is_empty() {
                            div { class: "table-scroll", tabindex: "0",
                                table { class: "data-table",
                                    thead {
                                        tr {
                                            th { "Index" }
                                            th { "Ed25519 public key" }
                                            th { "Packet attestation" }
                                        }
                                    }
                                    tbody {
                                        for (idx, pk) in p.reviewer_pubkeys.iter().enumerate() {
                                            {
                                                let attestation = auth.and_then(|a| {
                                                    a.reviewers.iter().find(|r| usize::try_from(r.reviewer_index).ok() == Some(idx))
                                                });
                                                rsx! {
                                                    tr {
                                                        td { class: "nowrap", "#{idx}" }
                                                        td { HashCode { hex_value: hex::encode(pk), display: Some(HashDisplay::Full) } }
                                                        td { class: "nowrap",
                                                            if let Some(att) = attestation {
                                                                {
                                                                    let sig_prefix: String = att.signature_hex.chars().take(12).collect();
                                                                    rsx! {
                                                                        span { class: "badge badge-sm tone-accent", "Attached ({sig_prefix}..)" }
                                                                    }
                                                                }
                                                            } else {
                                                                span { class: "muted", "Not attached" }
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
        } else {
            EmptyPanel {
                title: "No policy-public.json loaded".to_owned(),
                reason: "Load a release packet or a policy-public.json file to inspect pinned classical/PQ keys, roles, policy epoch, and independent reviewer configuration.".to_owned(),
                command_hint: "chivyxgurad --network testnet --target <C...> --source <ALIAS> init --out policy-public.json".to_owned(),
            }
        }

        if let Some(auth_data) = auth
            && let Some(repl) = &auth_data.replacement_keys
        {
            section { class: "panel",
                div { class: "panel-header",
                    h2 { "Key rotation replacement public keys" }
                    span { class: "badge badge-sm tone-accent", "Pending rotation" }
                }
                dl { class: "kv-grid kv-dense",
                    dt { "New classical role" } dd { "{format_role(repl.classical_role)}" }
                    dt { "New Ed25519 pubkey" } dd { HashCode { hex_value: hex::encode(repl.classical_pubkey), display: Some(HashDisplay::Full) } }
                    dt { "New PQ role" } dd { "{format_role(repl.pq_role)}" }
                    dt { "New ML-DSA-65 pubkey" } dd { code { "{hex_bytes_preview(&repl.pq_pubkey)}" } }
                }
            }
        }
    }
}
