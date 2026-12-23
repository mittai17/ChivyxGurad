//! Policy and authorization screen: pinned policy, key roles, reviewer threshold, and anti-replay bounds.

use chivyxgurad_protocol::OperationKind;
use chivyxgurad_verifier::CheckStatus;
use dioxus::prelude::*;

use crate::components::{CheckBadge, EmptyPanel, HashCode, ScreenHeader, hex_bytes_preview};
use crate::model::{LoadedWorkspace, Screen, format_role};

/// Renders the Policy and Authorization screen.
#[component]
pub(crate) fn PolicyScreen(workspace: LoadedWorkspace) -> Element {
    let status = workspace.overall_status();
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
                rsx! {
                    section { class: "panel",
                        div { class: "panel-header",
                            h2 { "Pinned gate & target policy (policy-public.json)" }
                            if key_id_validation.is_ok() {
                                span { class: "badge badge-sm tone-success", "KeyIds valid" }
                            } else {
                                span { class: "badge badge-sm tone-danger", "KeyId mismatch" }
                            }
                        }
                        if let Err(err) = key_id_validation {
                            p { role: "alert", "{err}" }
                        }
                        dl { class: "kv-grid",
                            dt { "Network" }
                            dd { "{workspace.network_label()}" }
                            dt { "Network ID" }
                            dd { HashCode { hex_value: hex::encode(p.network_id) } }
                            dt { "Gate contract" }
                            dd {
                                if let Some(s) = &p.gate_contract_strkey {
                                    HashCode { hex_value: s.clone() }
                                } else {
                                    HashCode { hex_value: hex::encode(p.gate_contract_id) }
                                }
                            }
                            dt { "Target contract" }
                            dd {
                                if let Some(s) = &p.target_contract_strkey {
                                    HashCode { hex_value: s.clone() }
                                } else {
                                    HashCode { hex_value: hex::encode(p.target_contract_id) }
                                }
                            }
                            dt { "Policy epoch" }
                            dd { "{p.policy_epoch}" }
                            dt { "Last release seq" }
                            dd { "{p.last_release_seq}" }
                            dt { "Active version" }
                            dd { "v{p.current_version}" }
                            dt { "Current WASM hash" }
                            dd { HashCode { hex_value: hex::encode(p.current_wasm_hash) } }
                            dt { "Freeze state" }
                            dd { if p.frozen { "Frozen (upgrades blocked until unfreeze)" } else { "Active (not frozen)" } }
                        }
                    }

                    section { class: "panel",
                        h2 { "Hybrid signer policy & independent reviewers" }
                        dl { class: "kv-grid",
                            dt { "Classical signer role" }
                            dd { "{format_role(p.classical_role)}" }
                            dt { "Classical Ed25519 KeyId" }
                            dd { HashCode { hex_value: hex::encode(p.classical_key_id) } }
                            dt { "Classical Ed25519 pubkey" }
                            dd { HashCode { hex_value: hex::encode(p.classical_pubkey) } }
                            dt { "PQ signer role" }
                            dd { "{format_role(p.pq_role)}" }
                            dt { "PQ ML-DSA-65 KeyId" }
                            dd { HashCode { hex_value: hex::encode(p.pq_key_id) } }
                            dt { "PQ ML-DSA-65 pubkey" }
                            dd { code { "{hex_bytes_preview(&p.pq_pubkey)}" } }
                            dt { "Reviewer threshold" }
                            dd { "{p.reviewer_threshold} of {p.reviewer_pubkeys.len()} configured reviewer keys" }
                        }
                        if !p.reviewer_pubkeys.is_empty() {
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
                                                    td { "#{idx}" }
                                                    td { HashCode { hex_value: hex::encode(pk) } }
                                                    td {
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
        } else {
            EmptyPanel {
                title: "No policy-public.json loaded".to_owned(),
                reason: "Load a release packet or a policy-public.json file to inspect pinned classical/PQ keys, roles, policy epoch, and independent reviewer configuration.".to_owned(),
                command_hint: "chivyxgurad-cli --network testnet --target <C...> --source <ALIAS> init --out policy-public.json".to_owned(),
            }
        }

        if let Some(auth_data) = auth
            && let Some(repl) = &auth_data.replacement_keys
        {
            section { class: "panel",
                h2 { "Key rotation replacement public keys" }
                dl { class: "kv-grid",
                    dt { "New classical role" } dd { "{format_role(repl.classical_role)}" }
                    dt { "New Ed25519 pubkey" } dd { HashCode { hex_value: hex::encode(repl.classical_pubkey) } }
                    dt { "New PQ role" } dd { "{format_role(repl.pq_role)}" }
                    dt { "New ML-DSA-65 pubkey" } dd { code { "{hex_bytes_preview(&repl.pq_pubkey)}" } }
                }
            }
        }

        if let Some(ver) = &workspace.verification {
            section { class: "panel",
                div { class: "panel-header",
                    h2 { "Anti-replay & policy binding checks" }
                    CheckBadge { status: ver.policy_binding.status }
                }
                p { "{ver.policy_binding.detail}" }
                if let (Some(p), Some(m)) = (policy, manifest) {
                    ul { class: "check-list",
                        li { class: "check-row",
                            span { "Network & contract ID binding" }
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
                            span { "Monotonic policy epoch ({m.policy_epoch} == {p.policy_epoch})" }
                            CheckBadge {
                                status: if m.policy_epoch == p.policy_epoch && p.policy_epoch > 0 {
                                    CheckStatus::Pass
                                } else {
                                    CheckStatus::Fail
                                }
                            }
                        }
                        li { class: "check-row",
                            span { "Release sequence (manifest #{m.release_seq} vs policy last #{p.last_release_seq})" }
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
                            span { "Expiry ledger bound (expires at {m.expires_at_ledger})" }
                            span { class: "badge badge-sm tone-neutral", "Checked on-chain" }
                        }
                    }
                }
            }
        }
    }
}
