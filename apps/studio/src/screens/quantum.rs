//! Quantum security center: hybrid Ed25519 + ML-DSA-65 posture, inventory, and host metering.

use dioxus::prelude::*;

use crate::components::{
    CheckBadge, HashCode, NoticeBanner, ReadinessBadge, ScreenHeader, hex_bytes_preview,
};
use crate::model::{LoadedWorkspace, Screen, StatusTone, format_role};

/// Renders the Quantum Security Center screen.
#[component]
pub(crate) fn QuantumScreen(workspace: LoadedWorkspace) -> Element {
    let status = workspace.overall_status();
    let inventory = workspace.algorithm_inventory();
    let policy = workspace.active_policy();
    let manifest = workspace
        .verification
        .as_ref()
        .and_then(|v| v.manifest.as_ref());

    rsx! {
        ScreenHeader { screen: Screen::Quantum, status }

        NoticeBanner {
            tone: StatusTone::Neutral,
            title: "Explicit boundary of post-quantum protection".to_owned(),
            body: "ChivyxGurad enforces hybrid Ed25519 AND FIPS 204 ML-DSA-65 authorization over the 340-byte contract release manifest. Stellar transaction envelope signers and classic G-account authorization remain separate from contract release gate policy.".to_owned(),
        }

        section { class: "panel",
            h2 { "Cryptographic readiness inventory" }
            p { class: "muted",
                "Readiness states mirror chivyxgurad-cli inventory (verified, configured, supported, not supported, unknown)."
            }
            table { class: "data-table",
                thead {
                    tr {
                        th { "Scope" }
                        th { "Algorithm" }
                        th { "Key / Sig size" }
                        th { "Readiness" }
                        th { "Boundary note" }
                    }
                }
                tbody {
                    for row in inventory {
                        tr {
                            td { "{row.scope}" }
                            td { strong { "{row.algorithm}" } }
                            td {
                                if let (Some(pk), Some(sig)) = (row.pubkey_bytes, row.sig_bytes) {
                                    "{pk} B pk / {sig} B sig"
                                } else {
                                    span { class: "muted", "External to packet" }
                                }
                            }
                            td { ReadinessBadge { level: row.readiness } }
                            td { "{row.note}" }
                        }
                    }
                }
            }
        }

        section { class: "panel",
            h2 { "Active hybrid signer bindings" }
            if policy.is_none() && manifest.is_none() {
                p { class: "muted",
                    "No policy-public.json or manifest.bin loaded. Load a release packet to inspect pinned Ed25519 and ML-DSA-65 KeyIds and signature status."
                }
            } else {
                dl { class: "kv-grid",
                    dt { "Classical Ed25519 KeyId" }
                    dd {
                        if let Some(p) = policy {
                            HashCode { hex_value: hex::encode(p.classical_key_id) }
                            span { class: "muted", " ({format_role(p.classical_role)})" }
                        } else if let Some(m) = manifest {
                            HashCode { hex_value: hex::encode(m.classical_key_id) }
                            span { class: "muted", " ({format_role(m.classical_role)})" }
                        }
                    }
                    if let Some(p) = policy {
                        dt { "Ed25519 public key" }
                        dd { HashCode { hex_value: hex::encode(p.classical_pubkey) } }
                    }
                    dt { "PQ ML-DSA-65 KeyId" }
                    dd {
                        if let Some(p) = policy {
                            HashCode { hex_value: hex::encode(p.pq_key_id) }
                            span { class: "muted", " ({format_role(p.pq_role)})" }
                        } else if let Some(m) = manifest {
                            HashCode { hex_value: hex::encode(m.pq_key_id) }
                            span { class: "muted", " ({format_role(m.pq_role)})" }
                        }
                    }
                    if let Some(p) = policy {
                        dt { "ML-DSA-65 public key" }
                        dd { code { "{hex_bytes_preview(&p.pq_pubkey)}" } }
                    }
                    if let Some(ver) = &workspace.verification {
                        dt { "Classical verification" }
                        dd {
                            CheckBadge { status: ver.classical_signature.status }
                            " "
                            span { class: "muted", "{ver.classical_signature.detail}" }
                        }
                        dt { "ML-DSA-65 verification" }
                        dd {
                            CheckBadge { status: ver.pq_signature.status }
                            " "
                            span { class: "muted", "{ver.pq_signature.detail}" }
                        }
                    }
                }
            }
        }

        section { class: "panel",
            h2 { "Soroban native ML-DSA host metering" }
            if let Some(res) = &workspace.resource_report {
                p { class: "muted",
                    "{res.scope} · SDK {res.sdk} · {res.message_bytes}-byte manifest, {res.context_bytes}-byte context ({res.os}/{res.architecture})."
                }
                table { class: "data-table",
                    thead {
                        tr {
                            th { "Algorithm" }
                            th { "Protocol" }
                            th { "Public key" }
                            th { "Signature" }
                            th { "CPU instructions" }
                            th { "Memory bytes" }
                        }
                    }
                    tbody {
                        for m in &res.measurements {
                            tr {
                                td { strong { "{m.algorithm}" } }
                                td { "v{m.protocol}" }
                                td { "{m.public_key_bytes} B" }
                                td { "{m.signature_bytes} B" }
                                td { "{m.cpu_instructions}" }
                                td { "{m.memory_bytes}" }
                            }
                        }
                    }
                }
                p { class: "muted", "Excludes: {res.excludes.join(\", \")}." }
            } else {
                p { class: "muted",
                    "No mldsa-resources.json loaded. Generate measured host metering from the local Soroban test host with:"
                }
                div { class: "command-hint",
                    code { "cargo run --locked -p chivyxgurad-runner --example mldsa_resources > mldsa-resources.json" }
                }
            }
        }
    }
}
