//! Quantum security center: hybrid Ed25519 + ML-DSA-65 posture, inventory, and host metering.

use chivyxgurad_verifier::CheckStatus;
use dioxus::prelude::*;

use crate::components::{
    CheckBadge, HashCode, HashDisplay, NoticeBanner, ReadinessBadge, ScreenHeader,
    hex_bytes_preview,
};
use crate::model::{LoadedWorkspace, Screen, StatusTone, format_role};
use crate::trust_viz::HybridTrustVisualization;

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
    let verification = workspace.verification.as_ref();

    let classical_status = verification.map(|v| v.classical_signature.status);
    let pq_status = verification.map(|v| v.pq_signature.status);
    let binding_status = verification.map(|v| v.policy_binding.status);

    let max_cpu = workspace
        .resource_report
        .as_ref()
        .and_then(|r| r.measurements.iter().map(|m| m.cpu_instructions).max())
        .unwrap_or(1)
        .max(1);
    let max_mem = workspace
        .resource_report
        .as_ref()
        .and_then(|r| r.measurements.iter().map(|m| m.memory_bytes).max())
        .unwrap_or(1)
        .max(1);

    rsx! {
        ScreenHeader { screen: Screen::Quantum, status }

        NoticeBanner {
            tone: StatusTone::Neutral,
            title: "Explicit boundary of post-quantum protection".to_owned(),
            body: "ChivyxGurad enforces hybrid Ed25519 AND FIPS 204 ML-DSA-65 authorization over the 340-byte contract release manifest. Stellar transaction envelope signers and classic G-account authorization remain separate from contract release gate policy.".to_owned(),
        }

        div { class: "bento-hero-grid",
            section { class: "panel",
                div { class: "panel-header",
                    div { class: "panel-title-cluster",
                        h2 { "Recorded hybrid signer bindings" }
                        span { class: "panel-meta", "Ed25519 + FIPS 204 ML-DSA-65" }
                    }
                    if let (Some(CheckStatus::Pass), Some(CheckStatus::Pass), Some(CheckStatus::Pass)) = (classical_status, pq_status, binding_status) {
                        span { class: "badge badge-sm tone-success", "Binding passed offline" }
                    }
                }
                if policy.is_none() && manifest.is_none() {
                    p { class: "muted",
                        "No policy-public.json or manifest.bin loaded. Load a release packet to inspect pinned Ed25519 and ML-DSA-65 KeyIds and signature status."
                    }
                } else {
                    div { class: "split-cards",
                        div { class: "key-card key-card-lav",
                            div { class: "key-card-head",
                                span { class: "key-card-title",
                                    span { class: "trust-dot trust-dot-lav", "aria-hidden": "true" }
                                    "Ed25519 (Classical)"
                                }
                                CheckBadge { status: classical_status.unwrap_or(CheckStatus::NotChecked) }
                            }
                            dl { class: "kv-grid kv-dense",
                                dt { "Role" }
                                dd {
                                    if let Some(p) = policy {
                                        "{format_role(p.classical_role)}"
                                    } else if let Some(m) = manifest {
                                        "{format_role(m.classical_role)}"
                                    }
                                }
                                dt { "KeyId" }
                                dd {
                                    if let Some(p) = policy {
                                        HashCode { hex_value: hex::encode(p.classical_key_id), display: Some(HashDisplay::Compact) }
                                    } else if let Some(m) = manifest {
                                        HashCode { hex_value: hex::encode(m.classical_key_id), display: Some(HashDisplay::Compact) }
                                    }
                                }
                                if let Some(p) = policy {
                                    dt { "Public key" }
                                    dd { HashCode { hex_value: hex::encode(p.classical_pubkey), display: Some(HashDisplay::Compact) } }
                                }
                            }
                            if let Some(ver) = verification {
                                p { class: "muted", "{ver.classical_signature.detail}" }
                            }
                        }

                        div { class: "key-card key-card-cyan",
                            div { class: "key-card-head",
                                span { class: "key-card-title",
                                    span { class: "trust-dot trust-dot-cyan", "aria-hidden": "true" }
                                    "ML-DSA-65 (FIPS 204)"
                                }
                                CheckBadge { status: pq_status.unwrap_or(CheckStatus::NotChecked) }
                            }
                            dl { class: "kv-grid kv-dense",
                                dt { "Role" }
                                dd {
                                    if let Some(p) = policy {
                                        "{format_role(p.pq_role)}"
                                    } else if let Some(m) = manifest {
                                        "{format_role(m.pq_role)}"
                                    }
                                }
                                dt { "KeyId" }
                                dd {
                                    if let Some(p) = policy {
                                        HashCode { hex_value: hex::encode(p.pq_key_id), display: Some(HashDisplay::Compact) }
                                    } else if let Some(m) = manifest {
                                        HashCode { hex_value: hex::encode(m.pq_key_id), display: Some(HashDisplay::Compact) }
                                    }
                                }
                                if let Some(p) = policy {
                                    dt { "Public key" }
                                    dd { code { "{hex_bytes_preview(&p.pq_pubkey)}" } }
                                }
                            }
                            if let Some(ver) = verification {
                                p { class: "muted", "{ver.pq_signature.detail}" }
                            }
                        }
                    }
                }
            }

            section { class: "panel",
                div { class: "panel-header",
                    h2 { "Hybrid AND-gate assembly" }
                    span { class: "panel-meta", "340-byte manifest" }
                }
                HybridTrustVisualization {
                    classical: classical_status,
                    post_quantum: pq_status,
                    policy_binding: binding_status,
                }
            }
        }

        section { class: "panel",
            div { class: "panel-header",
                div { class: "panel-title-cluster",
                    h2 { "Cryptographic readiness inventory" }
                    span { class: "panel-meta", "Aligned with chivyxgurad inventory" }
                }
                span { class: "mono-pill", "{inventory.len()} mechanisms" }
            }
            div { class: "table-scroll", tabindex: "0",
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
                                td { class: "nowrap",
                                    if let (Some(pk), Some(sig)) = (row.pubkey_bytes, row.sig_bytes) {
                                        code { "{pk} B pk / {sig} B sig" }
                                    } else {
                                        span { class: "muted", "External to packet" }
                                    }
                                }
                                td { class: "nowrap", ReadinessBadge { level: row.readiness } }
                                td { "{row.note}" }
                            }
                        }
                    }
                }
            }
        }

        section { class: "panel",
            div { class: "panel-header",
                div { class: "panel-title-cluster",
                    h2 { "Soroban native ML-DSA host metering" }
                    if let Some(res) = &workspace.resource_report {
                        span { class: "panel-meta",
                            "SDK {res.sdk} · {res.message_bytes} B manifest · {res.os}/{res.architecture}"
                        }
                    }
                }
                if workspace.resource_report.is_some() {
                    span { class: "badge badge-sm tone-accent", "Measured local host" }
                }
            }
            if let Some(res) = &workspace.resource_report {
                p { class: "muted",
                    "{res.scope} · {res.message_bytes}-byte manifest, {res.context_bytes}-byte context."
                }
                div { class: "meter-list",
                    for m in &res.measurements {
                        {
                            let is_active = m.algorithm == "ML-DSA-65";
                            let cpu_pct = (m.cpu_instructions * 100 / max_cpu).max(2);
                            let mem_pct = (m.memory_bytes * 100 / max_mem).max(2);
                            rsx! {
                                div { class: if is_active { "meter-row active-algo" } else { "meter-row" },
                                    div { class: "meter-head",
                                        div { class: "panel-title-cluster",
                                            strong { "{m.algorithm}" }
                                            if is_active {
                                                span { class: "badge badge-sm tone-accent", "Active V1 gate" }
                                            }
                                        }
                                        span { class: "meter-stats",
                                            "Protocol v{m.protocol} · {m.public_key_bytes} B pk · {m.signature_bytes} B sig"
                                        }
                                    }
                                    div { class: "meter-bars",
                                        div { class: "meter-bar-group",
                                            div { class: "meter-bar-label",
                                                span { "CPU instructions" }
                                                code { "{m.cpu_instructions}" }
                                            }
                                            div { class: "meter-bar-track",
                                                div { class: "meter-bar-fill-cpu", style: "width: {cpu_pct}%" }
                                            }
                                        }
                                        div { class: "meter-bar-group",
                                            div { class: "meter-bar-label",
                                                span { "Memory bytes" }
                                                code { "{m.memory_bytes}" }
                                            }
                                            div { class: "meter-bar-track",
                                                div { class: "meter-bar-fill-mem", style: "width: {mem_pct}%" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                div { class: "table-scroll", tabindex: "0",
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
                                    td { class: "nowrap", "v{m.protocol}" }
                                    td { class: "nowrap", "{m.public_key_bytes} B" }
                                    td { class: "nowrap", "{m.signature_bytes} B" }
                                    td { class: "nowrap", "{m.cpu_instructions}" }
                                    td { class: "nowrap", "{m.memory_bytes}" }
                                }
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
