//! Command Center: release pipeline, hybrid authorization visualization, contract state, and evidence artifacts.

use chivyxgurad_evidence::{InterfaceCompatibility, ScenarioStatus};
use chivyxgurad_protocol::EvidenceVerdict;
use chivyxgurad_verifier::CheckStatus;
use dioxus::prelude::*;

use crate::components::{CheckBadge, EmptyPanel, HashCode, HashDisplay, StatusBadge};
use crate::icons::{UiIcon, UiIconKind};
use crate::model::{
    ArtifactPresence, LoadedWorkspace, Screen, StatusTone, StudioStatus, SubmissionJournal,
    format_role, testnet_tx_url,
};
use crate::trust_viz::HybridTrustVisualization;

const COMPLETE: &str = "complete";
const FAILED: &str = "failed";
const PENDING: &str = "pending";
const ACTIVE: &str = "active";

struct PipelineStep {
    label: String,
    state: &'static str,
    status: &'static str,
    note: String,
}

impl PipelineStep {
    fn done(label: impl Into<String>, note: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            state: COMPLETE,
            status: "Done",
            note: note.into(),
        }
    }

    fn failed(label: impl Into<String>, note: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            state: FAILED,
            status: "Failed",
            note: note.into(),
        }
    }

    fn pending(label: impl Into<String>, status: &'static str, note: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            state: PENDING,
            status,
            note: note.into(),
        }
    }

    fn active(label: impl Into<String>, status: &'static str, note: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            state: ACTIVE,
            status,
            note: note.into(),
        }
    }
}

/// Renders the Command Center workspace screen.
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
        .and_then(|verification| verification.manifest.as_ref());
    let receipt = workspace.active_receipt();
    let diff = workspace.active_diff_report();
    let iface = workspace.active_interface_report();
    let verification = workspace.verification.as_ref();

    let contract_id_display = policy
        .and_then(|policy| policy.target_contract_strkey.clone())
        .or_else(|| {
            policy.map(|policy| format!("{}", stellar_strkey::Contract(policy.target_contract_id)))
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

    let gate_id_display = policy
        .and_then(|policy| policy.gate_contract_strkey.clone())
        .or_else(|| {
            policy.map(|policy| format!("{}", stellar_strkey::Contract(policy.gate_contract_id)))
        })
        .or_else(|| {
            manifest
                .map(|manifest| format!("{}", stellar_strkey::Contract(manifest.gate_contract_id)))
        });

    let protocol_version = iface.and_then(|report| {
        report
            .candidate_protocol_version
            .or(report.baseline_protocol_version)
    });

    let pipeline = build_pipeline(&workspace, policy, manifest, receipt, diff, iface);
    let issues = collect_issues(&workspace);
    let findings = collect_findings(diff, iface);

    let classical_status = verification.map(|v| v.classical_signature.status);
    let pq_status = verification.map(|v| v.pq_signature.status);
    let binding_status = verification.map(|v| v.policy_binding.status);
    let and_policy_status = match (classical_status, pq_status) {
        (Some(CheckStatus::Pass), Some(CheckStatus::Pass)) => CheckStatus::Pass,
        (Some(CheckStatus::Fail), _) | (_, Some(CheckStatus::Fail)) => CheckStatus::Fail,
        _ => CheckStatus::NotChecked,
    };
    let is_live_verified = verification.is_some_and(|v| v.is_verified);

    if status == StudioStatus::Unavailable {
        return rsx! {
            div { class: "bento-empty-grid",
                EmptyPanel {
                    title: "No evidence loaded".to_owned(),
                    reason: "Load a local release packet directory, differential report (report.json), interface report, or indexed event page to inspect offline assurance posture.".to_owned(),
                    command_hint: "chivyxgurad --network testnet --target <C...> --source <ALIAS> release prepare --candidate <WASM> --expires-at-ledger <N> --out <PACKET_DIR>".to_owned(),
                }
                section { class: "panel hero-viz-empty-card",
                    div { class: "panel-header",
                        h2 { "Hybrid authorization" }
                        span { class: "badge badge-sm tone-neutral", "Awaiting packet" }
                    }
                    HybridTrustVisualization {
                        classical: None,
                        post_quantum: None,
                        policy_binding: None,
                    }
                }
            }
        };
    }

    rsx! {
        // Horizontally connected 7-step release pipeline
        section { class: "panel pipeline-panel",
            div { class: "panel-header",
                div { class: "panel-title-cluster",
                    h2 { "Release verification pipeline" }
                    span { class: "panel-meta", "Derived from local evidence" }
                }
                StatusBadge { status }
            }
            ol { class: "release-pipeline-track",
                for (idx, step) in pipeline.iter().enumerate() {
                    li { class: "pipeline-node {step.state}", title: "{step.note}",
                        if idx < pipeline.len() - 1 {
                            span {
                                class: if step.state == COMPLETE { "pipeline-connector done" } else { "pipeline-connector" },
                                "aria-hidden": "true",
                            }
                        }
                        div { class: "pipeline-node-head",
                            span { class: "pipeline-node-icon {step.state}", "aria-hidden": "true",
                                match step.state {
                                    COMPLETE => rsx! { UiIcon { kind: UiIconKind::CheckCircle } },
                                    FAILED => rsx! { UiIcon { kind: UiIconKind::AlertTriangle } },
                                    _ => rsx! { UiIcon { kind: UiIconKind::ClockPending } },
                                }
                            }
                            span { class: "pipeline-node-label", "{step.label}" }
                        }
                        span { class: "pipeline-node-sub", "{step.status}" }
                    }
                }
            }
            p { class: "muted pipeline-footnote",
                "Signed covers contract-level hybrid authorization only. Stellar transaction auth is separate; Verified requires independent live reconciliation."
            }
        }

        // Main Asymmetric Bento Grid: Hero Hybrid Authorization (left) + Target & Evidence Stack (right)
        div { class: "bento-hero-grid",
            // Wide Main Hero Panel: Hybrid authorization + 3D quantum trust visualization
            section { class: "panel bento-hybrid-hero",
                div { class: "hybrid-hero-left",
                    div { class: "hybrid-hero-head",
                        h2 { "Hybrid authorization" }
                        p { class: "muted hybrid-hero-sub",
                            "Contract-level dual-signature policy over the 340-byte canonical manifest."
                        }
                    }

                    div { class: "hybrid-indicators",
                        div { class: "indicator-row",
                            div { class: "indicator-label-group",
                                span { class: "indicator-title", "AND policy signatures" }
                                span { class: "indicator-sub", "Ed25519 + ML-DSA-65 required" }
                            }
                            CheckBadge { status: and_policy_status }
                        }
                        div { class: "indicator-row",
                            div { class: "indicator-label-group",
                                span { class: "indicator-title", "Policy binding" }
                                span { class: "indicator-sub", "Epoch, sequence & key IDs pinned" }
                            }
                            CheckBadge { status: binding_status.unwrap_or(CheckStatus::NotChecked) }
                        }
                    }

                    div { class: "hybrid-role-pills",
                        span { class: "algo-role-pill",
                            span { class: "trust-dot trust-dot-lav", "aria-hidden": "true" }
                            span { "Ed25519" }
                            span { class: "muted",
                                if let Some(policy) = policy {
                                    "· {format_role(policy.classical_role)}"
                                } else if let Some(manifest) = manifest {
                                    "· {format_role(manifest.classical_role)}"
                                }
                            }
                        }
                        span { class: "algo-role-pill",
                            span { class: "trust-dot trust-dot-cyan", "aria-hidden": "true" }
                            span { "ML-DSA-65" }
                            span { class: "muted",
                                if let Some(policy) = policy {
                                    "· {format_role(policy.pq_role)}"
                                } else if let Some(manifest) = manifest {
                                    "· {format_role(manifest.pq_role)}"
                                }
                            }
                        }
                    }

                    div { class: "hybrid-hero-footer",
                        button {
                            class: "btn-link",
                            r#type: "button",
                            onclick: move |_| on_navigate.call(Screen::Policy),
                            "View policy →"
                        }
                        button {
                            class: "btn-link btn-link-muted",
                            r#type: "button",
                            onclick: move |_| on_navigate.call(Screen::Quantum),
                            "Quantum posture"
                        }
                    }
                }

                div { class: "hybrid-hero-right",
                    HybridTrustVisualization {
                        classical: classical_status,
                        post_quantum: pq_status,
                        policy_binding: binding_status,
                    }
                }
            }

            // Right Stack: Observed Target & Ledger + Evidence List
            div { class: "bento-side-stack",
                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Target & recorded state" }
                        if is_live_verified {
                            span { class: "badge badge-sm tone-success", "Live status — Verified" }
                        } else {
                            span { class: "badge badge-sm tone-neutral", "Live status — Not checked" }
                        }
                    }
                    dl { class: "kv-grid kv-dense",
                        dt { "Target contract" }
                        dd {
                            if let Some(target) = &contract_id_display {
                                HashCode { hex_value: target.clone(), display: Some(HashDisplay::Compact) }
                            } else {
                                span { class: "muted", "Unavailable" }
                            }
                        }
                        dt { "Gate contract" }
                        dd {
                            if let Some(gate) = &gate_id_display {
                                HashCode { hex_value: gate.clone(), display: Some(HashDisplay::Compact) }
                            } else {
                                span { class: "muted", "Unavailable" }
                            }
                        }
                        dt { "Recorded ledger" }
                        dd {
                            if let Some(receipt) = receipt {
                                div { class: "ledger-inline",
                                    code { class: "ledger-num", "{receipt.ledger}" }
                                    span { class: "badge badge-sm tone-neutral", "Receipt recorded" }
                                }
                            } else {
                                span { class: "muted", "Not recorded" }
                            }
                        }
                        dt { "Evidence scope" }
                        dd {
                            span { "{workspace.network_context()}" }
                            if let Some(version) = protocol_version {
                                span { " · Soroban P{version}" }
                            }
                            if let Some(policy) = policy {
                                span { class: "muted",
                                    " · policy snapshot: v{policy.current_version} · seq {policy.last_release_seq} · epoch {policy.policy_epoch}"
                                }
                            } else if let Some(manifest) = manifest {
                                span { class: "muted",
                                    " · manifest target: v{manifest.target_version} · seq {manifest.release_seq} · epoch {manifest.policy_epoch}"
                                }
                            }
                        }
                        dt { "Candidate WASM" }
                        dd {
                            if let Some(manifest) = manifest {
                                HashCode { hex_value: hex::encode(manifest.new_wasm_hash), display: Some(HashDisplay::Compact) }
                            } else if let Some(receipt) = receipt {
                                HashCode { hex_value: hex::encode(receipt.new_wasm_hash), display: Some(HashDisplay::Compact) }
                            } else {
                                span { class: "muted", "Unavailable" }
                            }
                        }
                        dt { "Transaction" }
                        dd {
                            if let Some(receipt) = receipt {
                                div { class: "tx-inline",
                                    HashCode { hex_value: receipt.tx_hash.clone(), display: Some(HashDisplay::Compact) }
                                    if let Some(url) = testnet_tx_url(&network, &receipt.tx_hash) {
                                        a {
                                            class: "inline-ext-link",
                                            href: "{url}",
                                            target: "_blank",
                                            rel: "noopener noreferrer",
                                            title: "Open transaction in Stellar Expert",
                                            UiIcon { kind: UiIconKind::ExternalLink }
                                        }
                                    }
                                }
                            } else if let Some(SubmissionJournal::Pending { tx_hash } | SubmissionJournal::Failed { tx_hash }) = &workspace.submission_journal {
                                HashCode { hex_value: tx_hash.clone(), display: Some(HashDisplay::Compact) }
                            } else {
                                span { class: "muted", "Not submitted" }
                            }
                        }
                    }
                }

                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Actual evidence" }
                        button {
                            class: "btn-link",
                            r#type: "button",
                            onclick: move |_| on_navigate.call(Screen::Verification),
                            "Evidence explorer →"
                        }
                    }
                    ul { class: "evidence-artifact-list",
                        li { class: "artifact-row",
                            div { class: "artifact-id",
                                UiIcon { kind: UiIconKind::FileCode }
                                div {
                                    span { class: "artifact-name", "Canonical manifest" }
                                    span { class: "artifact-file", "manifest.bin · 340 B" }
                                }
                            }
                            if verification.is_some_and(|v| v.manifest_decode.status == CheckStatus::Pass) {
                                span { class: "badge badge-sm tone-success", "Valid" }
                            } else if workspace.artifacts.manifest_bin == ArtifactPresence::Present {
                                span { class: "badge badge-sm tone-danger", "Invalid" }
                            } else {
                                span { class: "badge badge-sm tone-neutral", "Absent" }
                            }
                        }
                        li { class: "artifact-row",
                            div { class: "artifact-id",
                                UiIcon { kind: UiIconKind::FileText }
                                div {
                                    span { class: "artifact-name", "Differential report" }
                                    span { class: "artifact-file",
                                        if let Some(report) = diff {
                                            {
                                                let total = report.scenarios.len();
                                                let passed = report.scenarios.iter().filter(|s| s.status == ScenarioStatus::Pass).count();
                                                format!("report.json · {passed}/{total} passed")
                                            }
                                        } else {
                                            "report.json"
                                        }
                                    }
                                }
                            }
                            if let Some(report) = diff {
                                if report.verdict == EvidenceVerdict::Passed {
                                    span { class: "badge badge-sm tone-success", "Passed" }
                                } else {
                                    span { class: "badge badge-sm tone-danger", "Failed" }
                                }
                            } else {
                                span { class: "badge badge-sm tone-neutral", "Absent" }
                            }
                        }
                        li { class: "artifact-row",
                            div { class: "artifact-id",
                                UiIcon { kind: UiIconKind::Key }
                                div {
                                    span { class: "artifact-name", "Signatures" }
                                    span { class: "artifact-file", "Ed25519 + ML-DSA-65" }
                                }
                            }
                            CheckBadge { status: and_policy_status }
                        }
                        li { class: "artifact-row",
                            div { class: "artifact-id",
                                UiIcon { kind: UiIconKind::Receipt }
                                div {
                                    span { class: "artifact-name", "Recorded receipt" }
                                    span { class: "artifact-file",
                                        if let Some(receipt) = receipt {
                                            {format!("receipt.json · ledger {}", receipt.ledger)}
                                        } else {
                                            "receipt.json"
                                        }
                                    }
                                }
                            }
                            if is_live_verified {
                                span { class: "badge badge-sm tone-success", "Reconciled" }
                            } else if receipt.is_some() {
                                span { class: "badge badge-sm tone-neutral", "Local only" }
                            } else {
                                span { class: "badge badge-sm tone-neutral", "Absent" }
                            }
                        }
                    }
                }
            }
        }

        // Bottom Asymmetric Bento Row: Verification & Interface (5fr) + Activity & Findings (7fr)
        div { class: "bento-bottom-grid",
            section { class: "panel",
                div { class: "panel-header",
                    h2 { "Intelligence & checks" }
                    button {
                        class: "btn-link",
                        r#type: "button",
                        onclick: move |_| on_navigate.call(Screen::Comparison),
                        "Contract intelligence →"
                    }
                }
                dl { class: "kv-grid kv-dense",
                    dt { "Differential suite" }
                    dd {
                        if let Some(report) = diff {
                            {
                                let total = report.scenarios.len();
                                let passed = report.scenarios.iter().filter(|s| s.status == ScenarioStatus::Pass).count();
                                let failed = report.scenarios.iter().filter(|s| matches!(s.status, ScenarioStatus::Fail | ScenarioStatus::Error)).count();
                                format!("{:?} · {passed}/{total} passed · {failed} failed", report.verdict)
                            }
                        } else {
                            span { class: "muted", "No report.json loaded" }
                        }
                    }
                    dt { "WASM interface" }
                    dd {
                        if let Some(report) = iface {
                            match report.compatibility {
                                InterfaceCompatibility::Compatible => "COMPATIBLE (exports preserved)".to_owned(),
                                InterfaceCompatibility::Incompatible => "INCOMPATIBLE (breaking change)".to_owned(),
                                InterfaceCompatibility::Unverified => "UNVERIFIED (review required)".to_owned(),
                                _ => "UNVERIFIED".to_owned(),
                            }
                        } else {
                            span { class: "muted", "No interface-report.json loaded" }
                        }
                    }
                    dt { "Offline checks" }
                    dd {
                        if let Some(verification) = verification {
                            {
                                let passed = verification.checks().iter().filter(|check| check.status == CheckStatus::Pass).count();
                                format!("{passed} of 7 · is_verified = {}", verification.is_verified)
                            }
                        } else {
                            span { class: "muted", "Not checked" }
                        }
                    }
                    dt { "Snapshot freeze state" }
                    dd {
                        if let Some(policy) = policy {
                            if policy.frozen {
                                span { class: "badge badge-sm tone-danger", "Frozen in snapshot" }
                            } else {
                                span { class: "badge badge-sm tone-neutral", "Not frozen in snapshot" }
                            }
                        } else {
                            span { class: "muted", "Unknown" }
                        }
                    }
                }
                if !findings.is_empty() {
                    ul { class: "issue-list compact-issues",
                        for (tone, title, detail) in &findings {
                            li {
                                span { class: "badge badge-sm {tone.css_class()}", "{title}" }
                                " {detail}"
                            }
                        }
                    }
                } else if !issues.is_empty() {
                    ul { class: "issue-list compact-issues",
                        for (tone, message) in issues.iter().take(2) {
                            li {
                                span { class: "badge badge-sm {tone.css_class()}", "Note" }
                                " {message}"
                            }
                        }
                    }
                }
            }

            section { class: "panel",
                div { class: "panel-header",
                    h2 { "Release activity & transactions" }
                    button {
                        class: "btn-link",
                        r#type: "button",
                        onclick: move |_| on_navigate.call(Screen::History),
                        "Transactions →"
                    }
                }
                if workspace.release_history.is_empty() {
                    p { class: "muted",
                        "No release receipts or indexed ledger events were found in the loaded evidence."
                    }
                } else {
                    div { class: "table-scroll", tabindex: "0",
                        table { class: "data-table",
                            thead {
                                tr {
                                    th { "Source" }
                                    th { "Seq" }
                                    th { "Ver" }
                                    th { "Status" }
                                    th { "Ledger" }
                                    th { "Transaction" }
                                }
                            }
                            tbody {
                                for entry in &workspace.release_history {
                                    tr {
                                        td { "{entry.label}" }
                                        td { class: "nowrap",
                                            if let Some(seq) = entry.release_seq {
                                                "#{seq}"
                                            } else {
                                                span { class: "muted", "—" }
                                            }
                                        }
                                        td { class: "nowrap",
                                            if let Some(version) = entry.target_version {
                                                "v{version}"
                                            } else {
                                                span { class: "muted", "—" }
                                            }
                                        }
                                        td { class: "nowrap", StatusBadge { status: entry.status } }
                                        td { class: "nowrap",
                                            if let Some(ledger) = entry.ledger {
                                                "{ledger}"
                                            } else {
                                                span { class: "muted", "Unconfirmed" }
                                            }
                                        }
                                        td {
                                            if let Some(tx_hash) = &entry.tx_hash {
                                                div { class: "tx-inline",
                                                    HashCode { hex_value: tx_hash.clone(), display: Some(HashDisplay::Compact) }
                                                    if let Some(url) = testnet_tx_url(&network, tx_hash) {
                                                        a {
                                                            class: "inline-ext-link",
                                                            href: "{url}",
                                                            target: "_blank",
                                                            rel: "noopener noreferrer",
                                                            title: "Open in Stellar Expert",
                                                            UiIcon { kind: UiIconKind::ExternalLink }
                                                        }
                                                    }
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
}

fn build_pipeline(
    workspace: &LoadedWorkspace,
    policy: Option<&chivyxgurad_evidence::PolicyPublic>,
    manifest: Option<&chivyxgurad_evidence::ManifestView>,
    receipt: Option<&chivyxgurad_evidence::ReceiptRecord>,
    diff: Option<&chivyxgurad_evidence::DiffReport>,
    iface: Option<&chivyxgurad_evidence::InterfaceReport>,
) -> Vec<PipelineStep> {
    let verification = workspace.verification.as_ref();
    let draft = if manifest.is_some() {
        PipelineStep::done("Draft", "Canonical 340-byte manifest loaded")
    } else if workspace.packet_dir.is_some() {
        PipelineStep::failed("Draft", "Packet has no decodable manifest")
    } else {
        PipelineStep::pending("Draft", "Pending", "No release manifest loaded")
    };

    let tested = match diff {
        Some(report) if report.verdict == EvidenceVerdict::Passed => {
            let total = report.scenarios.len();
            PipelineStep::done(
                format!("Tested ({total}/{total})"),
                format!("{total}/{total} differential scenarios passed"),
            )
        }
        Some(report) if report.verdict == EvidenceVerdict::Failed => {
            let total = report.scenarios.len();
            let passed = report
                .scenarios
                .iter()
                .filter(|scenario| scenario.status == ScenarioStatus::Pass)
                .count();
            let failed = report
                .scenarios
                .iter()
                .filter(|scenario| {
                    matches!(
                        scenario.status,
                        ScenarioStatus::Fail | ScenarioStatus::Error
                    )
                })
                .count();
            PipelineStep::failed(
                format!("Tested ({passed}/{total})"),
                format!("{failed} scenario failure(s) or error(s)"),
            )
        }
        Some(_) => PipelineStep::failed("Tested", "Suite incomplete or unverified"),
        None => PipelineStep::pending("Tested", "Pending", "No report.json loaded"),
    };

    let policy_check = policy_binding_step(
        verification.map(|report| report.policy_binding.status),
        policy,
    );

    let signed = match verification {
        Some(report) => {
            let classical = report.classical_signature.status;
            let post_quantum = report.pq_signature.status;
            if classical == CheckStatus::Pass && post_quantum == CheckStatus::Pass {
                PipelineStep::done("Signed", "Ed25519 AND ML-DSA-65 signatures passed offline")
            } else if classical == CheckStatus::Fail || post_quantum == CheckStatus::Fail {
                PipelineStep::failed("Signed", "A hybrid signature check failed")
            } else {
                PipelineStep::pending(
                    "Signed",
                    "Pending",
                    "Both hybrid signatures are not yet verified",
                )
            }
        }
        None => PipelineStep::pending(
            "Signed",
            "Pending",
            "No packet signature verification loaded",
        ),
    };

    let (submitted, executed, verified) = downstream_steps(workspace, receipt, iface);

    vec![
        draft,
        tested,
        policy_check,
        signed,
        submitted,
        executed,
        verified,
    ]
}

fn policy_binding_step(
    binding: Option<CheckStatus>,
    policy: Option<&chivyxgurad_evidence::PolicyPublic>,
) -> PipelineStep {
    match binding {
        Some(CheckStatus::Pass) => match policy {
            Some(policy) => PipelineStep::done(
                "Policy binding",
                format!(
                    "Policy bound offline; snapshot lists reviewer threshold {} across {} key(s)",
                    policy.reviewer_threshold,
                    policy.reviewer_pubkeys.len()
                ),
            ),
            None => PipelineStep::done("Policy binding", "Policy binding check passed"),
        },
        Some(CheckStatus::Fail) => {
            PipelineStep::failed("Policy binding", "Policy binding check failed")
        }
        Some(CheckStatus::NotChecked) => {
            PipelineStep::pending("Policy binding", "Pending", "Policy binding not checked")
        }
        None if policy.is_some() => PipelineStep::pending(
            "Policy binding",
            "Pending",
            "Policy snapshot loaded; not bound to a package",
        ),
        None => PipelineStep::pending("Policy binding", "Pending", "No policy snapshot loaded"),
        Some(_) => PipelineStep::pending(
            "Policy binding",
            "Pending",
            "Policy binding outcome unavailable",
        ),
    }
}

fn downstream_steps(
    workspace: &LoadedWorkspace,
    receipt: Option<&chivyxgurad_evidence::ReceiptRecord>,
    iface: Option<&chivyxgurad_evidence::InterfaceReport>,
) -> (PipelineStep, PipelineStep, PipelineStep) {
    let verification = workspace.verification.as_ref();
    let submitted = match (&workspace.submission_journal, receipt) {
        (Some(SubmissionJournal::Failed { .. }), _) => {
            PipelineStep::failed("Submitted", "Submission journal records FAILED")
        }
        (Some(SubmissionJournal::Malformed { .. }), _) => PipelineStep::failed(
            "Submitted",
            "Malformed submission journal requires reconciliation",
        ),
        (Some(SubmissionJournal::Pending { .. }), _) => PipelineStep::active(
            "Submitted",
            "Pending",
            "Broadcast hash recorded; finality unconfirmed",
        ),
        (_, Some(_)) => PipelineStep::pending(
            "Submitted",
            "Recorded hash",
            "Receipt imported; submission not checked live",
        ),
        _ => PipelineStep::pending("Submitted", "Pending", "No transaction hash recorded"),
    };

    let executed = match receipt {
        Some(receipt)
            if verification
                .is_some_and(|report| report.ledger_receipt.status == CheckStatus::Pass) =>
        {
            PipelineStep::done(
                "Executed",
                format!("Final ledger outcome verified at ledger {}", receipt.ledger),
            )
        }
        Some(_)
            if verification
                .is_some_and(|report| report.ledger_receipt.status == CheckStatus::Fail) =>
        {
            PipelineStep::failed("Executed", "Ledger receipt check failed")
        }
        Some(receipt) if verification.is_some() => PipelineStep::pending(
            "Executed",
            "Pending check",
            format!(
                "Receipt recorded at ledger {}; live execution not verified",
                receipt.ledger
            ),
        ),
        Some(receipt) => PipelineStep::pending(
            "Executed",
            "Pending check",
            format!("Imported receipt at ledger {}; unverified", receipt.ledger),
        ),
        None => PipelineStep::pending("Executed", "Pending", "No execution receipt loaded"),
    };

    let verified = match verification {
        Some(report) if report.is_verified => {
            PipelineStep::done("Verified", "All seven independent checks passed")
        }
        _ if workspace.overall_status() == StudioStatus::Superseded => PipelineStep::pending(
            "Verified",
            "Superseded",
            "Historical release superseded by a later upgrade",
        ),
        _ => PipelineStep::pending(
            "Verified",
            "Not checked",
            if iface.is_some() {
                "Requires live Testnet transaction and executable reconciliation"
            } else {
                "Requires live Testnet reconciliation"
            },
        ),
    };

    (submitted, executed, verified)
}

fn collect_issues(workspace: &LoadedWorkspace) -> Vec<(StatusTone, String)> {
    let mut issues = Vec::new();
    if let Some(report) = &workspace.verification {
        for check in report.checks() {
            if check.status != CheckStatus::Pass {
                let tone = if check.status == CheckStatus::Fail {
                    StatusTone::Danger
                } else {
                    StatusTone::Neutral
                };
                issues.push((
                    tone,
                    format!(
                        "{} [{}]: {}",
                        check.name.replace('_', " "),
                        check.status,
                        check.detail
                    ),
                ));
            }
        }
    }
    for warning in &workspace.warnings {
        if !warning.starts_with("Offline Studio verification uses local artifacts only") {
            issues.push((StatusTone::Warn, warning.clone()));
        }
    }
    for error in &workspace.errors {
        issues.push((StatusTone::Danger, error.clone()));
    }
    issues.truncate(8);
    issues
}

fn collect_findings(
    diff: Option<&chivyxgurad_evidence::DiffReport>,
    iface: Option<&chivyxgurad_evidence::InterfaceReport>,
) -> Vec<(StatusTone, String, String)> {
    let mut findings = Vec::new();
    if let Some(report) = diff {
        for scenario in report
            .scenarios
            .iter()
            .filter(|scenario| scenario.status != ScenarioStatus::Pass)
            .take(5)
        {
            let tone = match scenario.status {
                ScenarioStatus::Fail | ScenarioStatus::Error => StatusTone::Danger,
                ScenarioStatus::Skip => StatusTone::Warn,
                _ => StatusTone::Neutral,
            };
            let detail = scenario.detail.clone().unwrap_or_else(|| {
                format!(
                    "expected: {} · baseline: {} · candidate: {}",
                    scenario.expected, scenario.actual_baseline, scenario.actual_candidate
                )
            });
            findings.push((
                tone,
                format!("{:?} · {}", scenario.status, scenario.id),
                detail,
            ));
        }
    }
    if let Some(report) = iface
        && report.compatibility == InterfaceCompatibility::Incompatible
    {
        findings.push((
            StatusTone::Danger,
            "Interface incompatible".to_owned(),
            format!(
                "{} removed export(s), {} changed export(s), {} removed function(s)",
                report.removed_exports.len(),
                report.changed_exports.len(),
                report.removed_spec_functions.len()
            ),
        ));
    }
    findings
}
