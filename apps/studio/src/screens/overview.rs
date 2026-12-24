//! Command Center: release pipeline, contract state, hybrid authorization, findings, and activity.

use chivyxgurad_evidence::{InterfaceCompatibility, ScenarioStatus};
use chivyxgurad_protocol::EvidenceVerdict;
use chivyxgurad_verifier::CheckStatus;
use dioxus::prelude::*;

use crate::components::{
    CheckBadge, EmptyPanel, HashCode, NoticeBanner, ReadinessBadge, ScreenHeader, StatusBadge,
};
use crate::model::{
    LoadedWorkspace, Screen, StatusTone, StudioStatus, SubmissionJournal, format_role,
    testnet_tx_url,
};

const COMPLETE: &str = "complete";
const FAILED: &str = "failed";
const PENDING: &str = "pending";
const ACTIVE: &str = "active";

struct PipelineStep {
    label: &'static str,
    state: &'static str,
    status: &'static str,
    tone: StatusTone,
    note: String,
}

impl PipelineStep {
    fn done(label: &'static str, note: impl Into<String>) -> Self {
        Self {
            label,
            state: COMPLETE,
            status: "Done",
            tone: StatusTone::Success,
            note: note.into(),
        }
    }

    fn failed(label: &'static str, note: impl Into<String>) -> Self {
        Self {
            label,
            state: FAILED,
            status: "Failed",
            tone: StatusTone::Danger,
            note: note.into(),
        }
    }

    fn pending(label: &'static str, note: impl Into<String>) -> Self {
        Self {
            label,
            state: PENDING,
            status: "Pending",
            tone: StatusTone::Neutral,
            note: note.into(),
        }
    }

    fn active(label: &'static str, status: &'static str, note: impl Into<String>) -> Self {
        Self {
            label,
            state: ACTIVE,
            status,
            tone: StatusTone::Warn,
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
    let inventory = workspace.algorithm_inventory();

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

    let protocol_version = iface
        .and_then(|report| {
            report
                .candidate_protocol_version
                .or(report.baseline_protocol_version)
        })
        .map_or_else(
            || "Unavailable (no interface report)".to_owned(),
            |version| format!("Soroban protocol {version} (from interface report)"),
        );

    let pipeline = build_pipeline(&workspace, policy, manifest, receipt, diff, iface);
    let issues = collect_issues(&workspace);
    let findings = collect_findings(diff, iface);

    rsx! {
        ScreenHeader { screen: Screen::Overview, status }

        NoticeBanner {
            tone: if status == StudioStatus::Verified { StatusTone::Success } else { StatusTone::Neutral },
            title: "Local release evidence workspace".to_owned(),
            body: status.explanation().to_owned(),
        }

        if status == StudioStatus::Unavailable {
            EmptyPanel {
                title: "No evidence loaded".to_owned(),
                reason: "Enter a release packet directory, comparison report (report.json), interface report, or indexed event page in the source bar above to inspect real verification state.".to_owned(),
                command_hint: "chivyxgurad --network testnet --target <C...> --source <ALIAS> release prepare --candidate <WASM> --expires-at-ledger <N> --out <PACKET_DIR>".to_owned(),
            }
        } else {
            section { class: "panel",
                div { class: "panel-header",
                    h2 { "Release verification pipeline" }
                    span { class: "muted", "Derived only from loaded local evidence" }
                }
                ol { class: "release-pipeline",
                    for step in &pipeline {
                        li { class: "pipeline-step {step.state}",
                            span { class: "pipeline-label", "{step.label}" }
                            span { class: "badge badge-sm {step.tone.css_class()}", "{step.status}" }
                            p { "{step.note}" }
                        }
                    }
                }
                p { class: "muted pipeline-footnote",
                    "Signed covers contract-level hybrid authorization only. The Stellar transaction envelope is authorized separately; Verified requires independent live Testnet reconciliation."
                }
            }

            div { class: "grid-2",
                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Network & observed contract state" }
                        button {
                            class: "btn-link",
                            r#type: "button",
                            onclick: move |_| on_navigate.call(Screen::Explorer),
                            "Open contract explorer"
                        }
                    }
                    dl { class: "kv-grid",
                        dt { "Network context" }
                        dd { "{network}" }
                        dt { "Protocol support" }
                        dd { "{protocol_version}" }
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
                        dt { "Policy snapshot executable" }
                        dd {
                            if let Some(policy) = policy {
                                HashCode { hex_value: hex::encode(policy.current_wasm_hash) }
                            } else if let Some(observed) = receipt.and_then(|receipt| receipt.observed_wasm_hash) {
                                HashCode { hex_value: hex::encode(observed) }
                            } else {
                                span { class: "muted", "Unavailable" }
                            }
                        }
                        dt { "Version / release sequence" }
                        dd {
                            if let Some(policy) = policy {
                                {format!(
                                    "v{} · last seq {} · epoch {}",
                                    policy.current_version,
                                    policy.last_release_seq,
                                    policy.policy_epoch
                                )}
                            } else if let Some(manifest) = manifest {
                                {format!(
                                    "v{} · manifest seq {} · epoch {}",
                                    manifest.target_version,
                                    manifest.release_seq,
                                    manifest.policy_epoch
                                )}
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
                                span { class: "muted", "Unknown (no policy-public.json)" }
                            }
                        }
                    }
                }

                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Hybrid authorization" }
                        button {
                            class: "btn-link",
                            r#type: "button",
                            onclick: move |_| on_navigate.call(Screen::Quantum),
                            "Quantum security center"
                        }
                    }
                    if let Some(verification) = &workspace.verification {
                        ul { class: "check-list",
                            li { class: "check-row",
                                span { class: "check-name", "Ed25519 classical signature" }
                                CheckBadge { status: verification.classical_signature.status }
                            }
                            li { class: "check-row",
                                span { class: "check-name", "ML-DSA-65 post-quantum signature" }
                                CheckBadge { status: verification.pq_signature.status }
                            }
                            li { class: "check-row",
                                span { class: "check-name", "Policy binding" }
                                CheckBadge { status: verification.policy_binding.status }
                            }
                        }
                    } else {
                        p { class: "muted",
                            "No signed release packet loaded. Algorithm readiness below is inventory only, not an approval result."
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
                                    if let Some(policy) = policy {
                                        "{format_role(policy.classical_role)}"
                                    } else if let Some(manifest) = manifest {
                                        "{format_role(manifest.classical_role)}"
                                    } else {
                                        span { class: "muted", "Unavailable" }
                                    }
                                }
                                td {
                                    if let Some(row) = inventory.first() {
                                        ReadinessBadge { level: row.readiness }
                                    } else {
                                        span { class: "muted", "Unavailable" }
                                    }
                                }
                            }
                            tr {
                                td { "ML-DSA-65 (FIPS 204)" }
                                td {
                                    if let Some(policy) = policy {
                                        "{format_role(policy.pq_role)}"
                                    } else if let Some(manifest) = manifest {
                                        "{format_role(manifest.pq_role)}"
                                    } else {
                                        span { class: "muted", "Unavailable" }
                                    }
                                }
                                td {
                                    if let Some(row) = inventory.get(1) {
                                        ReadinessBadge { level: row.readiness }
                                    } else {
                                        span { class: "muted", "Unavailable" }
                                    }
                                }
                            }
                        }
                    }
                    p { class: "muted",
                        "Hybrid AND-policy applies to contract-level release approval. Outer Stellar account transaction authorization is separate."
                    }
                }
            }

            div { class: "grid-2",
                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Latest loaded release" }
                        button {
                            class: "btn-link",
                            r#type: "button",
                            onclick: move |_| on_navigate.call(Screen::Release),
                            "Inspect release"
                        }
                    }
                    dl { class: "kv-grid",
                        dt { "Release status" }
                        dd { StatusBadge { status } }
                        dt { "Release sequence / version" }
                        dd {
                            if let Some(manifest) = manifest {
                                {format!(
                                    "seq #{} -> target v{} (epoch {})",
                                    manifest.release_seq, manifest.target_version, manifest.policy_epoch
                                )}
                            } else if let Some(receipt) = receipt {
                                {format!(
                                    "seq #{} -> target v{} (epoch {})",
                                    receipt.release_seq, receipt.target_version, receipt.policy_epoch
                                )}
                            } else {
                                span { class: "muted", "No manifest or receipt loaded" }
                            }
                        }
                        dt { "Candidate WASM" }
                        dd {
                            if let Some(manifest) = manifest {
                                HashCode { hex_value: hex::encode(manifest.new_wasm_hash) }
                            } else if let Some(receipt) = receipt {
                                HashCode { hex_value: hex::encode(receipt.new_wasm_hash) }
                            } else {
                                span { class: "muted", "Unavailable" }
                            }
                        }
                        dt { "Report hash" }
                        dd {
                            if let Some(manifest) = manifest {
                                HashCode { hex_value: hex::encode(manifest.report_hash) }
                            } else {
                                span { class: "muted", "Unavailable" }
                            }
                        }
                        dt { "Transaction" }
                        dd {
                            if let Some(receipt) = receipt {
                                if let Some(url) = testnet_tx_url(&network, &receipt.tx_hash) {
                                    a { href: "{url}", target: "_blank", rel: "noopener noreferrer",
                                        HashCode { hex_value: receipt.tx_hash.clone() }
                                    }
                                } else {
                                    HashCode { hex_value: receipt.tx_hash.clone() }
                                }
                            } else if let Some(SubmissionJournal::Pending { tx_hash } | SubmissionJournal::Failed { tx_hash }) = &workspace.submission_journal {
                                HashCode { hex_value: tx_hash.clone() }
                            } else {
                                span { class: "muted", "Not submitted or no journal loaded" }
                            }
                        }
                    }
                }

                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Pending verification issues ({issues.len()})" }
                        button {
                            class: "btn-link",
                            r#type: "button",
                            onclick: move |_| on_navigate.call(Screen::Verification),
                            "Open evidence explorer"
                        }
                    }
                    if issues.is_empty() {
                        p { class: "muted", "No local verification issue was reported for the loaded evidence." }
                    } else {
                        ul { class: "issue-list",
                            for (tone, message) in &issues {
                                li {
                                    span { class: "badge badge-sm {tone.css_class()}", "Attention" }
                                    " {message}"
                                }
                            }
                        }
                    }
                }
            }

            div { class: "grid-2",
                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Recent security findings" }
                        button {
                            class: "btn-link",
                            r#type: "button",
                            onclick: move |_| on_navigate.call(Screen::Findings),
                            "All findings"
                        }
                    }
                    if findings.is_empty() {
                        p { class: "muted",
                            "No failed scenarios or interface incompatibility are present in the loaded reports. This does not prove the absence of defects."
                        }
                    } else {
                        ul { class: "issue-list",
                            for (tone, title, detail) in &findings {
                                li {
                                    span { class: "badge badge-sm {tone.css_class()}", "{title}" }
                                    " {detail}"
                                }
                            }
                        }
                    }
                }

                section { class: "panel",
                    div { class: "panel-header",
                        h2 { "Comparison & verification summary" }
                        button {
                            class: "btn-link",
                            r#type: "button",
                            onclick: move |_| on_navigate.call(Screen::Comparison),
                            "Open contract intelligence"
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
                                    format!("{:?} · {passed}/{total} passed · {failed} failed/error", report.verdict)
                                }
                            } else {
                                span { class: "muted", "No report.json loaded" }
                            }
                        }
                        dt { "WASM interface" }
                        dd {
                            if let Some(report) = iface {
                                match report.compatibility {
                                    InterfaceCompatibility::Compatible => "COMPATIBLE (baseline exports preserved)".to_owned(),
                                    InterfaceCompatibility::Incompatible => "INCOMPATIBLE (breaking change)".to_owned(),
                                    InterfaceCompatibility::Unverified => "UNVERIFIED (review required)".to_owned(),
                                    _ => "UNVERIFIED".to_owned(),
                                }
                            } else {
                                span { class: "muted", "No interface-report.json loaded" }
                            }
                        }
                        dt { "Offline checks passed" }
                        dd {
                            if let Some(verification) = &workspace.verification {
                                {
                                    let passed = verification.checks().iter().filter(|check| check.status == CheckStatus::Pass).count();
                                    format!("{passed} of 7 · is_verified = {}", verification.is_verified)
                                }
                            } else {
                                span { class: "muted", "Not checked" }
                            }
                        }
                        dt { "Interface specification" }
                        dd {
                            if let Some(report) = iface {
                                {format!(
                                    "{} added, {} changed, {} removed spec function(s)",
                                    report.added_spec_functions.len(),
                                    report.changed_spec_functions.len(),
                                    report.removed_spec_functions.len()
                                )}
                            } else {
                                span { class: "muted", "Unavailable" }
                            }
                        }
                    }
                }
            }

            section { class: "panel",
                div { class: "panel-header",
                    h2 { "Release activity & transaction history" }
                    button {
                        class: "btn-link",
                        r#type: "button",
                        onclick: move |_| on_navigate.call(Screen::History),
                        "Open transaction explorer"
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
                                                if let Some(url) = testnet_tx_url(&network, tx_hash) {
                                                    a { href: "{url}", target: "_blank", rel: "noopener noreferrer",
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
        PipelineStep::pending("Draft", "No release manifest loaded")
    };

    let tested = match diff {
        Some(report) if report.verdict == EvidenceVerdict::Passed => {
            let total = report.scenarios.len();
            PipelineStep::done(
                "Tested",
                format!("{total}/{total} differential scenarios passed"),
            )
        }
        Some(report) if report.verdict == EvidenceVerdict::Failed => {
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
                "Tested",
                format!("{failed} scenario failure(s) or error(s)"),
            )
        }
        Some(_) => PipelineStep::failed("Tested", "Suite incomplete or unverified"),
        None => PipelineStep::pending("Tested", "No report.json loaded"),
    };

    let reviewed = match verification.map(|report| report.policy_binding.status) {
        Some(CheckStatus::Pass) => match policy {
            Some(policy) => PipelineStep::done(
                "Reviewed",
                format!(
                    "Policy bound; reviewer threshold {} across {} key(s)",
                    policy.reviewer_threshold,
                    policy.reviewer_pubkeys.len()
                ),
            ),
            None => PipelineStep::done("Reviewed", "Policy binding check passed"),
        },
        Some(CheckStatus::Fail) => PipelineStep::failed("Reviewed", "Policy binding check failed"),
        Some(CheckStatus::NotChecked) => {
            PipelineStep::pending("Reviewed", "Policy binding not checked")
        }
        None if policy.is_some() => {
            PipelineStep::pending("Reviewed", "Policy snapshot loaded; not bound to a package")
        }
        None => PipelineStep::pending("Reviewed", "No policy snapshot loaded"),
        Some(_) => PipelineStep::pending("Reviewed", "Policy binding outcome unavailable"),
    };

    let signed = match verification {
        Some(report) => {
            let classical = report.classical_signature.status;
            let post_quantum = report.pq_signature.status;
            if classical == CheckStatus::Pass && post_quantum == CheckStatus::Pass {
                PipelineStep::done("Signed", "Ed25519 AND ML-DSA-65 signatures passed offline")
            } else if classical == CheckStatus::Fail || post_quantum == CheckStatus::Fail {
                PipelineStep::failed("Signed", "A hybrid signature check failed")
            } else {
                PipelineStep::pending("Signed", "Both hybrid signatures are not yet verified")
            }
        }
        None => PipelineStep::pending("Signed", "No packet signature verification loaded"),
    };

    let (submitted, executed, verified) = downstream_steps(workspace, receipt, iface);

    vec![
        draft, tested, reviewed, signed, submitted, executed, verified,
    ]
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
        (Some(SubmissionJournal::Pending { .. }), None) => PipelineStep::active(
            "Submitted",
            "Pending",
            "Broadcast hash recorded; finality unconfirmed",
        ),
        (_, Some(_)) if verification.is_some() => {
            PipelineStep::done("Submitted", "Transaction hash recorded in packet receipt")
        }
        (_, Some(_)) => {
            PipelineStep::pending("Submitted", "Standalone receipt imported; unverified")
        }
        _ => PipelineStep::pending("Submitted", "No transaction hash recorded"),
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
        Some(receipt) if verification.is_some() => PipelineStep::pending(
            "Executed",
            format!(
                "Receipt recorded at ledger {}; live execution not verified",
                receipt.ledger
            ),
        ),
        Some(receipt) => PipelineStep::pending(
            "Executed",
            format!("Imported receipt at ledger {}; unverified", receipt.ledger),
        ),
        None => PipelineStep::pending("Executed", "No execution receipt loaded"),
    };

    let verified = match verification {
        Some(report) if report.is_verified => {
            PipelineStep::done("Verified", "All seven independent checks passed")
        }
        _ if workspace.overall_status() == StudioStatus::Superseded => PipelineStep::pending(
            "Verified",
            "Historical release superseded by a later upgrade",
        ),
        _ => PipelineStep::pending(
            "Verified",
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
        issues.push((StatusTone::Warn, warning.clone()));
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
