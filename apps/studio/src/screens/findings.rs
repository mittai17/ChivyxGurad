//! Security and regression findings screen: observed scenario failures and static incompatibilities.

use chivyxgurad_evidence::{InterfaceCompatibility, ScenarioStatus};
use chivyxgurad_verifier::CheckStatus;
use dioxus::prelude::*;

use crate::components::{EmptyPanel, NoticeBanner, ScreenHeader};
use crate::model::{LoadedWorkspace, Screen, StatusTone};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScenarioFilter {
    All,
    FailedOrError,
    Skipped,
    Passed,
}

/// Renders the Security and Regression Findings screen.
#[component]
pub(crate) fn FindingsScreen(workspace: LoadedWorkspace) -> Element {
    let mut filter = use_signal(|| ScenarioFilter::All);
    let status = workspace.overall_status();
    let diff = workspace.active_diff_report();
    let iface = workspace.active_interface_report();
    let verification = workspace.verification.as_ref();

    let has_any = diff.is_some() || iface.is_some() || verification.is_some();

    rsx! {
        ScreenHeader { screen: Screen::Findings, status }

        NoticeBanner {
            tone: StatusTone::Neutral,
            title: "Deterministic findings only (no security score)".to_owned(),
            body: "This screen reports observed differential scenario failures, execution errors, verification check failures, and static WASM interface changes. Passing tested scenarios does not certify exhaustive security.".to_owned(),
        }

        if !has_any {
            EmptyPanel {
                title: "No test or verification findings loaded".to_owned(),
                reason: "Load a comparison report (report.json), interface report (interface-report.json), or release packet to inspect observed findings.".to_owned(),
                command_hint: "chivyxgurad compare --from <V1.wasm> --to <V2.wasm> --out report.json".to_owned(),
            }
        } else {
            if let Some(ver) = verification {
                {
                    let failed_checks: Vec<_> = ver
                        .checks()
                        .into_iter()
                        .filter(|c| c.status == CheckStatus::Fail)
                        .collect();
                    if failed_checks.is_empty() {
                        rsx! {}
                    } else {
                        rsx! {
                            section { class: "panel panel-danger",
                                h2 { "Packet integrity & verification failures ({failed_checks.len()})" }
                                for check in failed_checks {
                                    div { class: "finding-item",
                                        strong { class: "finding-title", "{check.name}" }
                                        p { "{check.detail}" }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if let Some(ir) = iface
                && ir.compatibility != InterfaceCompatibility::Compatible
            {
                section { class: "panel",
                    h2 { "Static WASM interface findings · {ir.compatibility:?}" }
                    ul { class: "symbol-list",
                        for name in &ir.removed_exports {
                            li { strong { "Removed export: " } code { "{name}" } }
                        }
                        for name in &ir.changed_exports {
                            li { strong { "Changed export kind: " } code { "{name}" } }
                        }
                        for name in &ir.removed_spec_functions {
                            li { strong { "Removed spec function: " } code { "{name}" } }
                        }
                        for name in &ir.changed_spec_functions {
                            li { strong { "Changed spec signature: " } code { "{name}" } }
                        }
                        for name in &ir.unverified_spec_types {
                            li { strong { "Unverified spec type/event: " } code { "{name}" } }
                        }
                        for imp in &ir.added_imports {
                            li { strong { "Added import: " } code { "{imp.module}::{imp.name}" } }
                        }
                        for chg in &ir.changed_import_types {
                            li { strong { "Changed import type: " } code { "{chg.import.module}::{chg.import.name}" } }
                        }
                        for imp in &ir.unverified_import_types {
                            li { strong { "Unverified import type: " } code { "{imp.module}::{imp.name}" } }
                        }
                    }
                }
            }

            if let Some(report) = diff {
                {
                    let failed_rows: Vec<_> = report
                        .scenarios
                        .iter()
                        .filter(|s| matches!(s.status, ScenarioStatus::Fail | ScenarioStatus::Error))
                        .collect();
                    let active_filter = filter();
                    let filtered_rows: Vec<_> = report
                        .scenarios
                        .iter()
                        .filter(|s| match active_filter {
                            ScenarioFilter::All => true,
                            ScenarioFilter::FailedOrError => {
                                matches!(s.status, ScenarioStatus::Fail | ScenarioStatus::Error)
                            }
                            ScenarioFilter::Skipped => s.status == ScenarioStatus::Skip,
                            ScenarioFilter::Passed => s.status == ScenarioStatus::Pass,
                        })
                        .collect();

                    rsx! {
                        if !failed_rows.is_empty() {
                            section { class: "panel panel-danger",
                                h2 { "Detected regressions & errors ({failed_rows.len()})" }
                                for row in failed_rows {
                                    div { class: "finding-item",
                                        div { class: "finding-head",
                                            span { class: "badge badge-sm tone-danger", "{row.status:?}" }
                                            strong { "{row.id}" }
                                            span { class: "muted", "{row.description}" }
                                        }
                                        dl { class: "kv-grid compact",
                                            dt { "Expected" } dd { code { "{row.expected}" } }
                                            dt { "Baseline" } dd { code { "{row.actual_baseline}" } }
                                            dt { "Candidate" } dd { code { "{row.actual_candidate}" } }
                                            if let Some(detail) = &row.detail {
                                                dt { "Detail" } dd { "{detail}" }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        if !report.skipped_checks.is_empty() {
                            section { class: "panel",
                                h2 { "Skipped checks ({report.skipped_checks.len()})" }
                                ul { class: "symbol-list",
                                    for item in &report.skipped_checks {
                                        li { "{item}" }
                                    }
                                }
                            }
                        }

                        section { class: "panel",
                            div { class: "panel-header",
                                h2 { "Scenario execution matrix ({filtered_rows.len()}/{report.scenarios.len()})" }
                                div { class: "filter-group", role: "group", "aria-label": "Filter scenarios by outcome",
                                    for (mode, label) in [
                                        (ScenarioFilter::All, "All"),
                                        (ScenarioFilter::FailedOrError, "Fail / Error"),
                                        (ScenarioFilter::Skipped, "Skipped"),
                                        (ScenarioFilter::Passed, "Passed"),
                                    ] {
                                        button {
                                            r#type: "button",
                                            class: if active_filter == mode { "filter-btn active" } else { "filter-btn" },
                                            "aria-pressed": if active_filter == mode { "true" } else { "false" },
                                            onclick: move |_| filter.set(mode),
                                            "{label}"
                                        }
                                    }
                                }
                            }
                            if filtered_rows.is_empty() {
                                p { class: "muted", "No scenarios match the selected filter." }
                            } else {
                                for row in filtered_rows {
                                    {
                                        let (badge_cls, label) = match row.status {
                                            ScenarioStatus::Pass => ("tone-success", "PASS"),
                                            ScenarioStatus::Fail => ("tone-danger", "FAIL"),
                                            ScenarioStatus::Error => ("tone-danger", "ERROR"),
                                            ScenarioStatus::Skip => ("tone-neutral", "SKIP"),
                                            _ => ("tone-neutral", "UNKNOWN"),
                                        };
                                        rsx! {
                                            details { class: "scenario-row", open: matches!(row.status, ScenarioStatus::Fail | ScenarioStatus::Error),
                                                summary {
                                                    span { class: "badge badge-sm {badge_cls}", "{label}" }
                                                    code { class: "scenario-id", "{row.id}" }
                                                    span { "{row.description}" }
                                                }
                                                dl { class: "kv-grid compact",
                                                    dt { "Expected" } dd { code { "{row.expected}" } }
                                                    dt { "Baseline" } dd { code { "{row.actual_baseline}" } }
                                                    dt { "Candidate" } dd { code { "{row.actual_candidate}" } }
                                                    if let Some(detail) = &row.detail {
                                                        dt { "Diagnostic" } dd { "{detail}" }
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
}
