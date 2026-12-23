//! Root interactive Dioxus application shell for ChivyxGurad Studio.

use dioxus::prelude::*;

use crate::components::{NoticeBanner, StatusBadge};
use crate::icons::{IconKind, NavIcon};
use crate::loader::load_workspace;
use crate::model::{EvidenceInputs, LoadedWorkspace, Screen, StatusTone};
use crate::screens::{
    comparison::ComparisonScreen, findings::FindingsScreen, history::HistoryScreen,
    overview::OverviewScreen, policy::PolicyScreen, quantum::QuantumScreen, release::ReleaseScreen,
    verification::VerificationScreen,
};

const fn icon_for(screen: Screen) -> IconKind {
    match screen {
        Screen::Overview => IconKind::Overview,
        Screen::Comparison => IconKind::Comparison,
        Screen::Findings => IconKind::Findings,
        Screen::Quantum => IconKind::Quantum,
        Screen::Release => IconKind::Release,
        Screen::Policy => IconKind::Policy,
        Screen::Verification => IconKind::Verification,
        Screen::History => IconKind::History,
    }
}

/// Interactive desktop and SSR-testable root component for ChivyxGurad Studio.
#[component]
pub(crate) fn StudioApp(
    inputs: EvidenceInputs,
    start_screen: Screen,
    preloaded: Option<LoadedWorkspace>,
) -> Element {
    let mut screen = use_signal(|| start_screen);
    let mut primary_input = use_signal(|| inputs.primary.clone());
    let mut interface_input = use_signal(|| inputs.interface_report.clone());
    let mut events_input = use_signal(|| inputs.event_page.clone());
    let mut resources_input = use_signal(|| inputs.mldsa_resources.clone());
    let mut show_supplemental = use_signal(|| {
        !inputs.interface_report.is_empty()
            || !inputs.event_page.is_empty()
            || !inputs.mldsa_resources.is_empty()
    });
    let mut workspace = use_signal(|| preloaded.unwrap_or_else(|| load_workspace(&inputs)));

    let active_screen = screen();
    let ws = workspace();
    let status = ws.overall_status();

    rsx! {
        style { {include_str!("studio.css")} }
        div { class: "studio-shell",
            aside { class: "sidebar", "aria-label": "Workspace navigation",
                div { class: "brand-bar",
                    strong { class: "brand-name", "ChivyxGurad Studio" }
                    span { class: "brand-tag", "Read-only offline review" }
                }
                nav { class: "nav-list",
                    for (idx, item) in Screen::ALL.into_iter().enumerate() {
                        {
                            let prev_group = idx.checked_sub(1).map(|i| Screen::ALL[i].group());
                            let show_group = prev_group != Some(item.group());
                            let is_active = item == active_screen;
                            rsx! {
                                if show_group {
                                    div { class: "nav-group-label", "{item.group()}" }
                                }
                                button {
                                    r#type: "button",
                                    class: if is_active { "nav-item active" } else { "nav-item" },
                                    "aria-current": if is_active { Some("page") } else { None },
                                    onclick: move |_| screen.set(item),
                                    NavIcon { kind: icon_for(item) }
                                    span { "{item.nav_label()}" }
                                }
                            }
                        }
                    }
                }
                div { class: "sidebar-footer",
                    div { class: "sidebar-meta-row",
                        span { class: "muted", "Posture" }
                        StatusBadge { status }
                    }
                    p { class: "sidebar-note",
                        "No private keys, no silent signing, and no live RPC trust without CLI verification."
                    }
                }
            }

            div { class: "workspace-column",
                header { class: "source-bar",
                    form {
                        class: "source-form",
                        onsubmit: move |e| {
                            e.prevent_default();
                            let next_inputs = EvidenceInputs {
                                primary: primary_input(),
                                interface_report: interface_input(),
                                event_page: events_input(),
                                mldsa_resources: resources_input(),
                            };
                            workspace.set(load_workspace(&next_inputs));
                        },
                        div { class: "source-row",
                            label { class: "sr-only", r#for: "primary-evidence", "Evidence path" }
                            input {
                                id: "primary-evidence",
                                class: "path-input",
                                placeholder: "Packet directory, report.json, interface-report.json, or event-page.json",
                                value: primary_input(),
                                oninput: move |e| primary_input.set(e.value()),
                            }
                            button { class: "btn-primary", r#type: "submit", "Load evidence" }
                            button {
                                class: "btn-secondary",
                                r#type: "button",
                                onclick: move |_| {
                                    let current = show_supplemental();
                                    show_supplemental.set(!current);
                                },
                                if show_supplemental() { "Hide extra paths" } else { "Extra paths" }
                            }
                            button {
                                class: "btn-secondary",
                                r#type: "button",
                                onclick: move |_| {
                                    primary_input.set(String::new());
                                    interface_input.set(String::new());
                                    events_input.set(String::new());
                                    resources_input.set(String::new());
                                    workspace.set(LoadedWorkspace::default());
                                },
                                "Clear"
                            }
                        }
                        if show_supplemental() {
                            div { class: "supplemental-grid",
                                div { class: "field-group",
                                    label { r#for: "iface-path", "Interface report JSON" }
                                    input {
                                        id: "iface-path",
                                        class: "path-input",
                                        placeholder: "interface-report.json",
                                        value: interface_input(),
                                        oninput: move |e| interface_input.set(e.value()),
                                    }
                                }
                                div { class: "field-group",
                                    label { r#for: "events-path", "Indexed EventPage JSON" }
                                    input {
                                        id: "events-path",
                                        class: "path-input",
                                        placeholder: "event-page.json",
                                        value: events_input(),
                                        oninput: move |e| events_input.set(e.value()),
                                    }
                                }
                                div { class: "field-group",
                                    label { r#for: "resources-path", "ML-DSA resources JSON" }
                                    input {
                                        id: "resources-path",
                                        class: "path-input",
                                        placeholder: "mldsa-resources.json",
                                        value: resources_input(),
                                        oninput: move |e| resources_input.set(e.value()),
                                    }
                                }
                            }
                        }
                    }
                }

                main { class: "workspace-main",
                    for err in &ws.errors {
                        NoticeBanner {
                            tone: StatusTone::Danger,
                            title: "Evidence load or validation error".to_owned(),
                            body: err.clone(),
                        }
                    }
                    for warn in &ws.warnings {
                        NoticeBanner {
                            tone: StatusTone::Warn,
                            title: "Verification boundary".to_owned(),
                            body: warn.clone(),
                        }
                    }

                    match active_screen {
                        Screen::Overview => rsx! {
                            OverviewScreen {
                                workspace: ws,
                                on_navigate: move |next| screen.set(next),
                            }
                        },
                        Screen::Comparison => rsx! { ComparisonScreen { workspace: ws } },
                        Screen::Findings => rsx! { FindingsScreen { workspace: ws } },
                        Screen::Quantum => rsx! { QuantumScreen { workspace: ws } },
                        Screen::Release => rsx! { ReleaseScreen { workspace: ws } },
                        Screen::Policy => rsx! { PolicyScreen { workspace: ws } },
                        Screen::Verification => rsx! { VerificationScreen { workspace: ws } },
                        Screen::History => rsx! { HistoryScreen { workspace: ws } },
                    }
                }
            }
        }
    }
}
