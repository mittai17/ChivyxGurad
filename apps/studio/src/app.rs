//! Root interactive Dioxus application shell for ChivyxGurad Studio.

use std::rc::Rc;

use dioxus::prelude::*;

use crate::components::{NoticeBanner, StatusBadge};
use crate::icons::{BrandMark, IconKind, NavIcon, UiIcon, UiIconKind};
use crate::loader::load_workspace;
use crate::model::{EvidenceInputs, LoadedWorkspace, Screen, StatusTone};
use crate::screens::{
    comparison::ComparisonScreen, explorer::ExplorerScreen, findings::FindingsScreen,
    history::HistoryScreen, overview::OverviewScreen, policy::PolicyScreen, quantum::QuantumScreen,
    release::ReleaseScreen, verification::VerificationScreen,
};

const fn icon_for(screen: Screen) -> IconKind {
    match screen {
        Screen::Overview => IconKind::Overview,
        Screen::Explorer => IconKind::Explorer,
        Screen::Comparison => IconKind::Comparison,
        Screen::Findings => IconKind::Findings,
        Screen::Quantum => IconKind::Quantum,
        Screen::Release => IconKind::Release,
        Screen::Policy => IconKind::Policy,
        Screen::Verification => IconKind::Verification,
        Screen::History => IconKind::History,
    }
}

fn evidence_path(form: &FormData, name: &str) -> String {
    match form.get_first(name) {
        Some(FormValue::Text(value)) => value,
        _ => String::new(),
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
    let mut source_defaults = use_signal(|| inputs.clone());
    let mut source_form_revision = use_signal(|| 0_u64);
    let mut show_supplemental = use_signal(|| {
        !inputs.interface_report.is_empty()
            || !inputs.event_page.is_empty()
            || !inputs.mldsa_resources.is_empty()
    });
    let mut workspace = use_signal(|| preloaded.unwrap_or_else(|| load_workspace(&inputs)));
    let mut palette_open = use_signal(|| false);
    let mut palette_query = use_signal(String::new);
    let mut palette_index = use_signal(|| 0_usize);
    let mut palette_trigger = use_signal(|| None::<Rc<MountedData>>);

    let mut open_palette = move || {
        palette_query.set(String::new());
        palette_index.set(0);
        palette_open.set(true);
    };
    let mut close_palette = move || {
        palette_open.set(false);
        if let Some(trigger) = palette_trigger() {
            spawn(async move {
                let _ = trigger.set_focus(true).await;
            });
        }
    };
    let mut open_result = move |item| {
        screen.set(item);
        close_palette();
    };

    let active_screen = screen();
    let defaults = source_defaults();
    let ws = workspace();
    let status = ws.overall_status();
    let network = ws.network_context();
    let is_verified = ws.verification.as_ref().is_some_and(|v| v.is_verified);
    let results: Vec<_> = Screen::ALL
        .into_iter()
        .filter(|item| item.matches_query(&palette_query.read()))
        .collect();
    let keyboard_results = results.clone();

    let extra_warnings: Vec<String> = ws
        .warnings
        .iter()
        .filter(|msg| !msg.starts_with("Offline Studio verification uses local artifacts only"))
        .cloned()
        .collect();

    rsx! {
        style { {include_str!("studio.css")} }
        div { class: "studio-shell",
            onkeydown: move |event| {
                if event.is_composing() || event.is_auto_repeating() {
                    return;
                }
                if event.modifiers().intersects(Modifiers::CONTROL | Modifiers::META)
                    && matches!(event.key(), Key::Character(key) if key.eq_ignore_ascii_case("k"))
                {
                    event.prevent_default();
                    if palette_open() { close_palette(); } else { open_palette(); }
                } else if event.key() == Key::Escape && palette_open() {
                    event.prevent_default();
                    close_palette();
                }
            },
            aside { class: "sidebar", "aria-label": "Workspace navigation",
                div { class: "brand-bar",
                    div { class: "brand-lockup",
                        BrandMark {}
                        div { class: "brand-text",
                            strong { class: "brand-name", "ChivyxGurad" }
                            span { class: "brand-tag", "Studio" }
                        }
                    }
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
                                    if is_active {
                                        span { class: "nav-active-pip", "aria-hidden": "true" }
                                    }
                                    NavIcon { kind: icon_for(item) }
                                    span { class: "nav-label-text", "{item.nav_label()}" }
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
                        "Offline read-only assurance. No signing or RPC submission in Studio."
                    }
                }
            }

            div { class: "workspace-column",
                header { class: "source-bar",
                    div { class: "workspace-header-inner",
                        div { class: "workspace-toolbar",
                            div { class: "header-title-cluster",
                                h1 { class: "header-screen-title", "{active_screen.title()}" }
                                div { class: "header-pill-row",
                                    span { class: "env-pill env-pill-network", "{network}" }
                                    span { class: "env-pill env-pill-offline", "Offline · read-only" }
                                }
                            }
                            div { class: "header-actions",
                                button {
                                    r#type: "button",
                                    class: "btn-secondary command-trigger",
                                    "aria-expanded": palette_open(),
                                    "aria-controls": "workspace-palette",
                                    "aria-keyshortcuts": "Control+K Meta+K",
                                    onmounted: move |event| palette_trigger.set(Some(event.data())),
                                    onclick: move |_| {
                                        if palette_open() { close_palette(); } else { open_palette(); }
                                    },
                                    NavIcon { kind: IconKind::Search }
                                    span { "Search" }
                                    kbd { if cfg!(target_os = "macos") { "⌘K" } else { "Ctrl+K" } }
                                }
                                button {
                                    class: "btn-primary",
                                    r#type: "submit",
                                    form: "evidence-loader-form",
                                    "Load evidence"
                                }
                            }
                        }

                        if palette_open() {
                            section {
                                id: "workspace-palette",
                                class: "command-palette",
                                "aria-label": "Workspace command palette",
                                div { class: "source-row",
                                    label { class: "sr-only", r#for: "workspace-search", "Search workspace pages" }
                                    input {
                                        id: "workspace-search",
                                        class: "path-input",
                                        placeholder: "Search pages, e.g. receipts or WASM",
                                        onmounted: move |event| async move {
                                            let _ = event.set_focus(true).await;
                                        },
                                        oninput: move |event| {
                                            palette_query.set(event.value());
                                            palette_index.set(0);
                                        },
                                        onkeydown: move |event| {
                                            if event.is_composing() || keyboard_results.is_empty() {
                                                return;
                                            }
                                            let index = palette_index();
                                            match event.key() {
                                                Key::ArrowDown => {
                                                    event.prevent_default();
                                                    palette_index.set((index + 1) % keyboard_results.len());
                                                }
                                                Key::ArrowUp => {
                                                    event.prevent_default();
                                                    palette_index.set((index + keyboard_results.len() - 1) % keyboard_results.len());
                                                }
                                                Key::Enter => {
                                                    event.prevent_default();
                                                    if let Some(item) = keyboard_results.get(index) {
                                                        open_result(*item);
                                                    }
                                                }
                                                _ => {}
                                            }
                                        },
                                    }
                                    button { class: "btn-secondary", r#type: "button", onclick: move |_| close_palette(), "Close" }
                                }
                                p { class: "muted", role: "status",
                                    if results.is_empty() {
                                        "No pages match. Try a page name, WASM, or receipts."
                                    } else {
                                        "{results.len()} matching pages. Use arrow keys, Enter to open, Esc to close."
                                    }
                                }
                                ul { class: "nav-list command-results",
                                    for (index, item) in results.into_iter().enumerate() {
                                        li { key: "{item.title()}",
                                            button {
                                                r#type: "button",
                                                class: if index == palette_index() { "nav-item active" } else { "nav-item" },
                                                onclick: move |_| open_result(item),
                                                NavIcon { kind: icon_for(item) }
                                                span { "{item.title()}" }
                                                if index == palette_index() {
                                                    span { class: "sr-only", " (Enter opens this page)" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        form {
                            key: "{source_form_revision()}",
                            id: "evidence-loader-form",
                            class: "source-form",
                            onsubmit: move |e| {
                                e.prevent_default();
                                let next_inputs = EvidenceInputs {
                                    primary: evidence_path(&e, "primary"),
                                    interface_report: evidence_path(&e, "interface"),
                                    event_page: evidence_path(&e, "events"),
                                    mldsa_resources: evidence_path(&e, "resources"),
                                };
                                workspace.set(load_workspace(&next_inputs));
                            },
                            div { class: "evidence-source-row",
                                span { class: "source-folder-icon", "aria-hidden": "true",
                                    UiIcon { kind: UiIconKind::Folder }
                                }
                                span { class: "source-prefix-label", "Evidence source" }
                                label { class: "sr-only", r#for: "primary-evidence", "Evidence path" }
                                input {
                                    id: "primary-evidence",
                                    name: "primary",
                                    class: "source-path-input",
                                    placeholder: "Select or paste packet directory, report.json, interface-report.json, or event-page.json…",
                                    value: defaults.primary,
                                    onmounted: move |event| async move {
                                        if source_form_revision() != 0 {
                                            let _ = event.set_focus(true).await;
                                        }
                                    },
                                }
                                div { class: "source-row-actions",
                                    button {
                                        class: "btn-ghost",
                                        r#type: "button",
                                        "aria-expanded": if show_supplemental() { "true" } else { "false" },
                                        onclick: move |_| {
                                            let current = show_supplemental();
                                            show_supplemental.set(!current);
                                        },
                                        UiIcon { kind: UiIconKind::Sliders }
                                        span { if show_supplemental() { "Hide extra" } else { "Extra paths" } }
                                    }
                                    button {
                                        class: "btn-ghost",
                                        r#type: "button",
                                        title: "Clear evidence paths",
                                        onclick: move |_| {
                                            source_defaults.set(EvidenceInputs::default());
                                            source_form_revision.with_mut(|revision| *revision = revision.wrapping_add(1));
                                            workspace.set(LoadedWorkspace::default());
                                        },
                                        UiIcon { kind: UiIconKind::Close }
                                        span { "Clear" }
                                    }
                                }
                            }
                                div { class: "supplemental-grid", hidden: !show_supplemental(),
                                    div { class: "field-group",
                                        label { r#for: "iface-path", "Interface report JSON" }
                                        input {
                                            id: "iface-path",
                                            name: "interface",
                                            class: "path-input",
                                            placeholder: "interface-report.json",
                                            value: defaults.interface_report,
                                        }
                                    }
                                    div { class: "field-group",
                                        label { r#for: "events-path", "Indexed EventPage JSON" }
                                        input {
                                            id: "events-path",
                                            name: "events",
                                            class: "path-input",
                                            placeholder: "event-page.json",
                                            value: defaults.event_page,
                                        }
                                    }
                                    div { class: "field-group",
                                        label { r#for: "resources-path", "ML-DSA resources JSON" }
                                        input {
                                            id: "resources-path",
                                            name: "resources",
                                            class: "path-input",
                                            placeholder: "mldsa-resources.json",
                                            value: defaults.mldsa_resources,
                                        }
                                    }
                                }
                        }
                    }
                }

                // Slim amber-evidence boundary strip beneath header
                div { class: "evidence-notice-wrap",
                    div {
                        class: if is_verified { "amber-notice-strip strip-verified" } else { "amber-notice-strip" },
                        role: "note",
                        span { class: "amber-notice-icon", "aria-hidden": "true",
                            if is_verified {
                                UiIcon { kind: UiIconKind::ShieldCheck }
                            } else {
                                UiIcon { kind: UiIconKind::AlertTriangle }
                            }
                        }
                        span { class: "amber-notice-text",
                            if is_verified {
                                "Independent verification passed · All seven local and ledger checks confirmed"
                            } else {
                                "Local evidence only · Live ledger reconciliation required"
                            }
                        }
                        span { class: "amber-notice-meta",
                            if !is_verified {
                                "chivyxgurad verify"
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
                    for warn in &extra_warnings {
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
                        Screen::Explorer => rsx! { ExplorerScreen { workspace: ws } },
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
