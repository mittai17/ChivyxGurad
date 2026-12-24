//! Reusable Operate-mode UI components with consistent affordances and accessible labels.

use chivyxgurad_verifier::CheckStatus;
use dioxus::prelude::*;

use crate::model::{ReadinessLevel, Screen, StatusTone, StudioStatus, short_hex};

/// Renders the consistent top header for each Studio screen (no kickers/eyebrows).
#[component]
pub(crate) fn ScreenHeader(screen: Screen, status: StudioStatus) -> Element {
    rsx! {
        div { class: "screen-header",
            div { class: "screen-title-group",
                h1 { "{screen.title()}" }
                p { class: "screen-subtitle", "{screen.subtitle()}" }
            }
            StatusBadge { status }
        }
    }
}

/// Renders a semantic status badge with text label (never color-only).
#[component]
pub(crate) fn StatusBadge(status: StudioStatus) -> Element {
    let tone = status.tone().css_class();
    rsx! {
        span { class: "badge {tone}", role: "status",
            span { class: "badge-dot", "aria-hidden": "true" }
            "{status.label()}"
        }
    }
}

/// Renders an individual verification check status badge.
#[component]
pub(crate) fn CheckBadge(status: CheckStatus) -> Element {
    let (tone, label) = match status {
        CheckStatus::Pass => (StatusTone::Success, "PASS"),
        CheckStatus::Fail => (StatusTone::Danger, "FAIL"),
        CheckStatus::NotChecked => (StatusTone::Neutral, "NOT CHECKED"),
        _ => (StatusTone::Neutral, "UNKNOWN"),
    };
    let cls = tone.css_class();
    rsx! {
        span { class: "badge badge-sm {cls}", "{label}" }
    }
}

/// Renders an algorithm readiness badge aligned with `chivyxgurad-cli inventory`.
#[component]
pub(crate) fn ReadinessBadge(level: ReadinessLevel) -> Element {
    let cls = level.tone().css_class();
    rsx! {
        span { class: "badge badge-sm {cls}", "{level.label()}" }
    }
}

/// Renders a copy control alongside a full, selectable public identifier.
#[component]
pub(crate) fn HashCode(hex_value: String) -> Element {
    let value = hex_value.trim().to_owned();
    let mut feedback = use_signal(|| None::<&'static str>);
    rsx! {
        span { class: "hash-cell",
            code { class: "hash-full", tabindex: "0", title: "{value}", "{value}" }
            button {
                class: "copy-hash",
                r#type: "button",
                "aria-label": "Copy public identifier",
                onclick: {
                    move |_| {
                        let value = value.clone();
                        async move {
                            let copy = document::eval(r#"
                                const value = await dioxus.recv();
                                try {
                                    await navigator.clipboard.writeText(value);
                                    return true;
                                } catch {
                                    const active = document.activeElement;
                                    const field = document.createElement("textarea");
                                    field.value = value;
                                    field.readOnly = true;
                                    field.style.position = "fixed";
                                    field.style.opacity = "0";
                                    document.body.appendChild(field);
                                    try {
                                        field.select();
                                        return document.execCommand("copy");
                                    } finally {
                                        field.remove();
                                        active?.focus();
                                    }
                                }
                            "#);
                            let copied = copy.send(&value).is_ok()
                                && copy.join::<bool>().await.is_ok_and(|ok| ok);
                            feedback.set(Some(if copied {
                                "Copied"
                            } else {
                                "Clipboard unavailable. Select the full value and copy it manually."
                            }));
                        }
                    }
                },
                "Copy"
            }
            span { class: "hash-feedback", "aria-live": "polite",
                if let Some(message) = feedback() {
                    if message != "Copied" {
                        input {
                            class: "path-input",
                            readonly: true,
                            value: "{value}",
                            "aria-label": "Full identifier for manual copying",
                        }
                    }
                    "{message}"
                }
            }
        }
    }
}

/// Shows a public transaction ID and an explicit explorer link for a scoped Testnet record.
#[component]
pub(crate) fn TransactionCode(network: String, tx_hash: String) -> Element {
    let url = crate::model::testnet_tx_url(&network, &tx_hash);
    rsx! {
        HashCode { hex_value: tx_hash }
        if let Some(url) = url {
            " "
            a { href: "{url}", target: "_blank", rel: "noopener noreferrer", "Open in Stellar Expert" }
        }
    }
}

/// Renders a 32-byte array as a full copyable hex code element.
pub(crate) fn hex_bytes_preview(bytes: &[u8]) -> String {
    if bytes.len() <= 32 {
        hex::encode(bytes)
    } else {
        format!("{} ({} bytes total)", short_hex(bytes), bytes.len())
    }
}

/// Renders an inline boundary or warning banner.
#[component]
pub(crate) fn NoticeBanner(tone: StatusTone, title: String, body: String) -> Element {
    let cls = tone.css_class();
    let role_attr = if tone == StatusTone::Danger {
        "alert"
    } else {
        "note"
    };
    rsx! {
        div { class: "notice {cls}", role: "{role_attr}",
            strong { class: "notice-title", "{title}" }
            p { class: "notice-body", "{body}" }
        }
    }
}

/// Renders an honest empty/unavailable state explaining how to generate the real artifact.
#[component]
pub(crate) fn EmptyPanel(title: String, reason: String, command_hint: String) -> Element {
    rsx! {
        section { class: "panel empty-panel",
            div { class: "empty-header",
                h2 { "{title}" }
                StatusBadge { status: StudioStatus::Unavailable }
            }
            p { "{reason}" }
            div { class: "command-hint",
                span { class: "hint-label", "CLI source command:" }
                code { "{command_hint}" }
            }
        }
    }
}
