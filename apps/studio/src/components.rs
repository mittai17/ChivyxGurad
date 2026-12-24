//! Reusable Operate-mode UI components with consistent affordances and accessible labels.

use chivyxgurad_verifier::CheckStatus;
use dioxus::prelude::*;

use crate::icons::{UiIcon, UiIconKind};
use crate::model::{ReadinessLevel, Screen, StatusTone, StudioStatus, short_hex, short_identifier};

/// Controls whether [`HashCode`] renders the full identifier or a compact shortened form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum HashDisplay {
    /// Show the complete public StrKey or 64-character hex digest.
    #[default]
    Full,
    /// Show a truncated prefix/suffix while keeping the full value in `title` and copy action.
    Compact,
}

/// Identifies which Stellar Expert resource type an external link targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExplorerTarget {
    /// A 64-hex Stellar transaction hash.
    Transaction,
    /// A `C...` Soroban contract StrKey.
    Contract,
}

/// Renders the consistent top header for sub-screens when needed.
#[component]
pub(crate) fn ScreenHeader(screen: Screen, status: StudioStatus) -> Element {
    rsx! {
        div { class: "screen-header",
            div { class: "screen-title-group",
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

/// Renders a copy control alongside a full or compact selectable public identifier.
#[component]
pub(crate) fn HashCode(hex_value: String, display: Option<HashDisplay>) -> Element {
    let value = hex_value.trim().to_owned();
    let mode = display.unwrap_or_default();
    let shown = match mode {
        HashDisplay::Full => value.clone(),
        HashDisplay::Compact => short_identifier(&value),
    };
    let mut feedback = use_signal(|| None::<&'static str>);
    let is_copied = feedback() == Some("Copied");
    let cell_cls = match mode {
        HashDisplay::Full => "hash-cell",
        HashDisplay::Compact => "hash-cell hash-cell-compact",
    };

    rsx! {
        span { class: "{cell_cls}",
            code {
                class: if mode == HashDisplay::Compact { "hash-full hash-short" } else { "hash-full" },
                tabindex: "0",
                title: "{value}",
                "{shown}"
            }
            button {
                class: if mode == HashDisplay::Compact { "copy-hash copy-icon-btn" } else { "copy-hash" },
                r#type: "button",
                "aria-label": "Copy public identifier",
                title: if is_copied { "Copied" } else { "Copy full value" },
                "data-copied": if is_copied { "true" } else { "false" },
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
                if mode == HashDisplay::Compact {
                    if is_copied {
                        UiIcon { kind: UiIconKind::Check }
                    } else {
                        UiIcon { kind: UiIconKind::Copy }
                    }
                } else {
                    UiIcon { kind: UiIconKind::Copy }
                    span { if is_copied { "Copied" } else { "Copy" } }
                }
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
                        "{message}"
                    } else if mode == HashDisplay::Full {
                        "{message}"
                    }
                }
            }
        }
    }
}

/// Shows a public transaction ID or contract ID alongside a standalone Stellar Expert link.
#[component]
pub(crate) fn ExplorerIdentifier(
    network: String,
    value: String,
    target: ExplorerTarget,
    display: Option<HashDisplay>,
) -> Element {
    let url = match target {
        ExplorerTarget::Transaction => crate::model::testnet_tx_url(&network, &value),
        ExplorerTarget::Contract => crate::model::testnet_contract_url(&network, &value),
    };
    let link_label = match target {
        ExplorerTarget::Transaction => "Open transaction in Stellar Expert",
        ExplorerTarget::Contract => "Open contract in Stellar Expert",
    };
    rsx! {
        div { class: "tx-inline",
            HashCode { hex_value: value, display }
            if let Some(url) = url {
                a {
                    class: "inline-ext-link",
                    href: "{url}",
                    target: "_blank",
                    rel: "noopener noreferrer",
                    title: "{link_label}",
                    "aria-label": "{link_label}",
                    UiIcon { kind: UiIconKind::ExternalLink }
                }
            }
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

/// Renders an inline boundary or warning banner with semantic icon.
#[component]
pub(crate) fn NoticeBanner(tone: StatusTone, title: String, body: String) -> Element {
    let cls = tone.css_class();
    let role_attr = if tone == StatusTone::Danger {
        "alert"
    } else {
        "note"
    };
    let icon = match tone {
        StatusTone::Success => UiIconKind::ShieldCheck,
        StatusTone::Warn | StatusTone::Danger => UiIconKind::AlertTriangle,
        StatusTone::Accent | StatusTone::Neutral => UiIconKind::Info,
    };
    rsx! {
        div { class: "notice {cls}", role: "{role_attr}",
            div { class: "notice-row",
                span { class: "notice-icon", "aria-hidden": "true",
                    UiIcon { kind: icon }
                }
                div { class: "notice-content",
                    strong { class: "notice-title", "{title}" }
                    p { class: "notice-body", "{body}" }
                }
            }
        }
    }
}

/// Renders an honest empty/unavailable state explaining how to generate the real artifact.
#[component]
pub(crate) fn EmptyPanel(title: String, reason: String, command_hint: String) -> Element {
    rsx! {
        section { class: "panel empty-panel",
            div { class: "empty-header",
                div { class: "panel-title-cluster",
                    span { class: "empty-icon", "aria-hidden": "true",
                        UiIcon { kind: UiIconKind::Layers }
                    }
                    h2 { "{title}" }
                }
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
