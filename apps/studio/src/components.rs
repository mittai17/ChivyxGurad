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

/// Renders a full copyable digest/hash value alongside a readable prefix summary.
#[component]
pub(crate) fn HashCode(hex_value: String) -> Element {
    let trimmed = hex_value.trim();
    let preview = if trimmed.len() > 20 {
        format!(
            "{}…{}",
            &trimmed[..10],
            &trimmed[trimmed.len().saturating_sub(10)..]
        )
    } else {
        trimmed.to_owned()
    };
    rsx! {
        span { class: "hash-cell",
            code { class: "hash-full", title: "{trimmed}", "{trimmed}" }
            span { class: "hash-preview", "aria-hidden": "true", "({preview})" }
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
