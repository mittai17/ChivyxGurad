//! Minimal geometric inline SVG icons in a single consistent 1.75px stroke system.

use dioxus::prelude::*;

/// Supported icon glyphs in the Studio navigation and status chrome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IconKind {
    Overview,
    Explorer,
    Comparison,
    Findings,
    Quantum,
    Release,
    Policy,
    Verification,
    History,
    Search,
}

/// Renders a crisp 18x18 geometric SVG icon.
#[component]
pub(crate) fn NavIcon(kind: IconKind) -> Element {
    let path = match kind {
        IconKind::Overview => "M3 3h6v6H3zM11 3h6v4h-6zM11 9h6v8h-6zM3 11h6v6H3z",
        IconKind::Explorer => {
            "M10 2.5l6.5 3.75v7.5L10 17.5l-6.5-3.75v-7.5zM3.5 6.25L10 10l6.5-3.75M10 10v7.5"
        }
        IconKind::Comparison => "M7 4H4v12h3M13 4h3v12h-3M10 3v14",
        IconKind::Findings => "M10 3L2.5 16.5h15L10 3zM10 8v4M10 14.5h.01",
        IconKind::Quantum => {
            "M10 2.5L16.5 6.25v7.5L10 17.5 3.5 13.75v-7.5L10 2.5zM10 7v6M7 8.5l6 3M13 8.5l-6 3"
        }
        IconKind::Release => "M4 6.5L10 3l6 3.5v7L10 17l-6-3.5v-7zM4 6.5L10 10l6-3.5M10 10v7",
        IconKind::Policy => {
            "M10 2.5l6 2.5v4.5c0 3.9-2.55 6.95-6 8-3.45-1.05-6-4.1-6-8V5l6-2.5zM7.5 10l1.8 1.8L13 8"
        }
        IconKind::Verification => "M4 4.5h12v11H4zM7 9l2 2 4-4",
        IconKind::History => "M10 5v5l3.5 2M17 10a7 7 0 11-2.05-4.95",
        IconKind::Search => "M13.5 8a5.5 5.5 0 1 1-11 0 5.5 5.5 0 0 1 11 0zM12 12l5 5",
    };

    rsx! {
        svg {
            class: "nav-icon",
            width: "18",
            height: "18",
            view_box: "0 0 20 20",
            fill: "none",
            stroke: "currentColor",
            stroke_width: "1.6",
            stroke_linecap: "round",
            stroke_linejoin: "round",
            "aria-hidden": "true",
            path { d: path }
        }
    }
}
