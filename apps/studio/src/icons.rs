//! Minimal geometric inline SVG icons and brand mark in a consistent 1.6px stroke system.

use dioxus::prelude::*;

/// Supported navigation and search icon glyphs in the Studio chrome.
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

/// Supported status and utility icons across panels, evidence rows, and pipelines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UiIconKind {
    Folder,
    Copy,
    Check,
    CheckCircle,
    ClockPending,
    AlertTriangle,
    ShieldCheck,
    ExternalLink,
    Close,
    Sliders,
    FileCode,
    FileText,
    Key,
    Receipt,
    Info,
    Layers,
}

/// Renders the original ChivyxGurad geometric brand mark: faceted obsidian prism and orbital arc.
#[component]
pub(crate) fn BrandMark() -> Element {
    rsx! {
        svg {
            class: "brand-mark",
            width: "28",
            height: "28",
            view_box: "0 0 28 28",
            fill: "none",
            "aria-hidden": "true",
            defs {
                linearGradient {
                    id: "cg-mark-lavender",
                    x1: "4",
                    y1: "4",
                    x2: "24",
                    y2: "24",
                    gradient_units: "userSpaceOnUse",
                    stop { offset: "0%", stop_color: "#C4B5FD" }
                    stop { offset: "100%", stop_color: "#8B5CF6" }
                }
                linearGradient {
                    id: "cg-mark-cyan",
                    x1: "24",
                    y1: "6",
                    x2: "6",
                    y2: "22",
                    gradient_units: "userSpaceOnUse",
                    stop { offset: "0%", stop_color: "#67E8F9" }
                    stop { offset: "100%", stop_color: "#22D3EE" }
                }
            }
            // Outer faceted shield hexagon
            path {
                d: "M14 2.5L23.5 7.75V20.25L14 25.5L4.5 20.25V7.75L14 2.5Z",
                fill: "#111629",
                stroke: "rgba(196, 181, 253, 0.34)",
                stroke_width: "1.25",
                stroke_linejoin: "round",
            }
            // Interlocking orbital arc
            ellipse {
                cx: "14",
                cy: "14",
                rx: "10.5",
                ry: "4.2",
                transform: "rotate(-28 14 14)",
                stroke: "url(#cg-mark-cyan)",
                stroke_width: "1.3",
                stroke_opacity: "0.85",
            }
            // Inner faceted core diamond
            path {
                d: "M14 7.5L19 14L14 20.5L9 14L14 7.5Z",
                fill: "#1A1833",
                stroke: "url(#cg-mark-lavender)",
                stroke_width: "1.35",
                stroke_linejoin: "round",
            }
            // Central quantum convergence point
            circle {
                cx: "14",
                cy: "14",
                r: "1.6",
                fill: "#67E8F9",
            }
        }
    }
}

/// Renders a crisp 16x16 geometric navigation SVG icon.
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
            width: "16",
            height: "16",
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

/// Renders a crisp 15x15 utility or status SVG icon.
#[component]
pub(crate) fn UiIcon(kind: UiIconKind, class: Option<String>) -> Element {
    let path = match kind {
        UiIconKind::Folder => {
            "M2.5 5.5A1.5 1.5 0 014 4h3.5l1.5 1.8H16A1.5 1.5 0 0117.5 7.3v7.2A1.5 1.5 0 0116 16H4a1.5 1.5 0 01-1.5-1.5v-9z"
        }
        UiIconKind::Copy => "M7 7h8.5v9.5H7zM4.5 13H4a1 1 0 01-1-1V4a1 1 0 011-1h8a1 1 0 011 1v.5",
        UiIconKind::Check => "M4.5 10.5l3.5 3.5 7.5-8",
        UiIconKind::CheckCircle => {
            "M10 17.5a7.5 7.5 0 100-15 7.5 7.5 0 000 15zM6.8 10.2l2.1 2.1 4.4-4.6"
        }
        UiIconKind::ClockPending => "M10 17.5a7.5 7.5 0 100-15 7.5 7.5 0 000 15zM10 6.2v4l2.6 1.6",
        UiIconKind::AlertTriangle => "M10 3.2L2.6 16.2h14.8L10 3.2zM10 8.2v3.6M10 14.1h.01",
        UiIconKind::ShieldCheck => {
            "M10 2.5l6 2.5v4.5c0 3.9-2.55 6.95-6 8-3.45-1.05-6-4.1-6-8V5l6-2.5zM7.5 10l1.8 1.8L13 8"
        }
        UiIconKind::ExternalLink => {
            "M11.5 3.5h5v5M16.5 3.5l-7 7M15.5 11.5v4a1 1 0 01-1 1h-10a1 1 0 01-1-1v-10a1 1 0 011-1h4"
        }
        UiIconKind::Close => "M5 5l10 10M15 5L5 15",
        UiIconKind::Sliders => "M3 6h14M3 14h14M7 3.5v5M13 11.5v5",
        UiIconKind::FileCode => {
            "M5.5 2.5h6l4 4v11h-10v-15zM11.5 2.5v4h4M8.5 10.5L7 12l1.5 1.5M11.5 10.5L13 12l-1.5 1.5"
        }
        UiIconKind::FileText => "M5.5 2.5h6l4 4v11h-10v-15zM11.5 2.5v4h4M7.5 10h5M7.5 13h5",
        UiIconKind::Key => {
            "M12.5 9.5a3.5 3.5 0 112.47-5.97A3.5 3.5 0 0112.5 9.5zM9.8 10.2L4 16v1.5h2v-1.5h1.5v-1.5H9l1.3-1.3"
        }
        UiIconKind::Receipt => {
            "M5 2.5h10v15l-1.8-1.2-1.6 1.2-1.6-1.2-1.6 1.2-1.6-1.2L5 17.5v-15zM7.5 7h5M7.5 10.5h5M7.5 14h3"
        }
        UiIconKind::Info => "M10 17.5a7.5 7.5 0 100-15 7.5 7.5 0 000 15zM10 9.5v4M10 6.5h.01",
        UiIconKind::Layers => "M10 3l7 3.8-7 3.8-7-3.8L10 3zM3 10l7 3.8 7-3.8M3 13.2l7 3.8 7-3.8",
    };
    let cls = class.unwrap_or_else(|| "ui-icon".to_owned());

    rsx! {
        svg {
            class: "{cls}",
            width: "15",
            height: "15",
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
