//! 3D-layered SVG quantum trust visualization for the Hybrid Authorization hero panel.

use chivyxgurad_verifier::CheckStatus;
use dioxus::prelude::*;

/// Visual verification state reflected by the hybrid authorization orbital assembly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrustAssemblyState {
    /// Both Ed25519 and ML-DSA-65 checks passed offline alongside policy binding.
    AuthorizedOffline,
    /// One or more cryptographic or binding checks failed.
    Rejected,
    /// Packet is incomplete or awaiting one of the hybrid signatures.
    Pending,
    /// No release packet is loaded.
    Dormant,
}

impl TrustAssemblyState {
    /// Derives assembly state directly from real verification check outcomes.
    pub(crate) fn from_checks(
        classical: Option<CheckStatus>,
        pq: Option<CheckStatus>,
        binding: Option<CheckStatus>,
    ) -> Self {
        match (classical, pq, binding) {
            (None, None, None) => Self::Dormant,
            (Some(CheckStatus::Fail), _, _)
            | (_, Some(CheckStatus::Fail), _)
            | (_, _, Some(CheckStatus::Fail)) => Self::Rejected,
            (Some(CheckStatus::Pass), Some(CheckStatus::Pass), Some(CheckStatus::Pass)) => {
                Self::AuthorizedOffline
            }
            _ => Self::Pending,
        }
    }
}

/// Renders the luminous translucent lavender + electric cyan toroidal orbital assembly
/// surrounding a tiny faceted obsidian cuboid core, with interlocking Ed25519 and ML-DSA-65
/// signature paths terminating at an understated lock/check terminal.
#[component]
pub(crate) fn HybridTrustVisualization(
    classical: Option<CheckStatus>,
    post_quantum: Option<CheckStatus>,
    policy_binding: Option<CheckStatus>,
) -> Element {
    let state = TrustAssemblyState::from_checks(classical, post_quantum, policy_binding);
    let stage_class = match state {
        TrustAssemblyState::AuthorizedOffline => "trust-viz-stage state-authorized",
        TrustAssemblyState::Rejected => "trust-viz-stage state-rejected",
        TrustAssemblyState::Pending => "trust-viz-stage state-pending",
        TrustAssemblyState::Dormant => "trust-viz-stage state-dormant",
    };

    let ed_chip_cls = chip_class(classical);
    let pq_chip_cls = chip_class(post_quantum);

    let (lock_stroke, lock_fill, lock_caption) = match state {
        TrustAssemblyState::AuthorizedOffline => {
            ("#34D399", "rgba(16, 40, 32, 0.72)", "Passed offline")
        }
        TrustAssemblyState::Rejected => ("#F87171", "rgba(44, 26, 35, 0.72)", "Rejected"),
        TrustAssemblyState::Pending => ("#F59E0B", "rgba(43, 34, 22, 0.72)", "Awaiting"),
        TrustAssemblyState::Dormant => ("#64748B", "rgba(15, 20, 34, 0.72)", "No checks"),
    };

    rsx! {
        div { class: "{stage_class}", "aria-label": "Hybrid Ed25519 and ML-DSA-65 cryptographic trust assembly",
            svg {
                class: "trust-viz-svg",
                view_box: "0 0 420 248",
                fill: "none",
                role: "img",
                "aria-hidden": "true",
                defs {
                    // Ambient radial depth centered on the obsidian core
                    radialGradient { id: "viz-ambient", cx: "50%", cy: "50%", r: "50%",
                        stop { offset: "0%", stop_color: "#8B5CF6", stop_opacity: "0.24" }
                        stop { offset: "45%", stop_color: "#22D3EE", stop_opacity: "0.10" }
                        stop { offset: "100%", stop_color: "#090B13", stop_opacity: "0" }
                    }
                    // Soft optical bloom for toroidal rings
                    filter { id: "torus-bloom", x: "-25%", y: "-25%", width: "150%", height: "150%",
                        feGaussianBlur { std_deviation: "3.5" }
                    }
                    filter { id: "core-bloom", x: "-40%", y: "-40%", width: "180%", height: "180%",
                        feGaussianBlur { std_deviation: "6" }
                    }
                    // Lavender translucent glass gradients (back vs front arc)
                    linearGradient { id: "torus-lav-back", x1: "110", y1: "55", x2: "290", y2: "185", gradient_units: "userSpaceOnUse",
                        stop { offset: "0%", stop_color: "#7C3AED", stop_opacity: "0.22" }
                        stop { offset: "50%", stop_color: "#A78BFA", stop_opacity: "0.34" }
                        stop { offset: "100%", stop_color: "#6D28D9", stop_opacity: "0.18" }
                    }
                    linearGradient { id: "torus-lav-front", x1: "100", y1: "75", x2: "300", y2: "175", gradient_units: "userSpaceOnUse",
                        stop { offset: "0%", stop_color: "#C4B5FD", stop_opacity: "0.82" }
                        stop { offset: "45%", stop_color: "#A78BFA", stop_opacity: "0.62" }
                        stop { offset: "100%", stop_color: "#7C3AED", stop_opacity: "0.78" }
                    }
                    // Electric cyan translucent glass gradients
                    linearGradient { id: "torus-cyan-back", x1: "110", y1: "185", x2: "290", y2: "55", gradient_units: "userSpaceOnUse",
                        stop { offset: "0%", stop_color: "#0891B2", stop_opacity: "0.20" }
                        stop { offset: "50%", stop_color: "#22D3EE", stop_opacity: "0.32" }
                        stop { offset: "100%", stop_color: "#0E7490", stop_opacity: "0.18" }
                    }
                    linearGradient { id: "torus-cyan-front", x1: "105", y1: "165", x2: "295", y2: "78", gradient_units: "userSpaceOnUse",
                        stop { offset: "0%", stop_color: "#A5F3FC", stop_opacity: "0.82" }
                        stop { offset: "50%", stop_color: "#22D3EE", stop_opacity: "0.64" }
                        stop { offset: "100%", stop_color: "#06B6D4", stop_opacity: "0.78" }
                    }
                    // Obsidian faceted cuboid core face gradients
                    linearGradient { id: "obsidian-top", x1: "178", y1: "98", x2: "218", y2: "124", gradient_units: "userSpaceOnUse",
                        stop { offset: "0%", stop_color: "#28314D" }
                        stop { offset: "55%", stop_color: "#151B2E" }
                        stop { offset: "100%", stop_color: "#0E1322" }
                    }
                    linearGradient { id: "obsidian-left", x1: "176", y1: "112", x2: "198", y2: "148", gradient_units: "userSpaceOnUse",
                        stop { offset: "0%", stop_color: "#16192C" }
                        stop { offset: "100%", stop_color: "#080A12" }
                    }
                    linearGradient { id: "obsidian-right", x1: "198", y1: "112", x2: "220", y2: "148", gradient_units: "userSpaceOnUse",
                        stop { offset: "0%", stop_color: "#121C2E" }
                        stop { offset: "100%", stop_color: "#070911" }
                    }
                    // Interlocking signature path gradients
                    linearGradient { id: "sig-path-ed", x1: "64", y1: "64", x2: "348", y2: "124", gradient_units: "userSpaceOnUse",
                        stop { offset: "0%", stop_color: "#C4B5FD", stop_opacity: "0.95" }
                        stop { offset: "65%", stop_color: "#8B5CF6", stop_opacity: "0.85" }
                        stop { offset: "100%", stop_color: "{lock_stroke}", stop_opacity: "0.95" }
                    }
                    linearGradient { id: "sig-path-pq", x1: "64", y1: "184", x2: "348", y2: "124", gradient_units: "userSpaceOnUse",
                        stop { offset: "0%", stop_color: "#67E8F9", stop_opacity: "0.95" }
                        stop { offset: "65%", stop_color: "#22D3EE", stop_opacity: "0.85" }
                        stop { offset: "100%", stop_color: "{lock_stroke}", stop_opacity: "0.95" }
                    }
                }

                // Subtle ambient glow
                circle { cx: "202", cy: "124", r: "118", fill: "url(#viz-ambient)" }

                // Subtle thin orbital traces & calibration ticks
                ellipse {
                    cx: "202",
                    cy: "124",
                    rx: "114",
                    ry: "46",
                    transform: "rotate(-16 202 124)",
                    stroke: "rgba(148, 163, 184, 0.16)",
                    stroke_width: "0.75",
                    stroke_dasharray: "2 5",
                }
                ellipse {
                    cx: "202",
                    cy: "124",
                    rx: "118",
                    ry: "42",
                    transform: "rotate(18 202 124)",
                    stroke: "rgba(148, 163, 184, 0.14)",
                    stroke_width: "0.75",
                    stroke_dasharray: "1 6",
                }
                circle {
                    cx: "202",
                    cy: "124",
                    r: "88",
                    stroke: "rgba(196, 181, 253, 0.09)",
                    stroke_width: "0.75",
                }

                // Back-half toroidal rings (behind core)
                g { transform: "translate(4, 0) rotate(-24 198 124)",
                    path {
                        d: "M 118 124 A 80 32 0 0 1 278 124",
                        stroke: "#8B5CF6",
                        stroke_opacity: "0.28",
                        stroke_width: "16",
                        stroke_linecap: "round",
                        filter: "url(#torus-bloom)",
                    }
                    path {
                        d: "M 118 124 A 80 32 0 0 1 278 124",
                        stroke: "url(#torus-lav-back)",
                        stroke_width: "11.5",
                        stroke_linecap: "round",
                    }
                    path {
                        d: "M 120 124 A 78 30.5 0 0 1 276 124",
                        stroke: "rgba(221, 214, 254, 0.30)",
                        stroke_width: "1.1",
                        stroke_linecap: "round",
                    }
                }
                g { transform: "translate(4, 0) rotate(24 198 124)",
                    path {
                        d: "M 118 124 A 80 32 0 0 1 278 124",
                        stroke: "#22D3EE",
                        stroke_opacity: "0.24",
                        stroke_width: "16",
                        stroke_linecap: "round",
                        filter: "url(#torus-bloom)",
                    }
                    path {
                        d: "M 118 124 A 80 32 0 0 1 278 124",
                        stroke: "url(#torus-cyan-back)",
                        stroke_width: "11",
                        stroke_linecap: "round",
                    }
                    path {
                        d: "M 120 124 A 78 30.5 0 0 1 276 124",
                        stroke: "rgba(165, 243, 252, 0.28)",
                        stroke_width: "1.1",
                        stroke_linecap: "round",
                    }
                }

                // Tiny inner halo behind obsidian cuboid
                circle {
                    cx: "202",
                    cy: "124",
                    r: "24",
                    fill: "rgba(167, 139, 250, 0.16)",
                    filter: "url(#core-bloom)",
                }

                // Tiny faceted obsidian cuboid core
                g { class: "obsidian-core", transform: "translate(4, 0)",
                    // Top diamond facet
                    polygon {
                        points: "198,99 220,111 198,123 176,111",
                        fill: "url(#obsidian-top)",
                    }
                    // Left vertical facet
                    polygon {
                        points: "176,111 198,123 198,149 176,137",
                        fill: "url(#obsidian-left)",
                    }
                    // Right vertical facet
                    polygon {
                        points: "220,111 198,123 198,149 220,137",
                        fill: "url(#obsidian-right)",
                    }
                    // Subtle inner facet refraction lines
                    path {
                        d: "M187 105L198 111.5L209 105M198 111.5V123",
                        stroke: "rgba(196, 181, 253, 0.26)",
                        stroke_width: "0.75",
                    }
                    // Specular cuboid edge highlights
                    path {
                        d: "M198 99L176 111L176 137L198 149L220 137L220 111Z",
                        stroke: "rgba(148, 163, 184, 0.36)",
                        stroke_width: "0.95",
                        stroke_linejoin: "round",
                    }
                    path {
                        d: "M176 111L198 123L220 111M198 123V149",
                        stroke: "rgba(103, 232, 249, 0.45)",
                        stroke_width: "0.95",
                        stroke_linejoin: "round",
                    }
                    // Center refraction pin
                    circle { cx: "198", cy: "123", r: "1.7", fill: "#E0E7FF", fill_opacity: "0.88" }
                }

                // Front-half toroidal rings (crossing in front of the obsidian cuboid core)
                g { transform: "translate(4, 0) rotate(-24 198 124)",
                    path {
                        d: "M 118 124 A 80 32 0 0 0 278 124",
                        stroke: "#8B5CF6",
                        stroke_opacity: "0.32",
                        stroke_width: "16",
                        stroke_linecap: "round",
                        filter: "url(#torus-bloom)",
                    }
                    path {
                        d: "M 118 124 A 80 32 0 0 0 278 124",
                        stroke: "url(#torus-lav-front)",
                        stroke_width: "12",
                        stroke_linecap: "round",
                    }
                    // Glass rim specular highlight
                    path {
                        d: "M 124 128 A 74 28 0 0 0 272 128",
                        stroke: "rgba(237, 233, 254, 0.72)",
                        stroke_width: "1.35",
                        stroke_linecap: "round",
                    }
                }
                g { transform: "translate(4, 0) rotate(24 198 124)",
                    path {
                        d: "M 118 124 A 80 32 0 0 0 278 124",
                        stroke: "#22D3EE",
                        stroke_opacity: "0.30",
                        stroke_width: "16",
                        stroke_linecap: "round",
                        filter: "url(#torus-bloom)",
                    }
                    path {
                        d: "M 118 124 A 80 32 0 0 0 278 124",
                        stroke: "url(#torus-cyan-front)",
                        stroke_width: "11.5",
                        stroke_linecap: "round",
                    }
                    // Glass rim specular highlight
                    path {
                        d: "M 124 128 A 74 28 0 0 0 272 128",
                        stroke: "rgba(207, 250, 254, 0.74)",
                        stroke_width: "1.35",
                        stroke_linecap: "round",
                    }
                }

                // Interlocking Ed25519 signature path (upper-left -> weaves through torus -> lock node)
                path {
                    d: "M 72 44 C 118 44, 148 82, 202 82 C 254 82, 282 115, 342 122",
                    stroke: "url(#sig-path-ed)",
                    stroke_width: "1.6",
                    stroke_linecap: "round",
                }
                circle { cx: "72", cy: "44", r: "3.2", fill: "#C4B5FD", stroke: "#090B13", stroke_width: "1.2" }

                // Interlocking ML-DSA-65 signature path (lower-left -> weaves through torus -> lock node)
                path {
                    d: "M 72 204 C 118 204, 148 166, 202 166 C 254 166, 282 133, 342 126",
                    stroke: "url(#sig-path-pq)",
                    stroke_width: "1.6",
                    stroke_linecap: "round",
                }
                circle { cx: "72", cy: "204", r: "3.2", fill: "#67E8F9", stroke: "#090B13", stroke_width: "1.2" }

                // Understated Lock / Check convergence terminal
                g { transform: "translate(342, 102)",
                    rect {
                        x: "0",
                        y: "0",
                        width: "44",
                        height: "44",
                        rx: "11",
                        fill: "{lock_fill}",
                        stroke: "{lock_stroke}",
                        stroke_opacity: "0.65",
                        stroke_width: "1.2",
                    }
                    // Lock shackle
                    path {
                        d: "M 16 18 V 14.5 A 6 6 0 0 1 28 14.5 V 18",
                        stroke: "{lock_stroke}",
                        stroke_width: "1.5",
                        stroke_linecap: "round",
                    }
                    // Lock body
                    rect {
                        x: "13",
                        y: "18",
                        width: "18",
                        height: "14",
                        rx: "3.5",
                        fill: "rgba(9, 11, 19, 0.72)",
                        stroke: "{lock_stroke}",
                        stroke_width: "1.35",
                    }
                    // Understated check or state mark inside lock body
                    if state == TrustAssemblyState::AuthorizedOffline {
                        path {
                            d: "M 18.2 25 L 20.8 27.5 L 25.8 22.4",
                            stroke: "{lock_stroke}",
                            stroke_width: "1.6",
                            stroke_linecap: "round",
                            stroke_linejoin: "round",
                        }
                    } else if state == TrustAssemblyState::Rejected {
                        path {
                            d: "M 19 22.5 L 25 28.5 M 25 22.5 L 19 28.5",
                            stroke: "{lock_stroke}",
                            stroke_width: "1.6",
                            stroke_linecap: "round",
                        }
                    } else {
                        circle {
                            cx: "22",
                            cy: "25",
                            r: "2.2",
                            fill: "{lock_stroke}",
                        }
                    }
                }
            }

            // Crisp, legible anchored captions for Ed25519, ML-DSA-65, and lock state
            div { class: "{ed_chip_cls} trust-caption trust-caption-ed",
                span { class: "trust-dot trust-dot-lav", "aria-hidden": "true" }
                span { "Ed25519 · {check_label(classical)}" }
            }
            div { class: "{pq_chip_cls} trust-caption trust-caption-pq",
                span { class: "trust-dot trust-dot-cyan", "aria-hidden": "true" }
                span { "ML-DSA-65 · {check_label(post_quantum)}" }
            }
            div { class: "trust-lock-label", "{lock_caption}" }
        }
    }
}

fn check_label(status: Option<CheckStatus>) -> &'static str {
    match status {
        Some(CheckStatus::Pass) => "Passed",
        Some(CheckStatus::Fail) => "Failed",
        _ => "Not checked",
    }
}

fn chip_class(status: Option<CheckStatus>) -> &'static str {
    match status {
        Some(CheckStatus::Pass) => "chip-pass",
        Some(CheckStatus::Fail) => "chip-fail",
        Some(CheckStatus::NotChecked) => "chip-pending",
        None | Some(_) => "chip-dormant",
    }
}
