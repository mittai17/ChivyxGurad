//! Read-only Dioxus dashboard for ChivyxGurad contract comparison and release verification.

mod app;
mod components;
mod export;
mod icons;
mod json_mini;
mod loader;
mod model;
mod screens;
mod trust_viz;

use std::ffi::OsStr;
use std::io::Write;
use std::path::Path;

use dioxus::prelude::*;

use crate::app::{StudioApp, StudioAppProps};
use crate::export::export_html;
use crate::model::{EvidenceInputs, Screen};

fn main() -> anyhow::Result<()> {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    if args.first().map(std::ffi::OsString::as_os_str) == Some(OsStr::new("--export-html")) {
        let input = args
            .get(1)
            .ok_or_else(|| anyhow::anyhow!("missing evidence path"))?;
        let output = args
            .get(2)
            .ok_or_else(|| anyhow::anyhow!("missing HTML output path"))?;
        anyhow::ensure!(args.len() == 3, "expected --export-html EVIDENCE NEW_HTML");
        let html = export_html(Path::new(input))?;
        std::fs::File::create_new(output)?.write_all(html.as_bytes())?;
        return Ok(());
    }

    let initial_inputs = parse_launch_inputs(&args)?;
    let props = StudioAppProps {
        inputs: initial_inputs,
        start_screen: Screen::Overview,
        preloaded: None,
    };
    LaunchBuilder::desktop()
        .with_context(props)
        .launch(launch_root);
    Ok(())
}

#[component]
fn launch_root() -> Element {
    let props: StudioAppProps = use_context();
    rsx! {
        StudioApp {
            inputs: props.inputs,
            start_screen: props.start_screen,
            preloaded: props.preloaded,
        }
    }
}

fn parse_launch_inputs(args: &[std::ffi::OsString]) -> anyhow::Result<EvidenceInputs> {
    let mut inputs = EvidenceInputs::default();
    let mut idx = 0;
    while let Some(arg) = args.get(idx) {
        let s = arg.to_string_lossy();
        match s.as_ref() {
            "--packet" | "--evidence" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| anyhow::anyhow!("missing value for {s}"))?;
                inputs.primary = val.to_string_lossy().into_owned();
                idx += 2;
            }
            "--interface" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| anyhow::anyhow!("missing value for --interface"))?;
                inputs.interface_report = val.to_string_lossy().into_owned();
                idx += 2;
            }
            "--events" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| anyhow::anyhow!("missing value for --events"))?;
                inputs.event_page = val.to_string_lossy().into_owned();
                idx += 2;
            }
            "--resources" => {
                let val = args
                    .get(idx + 1)
                    .ok_or_else(|| anyhow::anyhow!("missing value for --resources"))?;
                inputs.mldsa_resources = val.to_string_lossy().into_owned();
                idx += 2;
            }
            _ if s.starts_with('-') => {
                anyhow::bail!("unknown option: {s}");
            }
            _ => {
                anyhow::ensure!(
                    inputs.primary.is_empty(),
                    "unexpected extra positional argument: {s}"
                );
                inputs.primary = s.into_owned();
                idx += 1;
            }
        }
    }
    Ok(inputs)
}

#[cfg(test)]
mod tests;
