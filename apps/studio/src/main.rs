//! Read-only Dioxus dashboard for ChivyxGurad comparison and release verification.

use dioxus::prelude::*;

fn main() {
    dioxus::launch(app);
}

#[component]
fn app() -> Element {
    rsx! {
        main {
            h1 { "ChivyxGurad Studio" }
            p { "Read-only Soroban release verification workspace." }
        }
    }
}
