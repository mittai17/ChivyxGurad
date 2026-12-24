#!/usr/bin/env bash
# Build and compare the guarded counter fixtures without contacting Testnet.
set -euo pipefail
umask 077

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
out=$(mktemp -d "${TMPDIR:-/tmp}/chivyxgurad-demo.XXXXXXXX")
printf 'Local demo artifacts: %s\n' "$out"

cargo build --locked -p chivyxgurad-cli
cli="${CARGO_TARGET_DIR:-target}/debug/chivyxgurad"
wasm=chivyxgurad_demo_target.wasm

stellar contract build --locked --package chivyxgurad-demo-target --out-dir "$out/v1"
stellar contract build --locked --package chivyxgurad-demo-target \
  --features buggy-v2 --out-dir "$out/buggy"
stellar contract build --locked --package chivyxgurad-demo-target \
  --features corrected-v2 --out-dir "$out/corrected"

buggy_status=0
"$cli" compare --from "$out/v1/$wasm" --to "$out/buggy/$wasm" \
  --out "$out/buggy-report.json" || buggy_status=$?
if [[ $buggy_status -ne 3 ]]; then
  printf 'Expected the buggy comparison to exit 3; got %s\n' "$buggy_status" >&2
  exit 1
fi

"$cli" compare --from "$out/v1/$wasm" --to "$out/corrected/$wasm" \
  --out "$out/corrected-report.json"
"$cli" interface --from "$out/v1/$wasm" --to "$out/corrected/$wasm" \
  --out "$out/interface-report.json"
sha256sum "$out/v1/$wasm" "$out/corrected/$wasm" "$out/corrected-report.json"
printf 'Local evidence only; no Testnet calls or transactions.\n'
printf 'Open in Studio: cargo run --locked -p chivyxgurad-studio -- %q\n' "$out/corrected-report.json"
