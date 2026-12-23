# P2 handoff — first local slice

## Phase / requirement

Master Plan §6.3: extend static WASM analysis. This work does not close the outstanding P0/P1
Testnet, hosted CI, video or publication checks.

## Implemented

- `interface` reports added and removed WASM import module/name pairs in stable order and
  shows both Soroban pre-release markers. Existing version-1 report files remain readable.
- An added import, a missing protocol marker on either side or a changed/missing pre-release
  marker makes an otherwise compatible comparison `UNVERIFIED` (exit `5`). Known breaking
  changes still take precedence (exit `3`). Removing imports alone does not block compatibility.
- Regression coverage checks ordering, duplicate imports, missing metadata, pre-release drift,
  and JSON round-trip behavior.
- Added a checked-in [regression corpus](../fixtures/regression/README.md) for interface metadata
  and legacy policy storage. The inspector rejects duplicate Soroban version declarations instead
  of letting the last declaration win. Compiled-contract tests cover exact legacy layout,
  partial layouts, and guarded migration at both ends of the counter fixture range.
- Resolved core WASM import types before comparing them. Retained imports with different
  declarations or unresolved indexed reference types now require review (`UNVERIFIED`).
  Moving an otherwise identical function type to a different module-local index is not a change.

## Evidence and limitations

Local checks passed: formatting, all-features workspace Clippy, workspace docs, the protocol
`no_std` target check, both Stellar WASM builds, and `git diff --check`. Workspace tests:
**98 passed, 0 failed, 0 ignored**. Reproduce the focused regressions with
`cargo test --offline --locked -p chivyxgurad-runner`.

The comparison is read-only and conservative. It does not resolve all indexed reference
types, describe functions with more than 64 combined parameters and results, or prove host
linkage, semantic compatibility, or runtime behavior. The signed manifest and release gates
are unchanged.
No external service was contacted for acceptance and no transaction or deployment was submitted.

## Next smallest task

Add checked-in import-signature and export-signature cases to the regression corpus. Other P2
requirements, including contract-account integration, governance and monitoring, remain proposed.
