# Local regression corpus

- `interface-metadata.json`: exact XDR payloads for minimal WASM custom sections.
  `expected` lists `[protocol, pre_release]`; an `error` lists the expected rejection reason.
  The harness builds the minimal WASM container in memory; it never executes it.
- `policy-storage.json`: field omissions applied to an initialized contract in a local
  Soroban test host. Read-only policy lookup must preserve storage unchanged. The two
  counter boundary cases run against compiled V1 and V2 using real hybrid approvals.

Run `cargo test --offline --locked -p chivyxgurad-runner`. All fixtures are local,
contain no private key material, and are not Testnet acceptance evidence.
