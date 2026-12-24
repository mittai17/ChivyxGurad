# What a ChivyxGurad release approval means

```mermaid
flowchart LR
  subgraph Local["Local review — off-chain"]
    A["Current and candidate WASM"] --> T["Differential fixture runner"]
    A --> M["Canonical ReleaseManifestV1 · 340 bytes"]
    T -->|"SHA-256 of report bytes"| M
    M --> E["Ed25519 signer"]
    M --> P["ML-DSA-65 signer"]
    E --> B["Packet · manifest, WASM, report, both signatures"]
    P --> B
  end
  subgraph Chain["Testnet — Stellar transaction and Soroban authorization"]
    B -->|"Manifest and both signatures; simulate before submission"| S["Separate Stellar account transaction authorization"]
    S --> G["demo-target · pinned policy, scope, freshness and native Ed25519 AND ML-DSA-65"]
    G -->|"Approved"| R["Install exact approved executable; record receipt and event atomically"]
    G -->|"Rejected"| N["No upgrade or new receipt"]
  end
  B --> V["Independent CLI verifier"]
  R -->|"Read-only RPC: final status, event, receipt and active scope"| V
  B -.-> U["Offline Studio · displays supplied evidence"]
```

Both release keys sign the **same canonical manifest bytes**, not the manifest digest or the outer transaction. The manifest binds the previous and candidate executable hashes, report hash, network, gate and target, target version, policy epoch, release sequence, expiry and expected signer identities. The chain checks the `Passed` verdict and both signatures under the pinned policy before invoking the executable update. The [wire format](../protocol.md#3-hybrid-signature-format--verification-rules) covers the exact bytes and verification rules. Native ML-DSA support is from [Stellar Protocol 30 / CAP-87](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0087.md); ML-DSA is specified in [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).

## What this does not prove

- **Approval is not test truth.** The chain authenticates the signed commitments; it does not rerun or judge the coverage of the local tests. The optional static interface report is a separate check, not behavioral or security proof.
- **Approval is not transaction authorization.** Protocol 30 native verification protects the contract-level release message. The demonstrated outer transactions use standard Stellar Ed25519 account authorization.
- **Approval is not perpetual enforcement.** The self-upgrading fixture can be replaced with authorized code that removes the guard. The separate `release-gate` reviewer approval path records an approval, not execution by the target.
- **Historical execution is not the current release.** Offline verification checks the packet, not ledger state; Studio displays local inputs only. Live verification requires the packet and matching active policy, executable, version and sequence as well as final transaction and receipt evidence. Case K superseded A; the dated [ledger recheck](../testnet.md#read-only-acceptance-recheck) is independent of the original CLI packet checks.

See the [full architecture](../architecture.md), [threat model](../threat-model.md), [known limitations](../limitations.md) and [dependency attribution](../../THIRD_PARTY_NOTICES.md).
