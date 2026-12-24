# Two approvals, one release

```mermaid
flowchart TB
    A["Deployed V1 WASM + candidate V2 WASM"] --> B["Soroban differential runner → report bytes"]
    A --> M["340-byte canonical release manifest"]
    B --> M
    M --> E["Ed25519 release signature"]
    M --> P["ML-DSA-65 release signature"]
    E --> G["Soroban Protocol 30: require both signatures and policy binding"]
    P --> G
    T["Separate Stellar transaction authorization"] --> G
    G --> X["Guarded executable replacement + receipt"]
    M --> C["Portable release packet"]
    X --> L["Testnet transaction + receipt + active executable"]
    C --> V["Independent CLI verifier"]
    L --> V
    C --> S["Offline Studio and Ratatui inspection"]
```

The signature inputs are the same manifest bytes. It binds the candidate, report, network, target, policy epoch, sequence and expiry. Studio and Ratatui do not assert live ledger verification. The verifier needs an explicit live check to reconcile the transaction, receipt and active executable.

**Observed:** [V1 → corrected V2 on Testnet](https://stellar.expert/explorer/testnet/tx/4ce27d28cf7154439693bcd15e5613e5ba0f04418f20df87547da72f565baa12) preserved counter `2` at ledger `6405595`. Classical-only and replay negative cases were simulations, not sent transactions. A changed candidate byte was rejected offline.

**Limits:** The test report is an artifact commitment, not proof of test completeness. The outer transaction remains separate from contract-level hybrid approval. This demo is Testnet-only, unaudited, and not a general Soroban upgrade scanner. An authorized replacement can change the guard for future upgrades. [Public evidence and checksums](https://github.com/mittai17/ChivyxGurad/releases/tag/v0.1.0).
