# ChivyxGurad — Master Product, Engineering & Hackathon Plan

**Tagline:** Trust every release. Verify every critical decision. Prepare for quantum.

**Hackathon:** Stellar Hacks: Full Orbit (December 2026)  
**Prepared for:** Giridharan  
**Plan date:** 22 December 2026 (India Standard Time)  
**Status:** Proposed design and implementation specification; no features, tests, deployments or partnerships are claimed complete.  
**Target:** Launch a credible, working Rust-native prototype with ₹0 additional cash expenditure, then develop it into an open-source post-quantum security and verifiable aerospace intelligence product.

**Revision:** Expanded to include three original aerospace research modules inspired by the repositories listed in Section 25. The original Stellar P0 scope remains mandatory. Aerospace features are proposed P1/P2 extensions, not implemented or flight-certified capabilities.

---

## Contents

1. Executive strategy and product decision
2. Hackathon requirements and eligibility
3. Problem statement, users and market
4. Post-quantum security: problem and solution
5. Differentiation and competitive research
6. Product features, scope and priorities
7. User journeys and use cases
8. Architecture and repository structure
9. Protocol, signing and contract design
10. Cryptographic key management and migration
11. Security and differential testing engine
12. API, CLI, SDK, CI and MCP
13. Dashboard and UI specifications
14. Threat model and security controls
15. Testing, metrics and acceptance criteria
16. AI development workflow and instructions
17. Hackathon development phases and dates
18. ₹0 budget and deployment strategy
19. Demo, pitch and submission
20. Judging strategy and final self-assessment
21. Roadmap, business model and market validation
22. Risks, limitations, decisions and fallbacks
23. Definition of done and final checklists
24. Research references
25. Aerospace Intelligence & Verifiable Evidence — ChivyxGurad Space

---

## 1. Executive strategy and product decision

### 1.1 What to build

ChivyxGurad is a **post-quantum-ready release authorization and assurance platform for Stellar Soroban smart contracts**. It links an exact candidate WASM binary and its test evidence to a release manifest, requires hybrid classical and post-quantum signatures, and enforces release approval in compatible smart contracts.

The first release should answer one question:

> How can a team safely authorize its next smart contract upgrade when AI-generated changes, software regressions and future cryptographic threats make ordinary release approval insufficient?

A developer runs tests on the current and proposed versions, obtains a review report, creates a signed release record, and attempts an upgrade. The smart contract verifies the configured authorization rules before applying the approved WASM. A verifier can independently check the resulting evidence against ledger data and the signed manifest.

The additional **ChivyxGurad Space** product line extends the shared signing, reproducibility and evidence verification infrastructure to research-grade conjunction assessment, credibility validation, space-weather-aware pass scoring and temporal collision-risk analysis. Section 25 defines the full aerospace modules, priority gates and limitations. In the hackathon, a small aerospace evidence demonstration is only a stretch goal after the Stellar release workflow is proven.

### 1.2 What makes it a product, not a demo

- A Rust core library that teams can integrate without using the UI.
- A working CLI for developers and CI environments.
- A real Soroban upgrade integration that refuses unapproved upgrades.
- A release verification interface for maintainers, reviewers and auditors.
- A modular signing layer designed to support future algorithm transitions.
- A reproducible example showing an unsuccessful unapproved attempt and a successful authorized upgrade.
- A foundation for a future cryptographic migration, governance and software supply-chain security product.

### 1.3 Product identity

| Item | Decision |
|---|---|
| Name | ChivyxGurad (provisional; check existing names before public branding) |
| Primary category | Post-quantum security and Stellar developer infrastructure; verifiable aerospace intelligence extension |
| Core innovation | Hybrid-signed release policies that bind security evidence to the exact upgrade artifact |
| Primary chain | Stellar / Soroban |
| Main language | Rust |
| Primary user | Smart contract maintainer |
| Secondary users | Security reviewer, release approver, auditor, AI coding platform, research satellite/ground-station teams |
| Interface | CLI plus Dioxus dashboard |
| MVP deployment | Stellar Testnet plus local or free static dashboard |
| License | Proposed Apache-2.0 or MIT, subject to dependency license review |
| Pricing | Free open-source MVP; no token sale, real-money transactions or paywall |

### 1.4 Design commitments

1. Prioritize a real end-to-end workflow over a large menu of incomplete modules.
2. Make Stellar indispensable to the upgrade authorization and public evidence workflow.
3. Use standardized cryptography and native verification, not invented algorithms.
4. Design for crypto-agility, not a promise that any algorithm will remain secure forever.
5. Do not introduce unrelated blockchain features merely to check technology boxes. Tie the space extension to verifiable scientific evidence, keeping its analytics off-chain.
6. Test both positive and negative cases. No fabricated security scores, adoption metrics or ledger activity.
7. Spend nothing beyond existing equipment, connectivity and AI access if possible.
8. If the hackathon's AI policy prohibits the intended development workflow, pause and seek clarification instead of submitting in violation.

**Success target:** a judge can reproduce the local tests, inspect a deployed contract and verify an approved release independently. There is no guaranteed hackathon win.

---

## 2. Hackathon requirements and eligibility

### 2.1 Confirmed and reported event details

As of 22 December 2026, the public event listings describe an online, open-theme hackathon for projects using Stellar. Registration is advertised as free, and submissions are scheduled for 14–29 December 2026. Developer tools are explicitly within the scope. The event celebrates the year's new Stellar capabilities, including post-quantum signature verification. [S1, S2]

| Prize place | Advertised award (USD equivalent, paid in XLM) |
|---|---:|
| 1 | $3,000 |
| 2 | $2,000 |
| 3 | $1,250 |
| 4 | $1,000 |
| 5 | $750 |
| 6–10 | $400 each |
| Total | $10,000 |

The reported judging weights are: product functionality 30, innovation 25, market fit 25, and code quality 20. A secondary listing reporting the rules also specifies public source, reproducible instructions, inspectable Stellar deployment evidence, and only work during the submission period being eligible for scoring. [S3] Treat the official rules and organizer clarification as authoritative.

**Important uncertainty:** The official DoraHacks detail and rules pages could not be retrieved in this research session. Do not treat the secondary rules summary as a final eligibility determination. The complete competitor list and event AI policy were not verified. One calendar listing reports a close at 20:00 UTC on December 29 (01:30 IST on December 30); the exact official cutoff and timezone must be checked on DoraHacks. [S4] Submit on December 28 IST if possible, not at the deadline.

### 2.2 Day-zero verification checklist

- [ ] Register and confirm individual/team eligibility, region, age, and relevant terms.
- [ ] Read the live rules, submission form, judging and prize payment conditions.
- [ ] Confirm the exact close time and time zone.
- [ ] Confirm whether AI-generated code, AI-assisted design and pre-existing templates/code are permitted; keep written organizer clarification if needed.
- [ ] Confirm permitted dependencies, open-source attribution, team size and any required proof of original work.
- [ ] Confirm which deployment evidence, demo video, repository and account details the form actually requires.
- [ ] Confirm any winner verification and applicable tax documentation conditions directly with organizers; prize acceptance is separate from development.
- [ ] Make the repository and commit new hackathon work only after eligibility is established; keep dates and authorship accurate.
- [ ] Inspect publicly visible BUIDLs and update COMPETITORS.md before locking the pitch.
- [ ] Join the official support community. Never send keys, passwords, seed phrases or money to unsolicited contacts.

**Organizer question template**

> Hi! I'm building a Rust developer tool that uses Protocol 30 ML-DSA verification to enforce a hybrid authorization policy for Soroban smart contract upgrades. Is this eligible for Full Orbit, including Testnet-only operation? Are AI coding agents permitted to generate most implementation code if I review, test, disclose their use and attribute dependencies? What are the exact submission deadline/time zone and required demo evidence? Thank you.

---

## 3. Problem statement, users and market

### 3.1 Primary problem

A smart contract is executable software whose state and public identity may persist through upgrades. A faulty or unauthorized release can change behavior without users changing the contract address. A maintainer needs to know that the candidate executable was reviewed, that expected behavior remains intact, and that only the intended release is authorized.

Current authorization, testing and provenance mechanisms often solve separate parts of that process. ChivyxGurad proposes a consistent contract upgrade workflow that joins them.

### 3.2 Problems and solutions

| ID | Real problem | ChivyxGurad response | Proof for judges |
|---|---|---|---|
| PR-01 | A new contract version breaks expected behavior | Reproducible before/after test scenarios | Report showing a property fails on a deliberately buggy fixture |
| PR-02 | An authorization key alone can approve changes | Require independently stored classical AND PQ signers | Classical-only request fails on Testnet |
| PR-03 | Reviewed binary differs from the binary being deployed | Bind the candidate WASM hash to the signed release manifest | Mutated manifest or substituted hash is rejected |
| PR-04 | Approvals are reused or applied to the wrong target | Network/contract binding, expiry, version and monotonic nonce | Replay or mismatched target test fails |
| PR-05 | Test reports or release records are modified | Sign evidence commitments and verify them against ledger records | Changed report no longer matches its commitment |
| PR-06 | Quantum-resistant migration is difficult | Inventory algorithms, hybrid policy and versioned key transition | Hybrid acceptance test; rotation migration demonstration if feasible |
| PR-07 | AI-produced code may introduce unnoticed regressions | Treat generated code as untrusted until tested and explicitly reviewed | Automated comparison and CI report |
| PR-08 | Security tools are disconnected from release execution | Integrate evidence, policy, approval and execution into a single workflow | Real approved upgrade preserves contract state |

### 3.3 User segments and jobs to be done

| Persona | Job | MVP value |
|---|---|---|
| Contract maintainer | Ship a compatible upgrade | CLI and verified status |
| Release/security reviewer | Approve precisely what was tested | Artifact hash, manifest and independent signing |
| Protocol governance operator | Restrict changes to approved releases | On-chain gate with policy and nonce |
| Auditor | Review what approval actually covered | Public evidence and reproducible report |
| AI coding agent developer | Validate a generated contract change before release | Machine-readable results and CI |
| Ecosystem maintainer | Adopt PQ techniques in an upgradeable system | Rust integration example and documentation |

**Beachhead market:** teams maintaining upgradeable Soroban contracts, not all software companies or all cryptocurrency holders. Start with developer tooling and expand only after evidence of demand.

### 3.4 Why now?

Stellar's recent contract-level post-quantum verification capability allows a team to enforce new signature rules without writing a custom cryptographic verifier inside WASM. [S5–S8] This is a compelling timing advantage. It also creates a need for good migration tooling and practical authorization patterns. The hackathon's open theme lets the project connect PQ verification with developer infrastructure, release governance and AI-assisted development.

No market size, revenue or customer adoption is established yet. Collect real interviews and test usage rather than presenting speculative numbers as facts.

---

## 4. Post-quantum security: problem and solution

### 4.1 Plain-English explanation

Traditional public-key signatures are designed around mathematical problems that sufficiently capable quantum computers could solve much faster than classical computers. This could undermine future authentication of software releases and other operations. No claim is made that today's quantum hardware can break the signing keys used in a real Stellar release.

ML-DSA is a standardized digital signature approach intended to resist known classical and quantum attacks. NIST finalized it in FIPS 204. [S9] A digital signature authenticates a signed message; it does not encrypt a file or prove that its code is free of bugs.

A hybrid policy requiring both an Ed25519 signature and an ML-DSA signature reduces reliance on either signature family's security assumptions, provided the implementation, policy, keys and surrounding network assumptions remain sound.

### 4.2 Stellar capability and boundary

Protocol 30 (Bell) includes CAP-87, allowing Soroban contracts to verify the three standardized ML-DSA parameter sets. The official upgrade guide records the November Mainnet activation and completed Testnet vote. SDK v30 documents the native Rust methods. [S5–S8]

| Parameter set | NIST category | Public key bytes | Signature bytes | Product choice |
|---|---:|---:|---:|---|
| ML-DSA-44 | 2 | 1,312 | 2,420 | Optional compact mode |
| ML-DSA-65 | 3 | 1,952 | 3,309 | MVP default |
| ML-DSA-87 | 5 | 2,592 | 4,627 | Optional higher category |

**Native verification is contract-level.** It is not equivalent to a quantum-resistant transaction envelope, an entirely quantum-resistant Stellar network or a guarantee of quantum-safe balances. Current transaction submission still uses the applicable Stellar transaction authorization. Stellar has separately announced plans for classic-account signers and subsequent migration; those are roadmap items, not MVP dependencies. [S6, S8]

### 4.3 Quantum product modules

| Module | What we produce | Priority |
|---|---|---|
| QuantumSign | Rust ML-DSA-65 key generation, signing and local verification; CLI | P0 |
| HybridAuth | Verification requiring BOTH Ed25519 and ML-DSA-65 on the same release manifest | P0 |
| QuantumGate | Soroban integration enforcing approvals when executing a WASM upgrade | P0 |
| QuantumProof | Portable signed manifest, report commitment and on-chain release record | P0 |
| QuantumScan | Inventory declared signing systems and flag compatibility/migration candidates | P1 |
| QuantumMigrate | Test and execute authorized key changes for integrated contracts | P1 |
| QuantumBench | Measure actual signature sizes, CPU, ledger resources, and fees | P1 |
| QuantumPolicy | Configurable roles, thresholds, expiry and policy versions | P0 fixed policy; P1 advanced |
| QuantumVerify | Independent, read-only release evidence viewer and SDK | P0 basic; P1 richer |
| QuantumAgility | Versioned algorithms with explicit supported policy combinations | P0 schema; P2 new algorithms |

### 4.4 Cryptographic selection

| Primitive | Use | Requirement |
|---|---|---|
| ML-DSA-65 | Post-quantum release signatures | Native Soroban v30 verification and compatible off-chain implementation |
| Ed25519 | Classical independent release signature | Strict verification using standard library/host implementation |
| SHA-256 | Candidate WASM and exact report bytes commitment | Align artifact identifiers with Stellar tooling; not an encryption primitive |
| Optional SHA-384 | Future stronger digest policy for non-WASM evidence | Versioned, reviewed format; no need for MVP |
| ML-KEM (FIPS 203) | Future encrypted key establishment between components | NOT a signing algorithm; not needed for public evidence |
| SLH-DSA (FIPS 205) | Future hash-based signature alternative | Only after verifier/platform feasibility is established |

Use a maintained implementation with the exact FIPS 204 pure ML-DSA message/context behavior supported by the host; verify published known-answer vectors, interoperability, dependency license, audit status and API. RustCrypto's ML-DSA library is a candidate, not a validated choice. Never implement lattice cryptography from scratch. A pure-Rust dependency is not automatically audited or compliance-certified.

### 4.5 Honest quantum threat demonstration

Use only disposable keys and project-owned Testnet fixtures.

1. Create independent Ed25519 and ML-DSA-65 demo keys.
2. Prepare one valid approved release and a second unapproved candidate.
3. Give the test operator access only to the dummy classical private key.
4. Request an upgrade with that classical signature and missing/invalid PQ evidence.
5. Show that the configured policy refuses it.
6. Sign the correct release with both authorized keys and show a successful upgrade.

This is a **simulated classical-key compromise**, not breaking Ed25519 with a real quantum computer. The PQ key protects this modeled path only if it remains secret, its algorithm is secure, and no alternate path bypasses the gate.

---

## 5. Differentiation and competitive research

### 5.1 What already exists

Do not claim to be the first PQ wallet, first PQ verification library, first smart contract scanner or first upgrade checker. Stellar native verification and existing products are evidence that the infrastructure is maturing.

| Existing ecosystem capability | What it addresses | ChivyxGurad positioning |
|---|---|---|
| Stellar Protocol 30 | Native ML-DSA verification | Use it to enforce actual release authorization |
| OpenZeppelin Stellar upgrade tools | Upgrade primitives and migration patterns | Integrate patterns; add artifact-bound hybrid approval |
| soroban-upgrades-cli | Read-only compatibility checks and review artifacts | Consume or complement compatible results; execute approved release |
| Stellar build verification / draft SEP-55 | Build provenance from WASM to source/workflow | Add release review and authorized execution; integrate attestation where practical |
| Scout/security scanners and fuzz tools | Finding selected contract security problems | Consume findings; don't rebuild a broad scanner unnecessarily |
| Quantum-ready wallets and custodians | Account/transaction authorization | Focus on software release lifecycle instead of payment wallets |

See [S10–S12]. These are **ecosystem comparisons, not a verified list of hackathon entrants**. Previous conversations identified possible payment-oriented submissions, but these are not a reliable or complete live field.

### 5.2 Competitor research task

Before implementation and again on December 27:

- Inspect the official BUIDL directory, public GitHub links and recent relevant project demos.
- Record only publicly available information for each project: name, source URL, category, working features, claimed vs. independently verified status, testnet evidence, technology and overlap.
- Compare exact use cases: PQ release signing, hybrid policy enforcement, state-preserving upgrade, evidence binding and verification UX.
- If another project targets the same niche, differentiate with the actual working enforcement/verification flow, interoperability, clear threat model or better developer UX.
- Never copy other projects' interfaces or implementations without permission and license compliance.
- Do not assume undisclosed submissions do not exist.

### 5.3 Value proposition against competing approaches

| Approach | Tests behavior | Binds binary | Hybrid PQ approval | Enforces upgrade |
|---|---|---|---|---|
| Standalone tests | Yes | Possibly | No by default | No by default |
| Build provenance | Not necessarily | Yes | Depends on signing | No by default |
| Existing upgrade analyzer | Selected checks | Yes | Not necessarily | Usually read-only |
| Native PQ primitive | No | Only if integrated | Possible | Possible |
| ChivyxGurad proposed MVP | Selected tests | Yes | Yes (AND policy) | Yes, for integrated fixture |

The novelty hypothesis is the **combination and product workflow**, not exclusive ownership of the underlying ideas. Reassess after actual competitor review.

---

## 6. Product features, scope and priorities

### 6.1 P0: mandatory hackathon vertical slice

Every P0 item must connect to the same functional demonstration. Implement the minimal version before expanding.

| ID | Feature | User-facing outcome / acceptance criterion |
|---|---|---|
| P0-01 | Rust CLI core | A clean machine can build and run the documented demo |
| P0-02 | Demo contract versions | V1, buggy V2, and corrected V2 built from original source; one persisted state value survives safe upgrade |
| P0-03 | Differential test report | Same explicit input scenario on independently initialized versions; report identifies one actual regression |
| P0-04 | Release manifest | Versioned byte representation binds all policy-relevant fields |
| P0-05 | Artifact integrity | Candidate WASM SHA-256 computed from exact uploaded bytes; substitution fails |
| P0-06 | Local signing | Generate and sign with Ed25519 plus ML-DSA-65 using verified libraries |
| P0-07 | On-chain hybrid gate | Missing, wrong or invalid signature fails; both valid signatures accepted |
| P0-08 | Anti-replay | Target binding, expiry, policy epoch and sequence enforce fail-closed behavior |
| P0-09 | Actual upgrade | Compatible fixture upgrades itself only after gate success; observe new version and preserved state |
| P0-10 | On-chain evidence | Emitted event and/or persisted bounded receipt includes manifest digest, WASM digest, release sequence and policy version |
| P0-11 | Independent verification | CLI checks signatures, evidence digests and applicable public ledger result |
| P0-12 | Minimal Dioxus dashboard | Real recorded/fetched evidence, blocked/approved status and verification links; no fake metrics |
| P0-13 | README, deployment proof and demo | Public code, instructions, release/contract/transaction identifiers, caveats, 3-minute video |
| P0-14 | Automated tests and CI | Tests cover critical positive and negative cases |
| P0-15 | AI and dependency disclosure | As-required provenance, licenses, credits and limitations |

### 6.2 P1: only if P0 is green

- Real read-only WASM interface compatibility check with report of changes.
- Integrate existing upgrade analysis or provenance output rather than duplicate it.
- Multiple storage-state migration fixtures and property-based scenario generators.
- Distinct independent reviewer attestation and configurable reviewer threshold.
- Authenticated key revocation and rotation with policy epoch increment.
- Explicit release freeze/unfreeze under hybrid control.
- Cryptographic inventory and meaningful readiness states (supported, configured, verified, unknown, not supported).
- Compare native ML-DSA-44/65/87 resource usage where runtime limits permit.
- CLI JSON output and machine-readable exit codes; GitHub Actions example.
- Public read-only dashboard hosted on a free static service.
- Export signed portable release packet in deterministic format.
- Ledger event indexing with cursor, final-status handling and retry logic.
- SDK example showing how an external contract integrates the gate.

### 6.3 P2: post-hackathon platform

- More extensive static analysis, fuzz corpus and state migration testing.
- Contract-account authorization integration and migration for opted-in accounts.
- Multi-party governance, safe key recovery and timelocks.
- Offline signing UX, hardware-backed devices when compatible, enterprise KMS adapters.
- MCP integration for AI tools: propose, test, verify, inspect; never silently approve.
- Portable signed SBOM and build attestations using established formats.
- Continuous monitoring for observed vs. approved code, key policy changes and expiry.
- Cryptography policy profiles and additional standardized algorithms when supported.
- Private evidence commitments and carefully specified ZK predicates.
- Self-hosted server, organization RBAC, audit export, incident response.
- Additional chains and general software/WASM release signing.

### 6.4 Explicitly out of scope

No crypto trading, asset issuance, token economics, payment/revenue collection, real asset custody, new cryptographic algorithms, production security guarantees, real quantum key-breaking claims, arbitrary contract upgrade control, or general-purpose AI vulnerability detection. No spending on paid APIs, hosting or real network fees for the MVP. No operational satellite collision avoidance, real spacecraft command/control, or flight-certified claims. Conjunction, weather and AI features defined in Section 25 are research-only extensions, not additional P0 requirements.

---

## 7. User journeys and use cases

### 7.1 Maintainer workflow

1. Register a demo/owned contract ID and network in a local project configuration.
2. Select the current artifact and proposed candidate.
3. Run deterministic tests; review differences, expected behavior and limitations.
4. Fix an unexpected regression, rebuild, rerun and select the final artifact.
5. Prepare a versioned manifest containing the exact binary digest and test report commitment.
6. Obtain signatures from authorized classical and PQ signing keys. For P0, use separately stored disposable demo keys and an explicit review step.
7. Simulate a release transaction; inspect resource limits and expected changes.
8. Submit to Testnet with a separate funded demo transaction identity.
9. Wait for final success/failure, fetch the ledger record and verify code identity/version.
10. Export the evidence and show it in the dashboard.

### 7.2 Reviewer workflow

- Inspect project source commit, pinned build workflow, test scenarios and results.
- Compare the exact candidate digest from build to proposal.
- Decide whether identified behavior changes are intended; explicitly reject unreviewed failures.
- Sign only a correctly structured manifest for the selected target. Do not allow a web server to hold a real maintainer's keys.
- Verify the final receipt and document what was reviewed.

### 7.3 Public verifier workflow

- Import a portable release packet or ID.
- Read network, contract ID, algorithm, policy epoch, artifact hash, evidence availability and ledger status.
- Recompute all locally available digests and verify signatures against authoritative key policy data for the release.
- Clearly show historical approval vs. current observed executable; a past valid release may no longer be running.
- Display unknown/incomplete verification when evidence or historical policy is unavailable.

### 7.4 Example story

A fictional access-control contract stores a counter and has an authorized update operation. A proposed V2 accidentally changes allowed update behavior. A deterministic test catches the regression. The maintainers select the corrected candidate, authorize its exact bytes with both signatures, and execute an upgrade. A classical-only request, altered artifact request and replay all fail. The final version is updated and the counter is preserved.

Use a toy contract with no real assets, no third-party targets and only test identities.

---

## 8. Architecture and repository structure

### 8.1 System design

```mermaid
flowchart TD
    DEV[Developer / AI-assisted coding] --> BUILD[Build exact candidate WASM]
    BUILD --> TEST[Rust differential runner]
    TEST --> REPORT[Deterministic evidence packet]
    REPORT --> PREP[Canonical release manifest]
    PREP --> CLASSICAL[Independent Ed25519 approval]
    PREP --> PQ[Independent ML-DSA approval]
    CLASSICAL --> PACK[Signed release packet]
    PQ --> PACK
    PACK --> RPC[Simulation and Testnet transaction]
    RPC --> GATE[Soroban hybrid release policy]
    GATE -->|Reject| FAIL[Failed release shown]
    GATE -->|Valid| UPGRADE[Integrated contract upgrades itself]
    UPGRADE --> RECEIPT[Ledger event / release receipt]
    RECEIPT --> VERIFY[CLI and Dioxus verifier]
    REPORT --> VERIFY
```

Trust boundary: the chain enforces declared cryptographic and state conditions. It does not execute the off-chain tests or independently establish their truth. A reviewer trusts and inspects the test execution environment. For P1, add an independently authenticated verifier role binding its own report statement to the same artifact.

### 8.2 Recommended stack

| Layer | Primary technology | Notes |
|---|---|---|
| Core and host tools | Rust stable, Cargo | Pin toolchain and compatible dependency versions |
| Contract | soroban-sdk 30.x-compatible stable | Confirm target, RPC/CLI and test environment support |
| PQ off-chain | FIPS-compatible Rust ML-DSA library | Interoperability first |
| Classical signatures | ed25519-dalek candidate | Standard library/host verification |
| Secret handling | zeroize, audited OS-backed/random APIs | Not a substitute for secure key storage |
| CLI | clap, serde | Typed commands and JSON |
| WASM metadata | wasmparser, Stellar spec/XDR tooling | Validate actual format for pinned SDK |
| Tests | soroban-sdk test utilities, proptest | Real fixtures, deterministic seed capture |
| RPC | Stellar CLI integration initially; Rust client/RPC as needed | Avoid building a complete SDK under deadline |
| Hashing | sha2 | Stable exact-byte hashes |
| Frontend | Dioxus (web or desktop) | User has relevant experience; read-only first |
| Backend | Axum + Tokio | Optional P1; not required for P0 local/portable workflow |
| Database | SQLite + SQLx | Optional cache/index, never sole trust authority |
| CI | GitHub Actions | Verify free quota, pin third-party steps, no signing secrets |
| Documentation | Markdown, Mermaid, sample configs | Reproducibility and honest limitations |

### 8.3 Workspace

```text
chivyxgurad/
├── Cargo.toml
├── Cargo.lock
├── rust-toolchain.toml
├── README.md
├── AGENTS.md
├── LICENSE
├── SECURITY.md
├── THIRD_PARTY_NOTICES.md
├── apps/
│   ├── cli/
│   ├── studio/               # Dioxus read-only dashboard first
│   └── server/               # P1 only if necessary
├── crates/
│   ├── protocol/             # canonical encoding, shared constants
│   ├── crypto/               # off-chain signing and verification
│   ├── evidence/             # report, manifest and receipt formats
│   ├── runner/               # deterministic contract scenarios
│   ├── stellar/              # RPC/CLI adapter and transaction status
│   ├── verifier/             # independent validation
│   ├── analysis/             # P1 WASM/spec comparison
│   ├── storage/              # P1 cache/index
│   ├── sdk/                  # P1 public client facade
│   └── mcp/                  # P2
├── contracts/
│   ├── guard-interface/      # no_std policy types; shared test vectors
│   ├── release-gate/         # immutable policy gate if separate
│   └── demo-target/          # V1 and two V2 variants / fixtures
├── examples/
│   ├── demo-project/
│   └── release-packets/      # public demo signatures only; no private keys
├── fixtures/
│   ├── manifests/
│   ├── reports/
│   └── test-vectors/
├── scripts/
│   ├── demo.sh
│   ├── deploy-testnet.sh
│   └── verify-demo.sh
├── docs/
│   ├── architecture.md
│   ├── protocol.md
│   ├── threat-model.md
│   ├── crypto.md
│   ├── testnet.md
│   ├── limitations.md
│   ├── competitors.md
│   ├── decisions/
│   └── submission/
└── .github/workflows/
    ├── ci.yml
    └── build.yml
```

Use a small number of crates at first. Split further only when real interfaces justify it. Keep host dependencies outside the no_std contract target; do not compile a full off-chain ML-DSA signing stack into contract WASM.

---

## 9. Protocol, signing and contract design

### 9.1 Release manifest

Define a single canonical, versioned binary schema shared by the signer, verifier and contract. JSON is a human-readable view, not the signed encoding unless a rigorously specified canonicalization is selected. A simple manually specified fixed-width/length-prefixed encoding or a documented deterministic XDR schema is acceptable with cross-implementation fixtures.

| Field | Purpose |
|---|---|
| Format/domain/version | Prevent cross-protocol and schema-confusion signatures |
| Network identifier | Prevent cross-network replay; derive/check against actual network configuration |
| Gate identifier | Bind to configured authorization mechanism |
| Target contract identifier | Prevent approval reuse for another contract |
| Expected previous executable or tracked approved digest | Prevent stale upgrade proposals; define exactly how verified |
| New WASM hash | Bind authorization to the exact candidate executable |
| Test-report hash | Commit to exact evidence bytes |
| Source commit / build metadata commitment | Reproducibility; informational unless explicitly checked |
| Evidence verdict / review claim | Claim by signers; not independently proven on-chain |
| Policy epoch or policy hash | Bind to currently applicable authorization |
| Release sequence | Monotonic anti-replay value |
| Expiration ledger sequence | Bound authorization lifetime with unambiguous units |
| Signer identifiers or configured role IDs | Bind key selection explicitly; never accept arbitrary supplied public keys |
| Operation type | Distinguish upgrade approval from key rotation or administrative actions |

For variable-length values, specify maximum lengths, encoding, normalization rules and unambiguous length prefixes. Keep manifest size bounded. Record signature algorithm, public-key fingerprint and separate signature bytes in the release packet. Never sign a mutable URL or a report title alone.

### 9.2 Signed message and interoperability

- Define a stable domain such as CHIVYXGURAD/RELEASE/V1 and an encoding specification.
- Produce exactly the same canonical message bytes on native Rust and Soroban.
- Use the FIPS 204 pure-mode ML-DSA context convention consistently; avoid accidentally using prehash mode, double-hashing or inconsistent contexts. Protocol 30 supports a context of up to 255 bytes; empty context is acceptable if the signed message itself contains domain separation.
- For the MVP, construct a bounded canonical message; use the native contract verifier on that same complete message as signed off-chain.
- Use the versioned signing scheme with strict Ed25519 verification of the corresponding message.
- Do not accept a supplied digest without reconstructing or strictly checking the message to which it refers.
- Check known answer vectors, wrong message/context, invalid encoding, wrong signatures, algorithm substitution and wrong lengths.

The documented SDK functions include `env.crypto().ml_dsa_65_verify(...)` and the equivalent 44/87 variants. Invalid signatures trap; design expected error handling around the actual host and RPC response semantics. [S7, S8] An invalid verification must never lead to a success branch.

### 9.3 On-chain policy

MVP policy: **one authorized classical signature AND one authorized ML-DSA-65 signature**, both covering the same canonical release message. This is a hybrid dual-algorithm approval, not threshold ML-DSA or MPC.

Suggested conceptual functions (not asserted as compilable API):

```text
initialize(owner policy keys, approved target, initial version, initial sequence)
policy() -> current public policy and version
approve_and_execute(manifest, classical_sig, pq_sig)
release_receipt(release_seq) -> bounded public record if retained
```

The target must execute only the exact authorized executable hash. Depending on SDK feasibility and complexity, implement one of these sound patterns:

1. **Minimal P0:** a self-upgrading example contract with a hybrid-policy module in its upgrade path. Each allowed candidate must preserve the guard. The gate is enforced by the contract's existing code; a malicious, duly approved new executable could remove it. Make this limitation explicit.
2. **P1 stronger separation:** a fixed, non-upgradeable authorization/registry contract, with integrated upgradeable application code that consults it through the intended authorized call path. Verify caller/target binding and use one atomic execution flow. Even a separate gate cannot prevent an approved mutable target from replacing its own logic with code that ignores the gate.

Do not create a public function that simply approves a digest and lets the caller apply any binary later. Do not claim the gate can control unrelated contracts. Restrict any administrative key changes, bypasses, emergency paths and initialization before deploying.

### 9.4 Proposed execution algorithm

The following is specification pseudocode, not an SDK implementation:

```text
load initialized policy
enforce not frozen, supported format and operation
validate bounded canonical manifest and signature shapes
check actual network, gate, target and expected policy epoch
check expected previous approved digest / version and next sequence
check expiry against ledger sequence
lookup pinned, active keys by configured role
verify classical signature
verify native ML-DSA-65 signature
validate evidence claim and configured required review fields
apply exact candidate hash to current contract executable
store next sequence and approved digest; emit successful release receipt
ensure all changes are atomic on failure
```

For the self-upgrade fixture, use the SDK's actual supported current-contract upgrade interface and verify observed executable identity after success. Stellar documents `update_current_contract(ContractExecutable::Wasm(...))` for current SDKs, with older variants deprecated. [S10] The constructor does not rerun on upgrade. Preserve storage schema and guard behavior across versions; verify initialization cannot be repeated.

If the upgrade operation and evidence update cannot be safely composed atomically, redesign the contract flow and document the distinction between approval and execution rather than claiming they are atomic.

### 9.5 Evidence model

Portable release packet:

```text
manifest.bin
manifest.json                 # human-readable representation
report.json                   # exact bytes hashed by manifest
candidate.wasm                # or verifiable digest-addressed retrieval
classical-signature.bin
pq-signature.bin
policy-public.json            # public signer and policy metadata
receipt.json                  # network, ledger, tx hash, status, identifiers
build-info.json
```

Do not commit private keys, secrets, access tokens or personal information. Verify downloaded packet components with size limits. A missing report means only partial verification is possible.

On-chain: store the minimum necessary state plus events/receipt commitments. Keep large evidence offline. Handle ledger storage TTL, historical data availability, Testnet reset and event retention. For the demo, export receipt and provide a reproducible re-deployment path. Do not claim perpetual off-chain report availability.

---

## 10. Cryptographic key management and migration

### 10.1 MVP key lifecycle

- Generate keys locally using a supported cryptographically secure random source.
- Use separate disposable classical and PQ key files with restrictive permissions. Keep secret material out of SQLite, frontend state, logs, CI artifacts, demos and Git.
- Store public keys and key IDs in the configured policy. Verify that the keys used to sign correspond to that policy.
- Prefer password-encrypted key containers if a reviewed implementation fits; otherwise make the demo-only unencrypted local key storage limitations explicit, use restricted access and delete after testing.
- Signing is a deliberate local action; a readonly UI and API cannot sign, submit or rotate keys silently.
- Make separation of keys and operators an architectural objective. Two keys stored in the same compromised process do not provide independent operational protection.

### 10.2 Rotation/revocation plan (P1)

Key changes require current hybrid approval, a separate operation domain and explicit policy epoch update. Change proposals bind the old/new key identifiers, intended target and expiry. Old approvals become invalid under the new epoch. Capture historical policy evidence for independent audit.

Handle loss of a key by a clearly documented recovery strategy or fail closed. Do not introduce an insecure classical-only recovery bypass for PQ enforcement. If the demo policy intentionally does not support recovery, state this plainly. Production deployments require separately reviewed recovery and governance.

### 10.3 Migration product (future)

1. Inventory cryptographic algorithms, contract types and authorization dependencies.
2. Classify supported, unsupported and unknown configurations without absolute safety scores.
3. Simulate migration on fixtures or opted-in test deployments.
4. Introduce hybrid policies for compatible applications.
5. Validate operational key separation, rotation, rollback and approvals.
6. Migrate to new account-layer features only when released and independently verified.
7. Re-assess algorithms as standards and research evolve.

---

## 11. Security and differential testing engine

### 11.1 MVP testing method

Use actual fixture contracts and deterministic scenarios, not a fabricated risk score or LLM claim.

- Build V1 and both V2 candidates with pinned toolchain.
- Register each version in isolated equivalent test environments.
- Initialize matching state and relevant identities through public test interfaces.
- Invoke the same supported scenarios and compare return values, errors, events, observed state and authorization outcomes where feasible.
- Specify expectations explicitly. Some version differences are intentional; use rule/invariant definitions to distinguish them.
- Report PASS, FAIL, SKIP or ERROR per scenario. ERROR and unexplained missing checks must not become PASS.
- Preserve exact fixture version, build hashes, seeds, commands and test runner version.
- Test the actual upgrade of V1 state to the approved V2, not only fresh initialization comparison.

Example invariants: correct access-control behavior, expected state preservation, allowed state transition, rejected unauthorized input, no unintended return-value changes in the selected function.

Use authorization mocks only for narrowly documented local unit tests. Negative authorization tests and actual Testnet end-to-end tests must exercise real policy signatures. Local test environments are not equivalent to production mainnet execution.

### 11.2 P1 analyzers

| Analyzer | Scope |
|---|---|
| Spec comparison | Function names, inputs/outputs and exposed types from decoded Stellar contract spec |
| Storage compatibility | Explicit schema definitions/history and migration fixtures; static inference may be incomplete |
| Property testing | User-defined invariants, bounded input generators, reproducible failures |
| Resource comparison | Report only measured CPU/memory/fees under recorded environment |
| Provenance adapter | Ingest attestation and verify supported signatures, not merely parse claims |
| Findings adapter | Normalize selected existing scanner results to report schema |

Do not execute untrusted third-party repositories or builds in a process with user signing keys, network credentials or unrestricted host access. For the hackathon, accept only curated project-owned fixtures. Later add isolated workers, resource limits and carefully scoped network access for untrusted analysis.

### 11.3 Report fields

- Runner version, exact old/new artifact SHA-256 values and test suite hash.
- Source/build references, toolchain, dependency lock digest, environment and timestamps where useful.
- Scenario identifiers, input description, expectation, actual result and status.
- Explicit coverage and skipped-check list.
- Verdict based on documented rules and overall execution completion.
- Exact report byte hash for the manifest.

A developer can produce a fraudulent report off-chain. The contract verifies the authorized signed statement and evidence commitment, not the truth of every test. Independent reviewers, controlled CI and stronger attestations improve trust, but do not replace a security audit.

## 12. API, CLI, SDK, CI and MCP

### 12.1 CLI design

These are target commands for the implementation, not existing or tested commands. Choose final names consistently and keep README examples synchronized.

```bash
chivyxgurad init --network testnet
chivyxgurad keys generate --algorithm ed25519 --out ./local-keys
chivyxgurad keys generate --algorithm ml-dsa-65 --out ./local-keys
chivyxgurad compare --from ./v1.wasm --to ./v2.wasm --suite ./suite.json
chivyxgurad release prepare --project ./chivyxgurad.toml --report ./report.json
chivyxgurad release sign --manifest ./manifest.bin --key ./local-keys/classical.key
chivyxgurad release sign --manifest ./manifest.bin --key ./local-keys/pq.key
chivyxgurad release simulate --packet ./release-packet
chivyxgurad release execute --packet ./release-packet --network testnet
chivyxgurad verify --packet ./release-packet --network testnet
chivyxgurad demo
```

CLI requirements:

- Use typed arguments, help text, safe defaults and opt-in transaction submission.
- Distinguish exit success, policy/test rejection, malformed input, network failure and incomplete evidence.
- Provide structured JSON output in supported commands. Never emit success for a pending or failed transaction.
- Print network, contract ID, current/proposed digests and fee estimate before an explicit submit.
- Default to Testnet and curated fixtures. Reject unknown network/target combinations rather than silently using Mainnet.
- Never print secret keys. Avoid passing secrets through shell arguments, URLs or environment variables where possible.
- For demos and CI, generate ephemeral signing files only in protected local/temporary directories.

### 12.2 Optional backend API (P1)

Local UI can initially consume exported packets and ledger results. Introduce Axum only when it improves the product. Suggested endpoints:

| Method/path | Purpose |
|---|---|
| GET /health | API health |
| GET /v1/projects | Project metadata |
| GET /v1/contracts/{id} | Network and observed contract information |
| POST /v1/analyses | Start permitted fixture comparison |
| GET /v1/analyses/{id} | Actual process status and report |
| GET /v1/releases/{id} | Manifest and public approval data |
| POST /v1/verify | Verify a supplied public evidence packet |
| GET /v1/releases/{id}/receipt | Known ledger receipt and freshness |
| GET /v1/policies/{id} | Read public policy metadata |

No unauthenticated endpoint should sign, change policy or broadcast upgrades. Bind local development services to localhost by default. If exposed publicly, implement input limits, authorization, request rate limits and restricted job execution. Keep signing separate from the web backend.

### 12.3 Optional database model

| Entity | Key fields |
|---|---|
| projects | id, name, network, repository |
| contracts | project_id, address, observed_artifact_hash, observed_ledger |
| artifacts | hash, size, source_commit, toolchain |
| analyses | artifact hashes, report hash, status, created_at |
| policies | address, epoch, public key identifiers, supported algorithm, observed ledger |
| proposals | manifest hash, sequence, expiry, policy epoch, status |
| signatures | manifest hash, signer id, algorithm, public signature |
| receipts | transaction hash, ledger, manifest hash, observed final status |
| events | ledger cursor, event identifier, kind |

Local storage is a cache and workflow index, not authoritative on-chain proof. No private keys in tables.

### 12.4 Developer SDK and CI

Rust SDK should expose typed functions such as canonical manifest encoding, artifact hashing, signing/verification adapter, packet validation and contract integration examples. Favor reusable library code over shell-only logic.

CI stages: formatting, linting, unit tests, contract tests, build exact WASM, generate report, optional verified provenance, publish public artifacts. Protect CI from untrusted event contexts and restrict permissions. CI should not receive persistent release-signing private keys; signing approval remains an explicit trusted step.

### 12.5 AI-agent MCP (P2)

Read-only or proposal tools:

- list_contracts
- compare_versions
- run_approved_fixture_tests
- prepare_release_manifest
- verify_release_packet
- inspect_policy

Agent-generated proposals are untrusted. Exclude signing, key export, policy rotation and automatic transaction authorization from default MCP capabilities. Sensitive actions require explicit authorized approval outside the agent.

---

## 13. Dashboard and UI specifications

Design a modern, restrained developer-security workspace, responsive on desktop and tablet. Use a dark/light neutral palette, one accent color, meaningful status colors with text labels, accessible contrast and real content. Avoid crypto-market visuals, decorative charts and enormous empty panels. Use actual recorded or fetched data; label examples as sample data.

### 13.1 Hackathon screens

| Screen | Features | Real data required |
|---|---|---|
| Overview | Network, contract identifier, active signer algorithms, actual release history, latest verification | Policy/receipt packet |
| Contract comparison | Old/new digest, code/version, test list, changed outcomes, report download | Actual runner output |
| Release detail | Manifest fields, exact digests, signature status, policy epoch, expiry, rejected/approved status | Signed packet and final ledger result |
| Verification | Import packet, recompute hashes, check signatures, display chain evidence with completeness | Verifier output |
| Quantum center (compact) | Explain current hybrid configuration, supported algorithms and boundary of PQ protection | Actual policy info |

These can be one routed Dioxus app with two core pages (comparison and release verification) if time is short. Make CLI the primary functional path.

### 13.2 Future screens

Key management (public metadata; signing locally), policy configuration, migration readiness, contract inventory, monitoring/incident timeline, integrations, audit export and organization settings. Aerospace screens: conjunction and credibility labs, pass quality and space weather, temporal risk research and signed report verification (Section 25.11).

### 13.3 Status design

Define statuses once and use them consistently:

- **Draft**: unsigned manifest.
- **Tests failed**: observed test failures.
- **Awaiting approvals**: no complete required hybrid pair.
- **Ready**: signatures and local validation pass; not yet executed.
- **Submitted**: transaction hash known, result not final.
- **Rejected**: policy or transaction failed, with truthful reason.
- **Executed**: chain confirms success.
- **Verified**: independent verifier confirms the declared evidence checks.
- **Incomplete / Unknown**: unavailable packet, unsupported policy or stale ledger evidence.
- **Superseded**: historical release is no longer the observed executable.

Explicitly distinguish a release authorization from a passed security audit. Do not use labels such as "100% secure", "quantum-proof", "audit certified" or "guaranteed safe".

### 13.4 UI acceptance tests

- A user opens a real failed report and understands which scenario failed.
- Real release IDs, digest prefixes, full copyable values and transaction links are available.
- An invalid packet displays a failed or incomplete status, never a verified badge.
- Pending and network failure are handled without false success.
- Keyboard navigation, responsive layout, text contrast and clear errors work.
- No exposed private key, destructive one-click action or fictional chart.
- Document which pages are local-only and which are deployed publicly.

---

## 14. Threat model and security controls

### 14.1 Assets and assumptions

Protect upgrade authorization, key policy state, artifact identity, verification results and availability of public evidence. Assume the current integrated contract and initialization are trusted, the ledger behaves according to its protocol, authorized approvers review their inputs, and the required cryptographic assumptions hold.

### 14.2 Threat/control matrix

| Threat | Control | Acceptance evidence |
|---|---|---|
| Classical key compromise | Dual-algorithm AND verification | Classical-only simulated attempt fails |
| PQ key compromise | Separate classical approval | PQ-only attempt fails |
| Both private keys stolen | Operational separation, future thresholds and emergency controls | Document residual risk; no prevention guarantee |
| Artifact substituted | Signed exact WASM digest | Different candidate rejected |
| Replay / stale proposal | Monotonic sequence, expiry and policy epoch | Replayed authorization rejected |
| Approval for another chain/target | Domain, network, gate and target binding | Wrong-context tests fail |
| Signature algorithm downgrade | Policy-pinned algorithms and roles | Incorrect combination fails |
| Attacker replaces supplied key | Pinned on-chain policy key lookup | Untrusted signer fails |
| Broken or tampered report | Evidence commitment; independently check bytes and signer | Changed report fails verification |
| Fraudulent but signed report | Reviewer independence, trustworthy runner, reproducibility | Explicit residual risk |
| Mutable upgrade bypass | No alternate upgrade path; review every proposed version | Candidate integration tests and manual review |
| Initialization takeover | One-time initialization controlled during deployment | Init replay/unauthorized mutation tests |
| Policy rollback/recovery abuse | Versioned authenticated transitions | P1 tests; no unsafe fallback |
| Untrusted code execution | Curated fixtures; later isolated workers | No arbitrary third-party repository execution in MVP |
| Secret leakage | Local keys, ignored paths, redacted logs, secret scanning | Repository and artifacts checked |
| Oversized packet / malformed signature | Input caps, strict decoding, bounded work | Bad-length and malformed input tests |
| Resource limits / unavailable RPC | Simulation, rate limiting where applicable, clear errors | Record actual resources and failures |
| Historical evidence loss | Export packets and receipt; TTL tracking | Offline hash/signature verification on retained data |
| Supply-chain dependency tampering | Lockfile, review, license/security checks, pinned CI | CI and dependency review logs |
| Quantum threat to network envelope | Explicit contract-level scope; future account migration | Documentation avoids network-wide guarantee |

### 14.3 Security release requirements

- No new cryptographic protocol invented outside the documented manifest and policy composition.
- Fail closed on parsing errors and verification traps.
- Inspect the upgrade entry point, all admin and initialization paths, and storage transitions manually.
- Separate local key handling from untrusted runner execution.
- Verify that the same artifact bytes are tested, committed, uploaded and upgraded.
- Record actual test coverage; do not claim completeness from a high test count.
- Obtain external review after the hackathon before suggesting production use.
- Publish SECURITY.md with responsible reporting and experimental status.

---

## 15. Testing, metrics and acceptance criteria

### 15.1 Minimum test matrix

| Test | Expected outcome | Priority |
|---|---|---|
| Known-answer ML-DSA and Ed25519 vectors | Match reference behavior | P0 |
| Canonical encoding golden vector | Host and contract reconstruct identical bytes | P0 |
| Both correct signatures | Accepted | P0 |
| Classical signature only | Rejected, state unchanged | P0 |
| PQ signature only | Rejected, state unchanged | P0 |
| Wrong or untrusted signer | Rejected | P0 |
| Wrong message or context | Rejected | P0 |
| Changed candidate hash | Rejected | P0 |
| Changed evidence hash | Invalid original signatures | P0 |
| Changed report bytes in packet | Public verification fails | P0 |
| Wrong contract/gate/network | Rejected | P0 |
| Expired proposal | Rejected | P0 |
| Replay or stale sequence | Rejected | P0 |
| Wrong policy epoch | Rejected | P0 |
| Initialization repeated | Rejected | P0 |
| Malformed/oversized input | No unsafe acceptance | P0 |
| Deliberately buggy V2 | Runner reports actual failed expectation | P0 |
| Corrected V2 | Selected documented expectations pass | P0 |
| Successful real testnet upgrade | Correct artifact/version and state preservation | P0 |
| Rejected Testnet upgrade | No executable/state change | P0 |
| Actual test report tied to final artifact | Recomputed hash matches manifest | P0 |
| Test execution failure | ERROR/blocked, not fabricated PASS | P0 |
| CLI / UI pending or failed RPC | Correct status, no false success | P0 |
| Revoked/rotated key | Old approvals rejected | P1 |
| Freeze/unfreeze | Enforced under appropriate policy | P1 |
| Storage migration variations | Expected state outcomes | P1 |
| Cross-version repeated upgrade | Guard and state persist | P1 |
| Native algorithm and resource comparison | Measurements with context | P1 |

### 15.2 Test layers

1. Unit: canonical bytes, hashes, key role and policy logic.
2. Integration: real Soroban host verification and contract calls in supported local test environment.
3. End-to-end: deploy own Testnet fixture, submit accepted/rejected cases, fetch final results, verify state before/after.
4. Regression: repeat recorded scenarios with stable input and compare results.
5. Developer onboarding: someone other than the main implementer follows README from a clean checkout.
6. UI: validate real evidence import, error handling and status.
7. Security review: inspect bypass paths, secret handling and dependencies.

Suggested checks for the host workspace: cargo fmt --all -- --check; cargo clippy --workspace --all-targets -- -D warnings; cargo test --workspace. Use the actual SDK-supported contract build/test commands and target setup, adapt component-specific flags, and keep CI reproducible.

### 15.3 Measurement plan

Report measured values only; each metric needs a command/output, environment, protocol version, date and comparison basis.

| Metric | Proposed success criterion |
|---|---|
| Core scenarios | Required P0 cases pass with no unresolved critical issue in tested scope |
| Interoperability | One published known-answer vector plus real native host verification |
| Release integrity | Manifest digest and candidate hash match final observed deployment |
| Rejection proof | At least one real Testnet invalid-approval result with unchanged state |
| State preservation | Correct expected fixture state after valid upgrade |
| Cost and resources | Actual simulation/transaction fee and resource consumption recorded |
| Time to demo | Clean setup instructions validated; record actual duration |
| Independent verification | Imported real packet reaches correct verified/incomplete result |
| User feedback | Aim for 3–5 genuine developer interactions; report actual count/comments |
| Expense | ₹0 additional cash spending if free services remain available |

Track P0 completion on an issue board; "implemented" is not "verified". No invented performance, popularity, customer numbers or pass-rate claims.

---

## 16. AI development workflow and instructions

### 16.1 Master prompt for coding agents

Copy this document into the repository as a product specification; optionally extract this section into AGENTS.md. Use agents only if the organizer permits the intended AI-assisted workflow.

> You are building ChivyxGurad for Stellar Hacks: Full Orbit. Implement an original Rust-native post-quantum smart contract release assurance prototype. The primary demonstration must use actual native Protocol 30 ML-DSA verification and a hybrid policy to reject an unauthorized upgrade and execute a properly approved upgrade on our own Testnet fixture. The signed release manifest must bind the exact executable, evidence, target, policy and anti-replay fields. Use curated test contracts and transparent evidence. Follow P0 requirements in order. Treat P1/P2 as optional. After core P0 verification, implement the Section 25 aerospace extension independently, beginning with a small reproducible fixture and a signed evidence packet; retain original citations and licenses, never reuse other repositories' claims, and defer operational/model claims until independently validated. Research and pin real supported tool versions. Never invent APIs, features, tests, cryptography, chain evidence or security guarantees. Keep all work within the confirmed rules and ₹0 budget. Stop for human review before sensitive signing, transaction broadcast, policy changes, paid services or scope changes. Build, test, inspect results and fix errors before declaring completion. Preserve clear commit history, dependency attribution, AI disclosure, documentation and unresolved limitations.

### 16.2 Agent responsibilities

| Role | Responsible for | Required handoff |
|---|---|---|
| Architect | Specification, small workspace, interface contracts | ADRs, module boundaries and acceptance tests |
| Crypto engineer | Canonical encoding, key adapter, test vectors | Verified interoperability fixture |
| Soroban engineer | Policy verification and guarded target upgrades | On-chain tests, deployment instructions |
| Test engine engineer | Before/after scenario execution and report | Actual failing and corrected fixture reports |
| CLI/SDK engineer | Orchestrate commands and packet handling | Reproducible command sequence |
| UI engineer | Dioxus evidence viewer | Integration with actual packet/results |
| Integration/QA reviewer | End-to-end tests and independent review | Failure logs, evidence, issues |
| Submission/documentation | Readme, story, diagrams, demo and disclosure | Judge-ready checklist |

These are development roles, not necessarily separate people. If using multiple agents, isolate changes by branch/worktree or module, serialize shared schema changes, avoid simultaneous edits to shared files, and review their work. The human remains accountable for security and rule compliance.

### 16.3 Autonomous implementation loop

```text
read current spec + AGENTS.md + most recent ADRs
select exactly one unresolved P0 requirement
inspect repository and official versioned documentation
define an observable acceptance test before coding
implement the smallest correct change
format, compile, run targeted tests
inspect actual output (never assume tests passed)
if fail: diagnose, fix and rerun within scope
run related regression checks; capture evidence
review security assumptions and dependency licenses
update docs and status; commit coherent changes
integrate and rerun end-to-end workflow
repeat; do not start P1 while essential P0 is unverified
```

### 16.4 Rules agents must follow

- Do not rewrite an equivalent working module just to add complexity.
- Do not add payment requirements, new external accounts, paid APIs or real crypto.
- Read official SDK APIs rather than hallucinating commands.
- No fabricated test fixtures masquerading as live network data.
- No placeholder success screens, dummy vulnerabilities or unexplained confidence scores.
- No private keys in Git, console, demo recordings or AI prompts.
- Use only owned demo contracts and public read-only sources.
- Do not silently weaken authorization to make tests pass.
- Do not use mock authorization to prove actual on-chain verification.
- Keep progress in a traceable issue/checklist; distinguish proposed, implemented, locally verified and testnet verified.
- Human approval for sensitive operations; display exact network/target before use.
- Prefer removing unfinished optional features to leaving misleading UI.
- Document intentional deviations, unresolved risks and actual feature status.

### 16.5 Daily handoff format

```text
Phase / requirement:
Implemented:
Verification command and observed result:
Evidence path or transaction identifier:
Known limitations / remaining bugs:
Security decisions:
Next smallest task:
```

---

## 17. Hackathon development phases and dates

### 17.1 Phase gates

| Phase | Deliverable | Gate / fallback |
|---|---|---|
| A: Research & eligibility | Rules checked, AI permission, competitive notes, Protocol 30 compatibility | No eligibility assumption |
| B: Technical spike | Real ML-DSA-65 signatures verified natively; estimate transaction limits | If unavailable, debug versions; do not fake PQ |
| C: Core protocol | Canonical manifest, hybrid verification, anti-replay tests | Cross-compatible golden vectors |
| D: Guarded upgrade | Own fixture changes executable with preserved state | Confirm exact code digest and rejection path |
| E: Test engine | Buggy V2 actual report; corrected V2 actual report | Honest limited scenario coverage |
| F: Product | CLI and read-only Dioxus verification page | Drop server/advanced pages if needed |
| G: Hardening | Testnet receipts, error and replay testing, clean checkout | No unresolved critical issue in MVP |
| H: Submission | Public repo, demo, research, rule compliance | Submit early |

### 17.2 Suggested schedule in IST

| Date | Primary work | End-of-day target |
|---|---|---|
| Tue 22 Dec | Rules, competitors, architecture, testnet protocol/ML-DSA spike | Native verification proven; repo and decisions initiated |
| Wed 23 Dec | Canonical manifest, keys, signatures and policy contract | Valid and invalid signatures tested |
| Thu 24 Dec | Actual guarded upgrade and anti-replay; testnet deploy | At least initial real transaction and preserved state |
| Fri 25 Dec | Differential runner, fixtures and evidence binding | Genuine failed and corrected test reports |
| Sat 26 Dec | CLI integration, Dioxus minimal evidence viewer, public verification | Complete end-to-end product |
| Sun 27 Dec | Negative tests, external feedback, repo onboarding, competitor recheck | Stable testnet receipts and documented limitations |
| Mon 28 Dec | Record demo, README, submission form, test clean setup | Submit complete entry early |
| Tue 29 Dec | Buffer for verified corrections or issues | No last-minute untested scope expansion |

The dates are a practical planning assumption, not organizer-imposed milestones. If a phase finishes early with evidence, begin P1 in this order: CI/reproducibility, key rotation, build provenance integration, resource benchmark, additional scenario coverage, visual polish.

### 17.3 Stop-building rule

After December 27, add no major new feature unless the P0 demo, reproducible setup, actual ledger evidence and submission assets are complete. More AI-generated code is not a substitute for tested functionality. Use Section 25.13 for the optional aerospace stretch schedule; do not jeopardize the core deadline.

---

## 18. ₹0 budget and deployment strategy

| Item | Approach | Additional cost target |
|---|---|---:|
| Development | Existing computer and internet | ₹0 |
| Rust/Cargo/Dioxus | Open-source tooling | ₹0 |
| Contracts | Stellar Testnet, disposable faucet-funded account | ₹0 cash |
| Signing | Local implementation; no purchased key service | ₹0 |
| Repo/CI | Public GitHub repository; free allowances where available | ₹0 |
| UI demo | Local app / static site on a verified free tier | ₹0 |
| Backend/database | Avoid hosted backend initially; local SQLite optional | ₹0 |
| AI | Existing subscription/free local tools already available to user | ₹0 extra |
| Recording | Local screen recording and free video sharing | ₹0 |
| Total | Do not activate paid features | ₹0 target |

This excludes existing internet, hardware, subscriptions, time and electricity. Testnet still uses test tokens and protocol resource limits; the absence of real-money fees is not the absence of transaction costs on the test ledger. Free quotas can change; verify live availability. Never add a credit card, buy XLM or use Mainnet just to finish the demo.

### Deployment checklist

- Confirm compatible protocol, SDK, CLI, RPC and network details.
- Use disposable Testnet keys, official test funding options and no real funds.
- Build exact WASM and record hashes and toolchain.
- Initialize fixture and gate securely; record contract IDs.
- Run the accepted/rejected cases and capture final transaction status.
- Record observed ledger, network, executable and state.
- Publish portable packet and screenshots/video with secrets removed.
- Build a clear redeploy script because Testnet state may reset.
- Prefer a public read-only static frontend. If hosting fails, public source + actual testnet proof + local one-command instructions remain the functional core, subject to event rules.

---

## 19. Demo, pitch and submission

### 19.1 One-line pitch

ChivyxGurad brings post-quantum hybrid release authorization to Stellar smart contracts, connecting tested software artifacts to enforceable upgrade approvals.

### 19.2 30-second elevator pitch

Smart contracts can hold valuable application state, yet one bad or unauthorized software upgrade can change how they work. AI-generated code increases the volume of changes teams must review, while future quantum computing adds uncertainty to existing signing systems. ChivyxGurad lets maintainers compare contract versions, commit to the exact binary and review evidence, and require both classical and post-quantum signatures before an integrated contract upgrades. We demonstrate real Stellar Testnet enforcement using Protocol 30's native ML-DSA verification. The prototype is Rust-native, open-source and designed for future cryptographic migration.

### 19.3 Three-minute demo storyboard

| Time | Screen / action | What judges should understand |
|---|---|---|
| 0:00–0:20 | Opening with live V1/testnet contract and stored counter | Real contract, real problem |
| 0:20–0:45 | Actual comparison of buggy V2 with V1 | A selected regression is detected |
| 0:45–1:10 | Corrected version, real report and exact WASM digest | Evidence is bound to the chosen binary |
| 1:10–1:40 | Simulated classical-key compromise; approved target rejects missing/incorrect PQ proof | Hybrid policy actually enforces BOTH signatures |
| 1:40–2:10 | Create valid hybrid signatures and submit the real Testnet upgrade | Approved candidate succeeds |
| 2:10–2:30 | Verify version, stored state and final transaction hash | Correct execution, not just a UI |
| 2:30–2:45 | Independent verifier and optional replay result | Evidence and authorization independently checkable |
| 2:45–3:00 | Target users, why Stellar, limits and roadmap | Credible value beyond hackathon |

Record actual output. If RPC is slow, show previously captured final receipts from the same genuine run, with the date and hashes, and give reproducible commands. Do not animate fake transaction success.

### 19.4 Submission copy draft

**Title:** ChivyxGurad — Post-Quantum Release Assurance for Stellar

**Short description:** A Rust-native open-source tool that binds smart contract upgrade artifacts and their review evidence to a hybrid Ed25519 + ML-DSA authorization policy enforced by Soroban.

**Problem:** Teams need reliable release approval for mutable smart contracts, especially as AI-generated changes increase and public-key cryptography evolves.

**What we built:** Replace this sentence before submission with the *actual verified* features, deployment network, contract IDs, and test results. Describe the supported fixture and scope; do not list incomplete features as working.

**Why Stellar:** Protocol 30 exposes native post-quantum signature verification, enabling a contract to enforce ML-DSA alongside classical release approval. Soroban's upgrade mechanism and public ledger make the authorization and result inspectable.

**Future:** Cryptographic inventory, key migration, independent reviewer policies, provenance integration and self-hosted release assurance for more applications.

**Limitations:** Experimental Testnet prototype. Tests cover selected behavior, not complete security. On-chain verification authenticates signed messages under its configured policy, not the truth of off-chain test results. Contract-level protection is not a fully quantum-resistant network.

### 19.5 Submission artifacts

- Public GitHub repository and appropriate license.
- README first screen: what the project does, what works, setup, actual Testnet proof.
- Exact pinned build and test instructions with expected results.
- Contract IDs, network name, transaction hashes and verified final outcomes.
- Release packet for approved example plus real failed case evidence.
- Up-to-date architecture diagram and short threat model.
- Demo video/link and optional live read-only UI URL.
- AI-development disclosure if allowed/required, dependency attribution and previous-work disclosure.
- Actual test results and limitations.
- Team and project details required by live form.

Do not prefill nonexistent links or IDs. A placeholder in this planning document is acceptable; a fake deployment identifier in a submission is not.

### 19.6 Judge Q&A preparation

**Is this just a scanner?** No. Tests inform review; the actual release authorization gate verifies hybrid approvals for precisely the candidate artifact.

**Why does this need Stellar?** Native Soroban PQ verification and the smart contract's own upgrade mechanism enforce the policy and create public execution evidence.

**Is Stellar fully quantum safe?** No. The demonstrated protection is contract-level under Protocol 30, subject to the stated assumptions. Network signatures and infrastructure have their own migration paths.

**Can the contract prove the tests are accurate?** Not in this MVP; it proves authorized signatures over a specific report commitment. Reviewers must trust or reproduce the runner. Future independent evidence and constrained proof approaches may strengthen selected claims.

**What if a new version removes the guard?** This is a residual risk of an authorized mutable executable. We review and test integration behavior; the MVP cannot enforce policy against arbitrary upgraded code that no longer consults it.

**What if both keys are compromised?** Dual verification does not help if both required secrets are stolen. Independent custody, thresholds, recovery and governance are roadmap controls.

**Why ML-DSA-65?** It is a standardized middle parameter set native to the target protocol. We measure actual overhead and design versioned algorithms; we do not claim categorical superiority for every environment.

**Who will use it?** Start with Soroban maintainers and release/security reviewers. Report actual feedback only.

**How much does it cost?** Additional cash target is zero using local open-source tools and Testnet, subject to existing hardware, connectivity and quotas. Show recorded resource consumption rather than claiming fees are always zero.

**Was AI used?** Describe actual AI usage, human review, originality, sources and tests honestly in line with the confirmed rules.

---

## 20. Judging strategy and final self-assessment

### 20.1 Internal scorecard

These weights are reported for the event; verify official rules before using them as authoritative. The following is an internal readiness rubric, not actual judge scores or predicted chances.

| Category | Reported weight | How to maximize it |
|---|---:|---|
| Working product | 30 | Demonstrate real native verification, correct rejection/acceptance, state preservation, repeatable demo and verifier |
| Innovation | 25 | Use recently released PQ capability for artifact-bound release enforcement; show actual hybrid behavior and clear distinction from scanners and wallets |
| Market fit | 25 | Define one real user and workflow, gather genuine developer feedback, show integration path and open-source adoption plan |
| Code quality | 20 | Small modular Rust workspace, canonical format, negative tests, pinned dependencies, reproducible setup and threat model |

### 20.2 Winning tactics (ethical and practical)

1. Start with the technically decisive proof: native verification and a real guarded upgrade.
2. Make the innovation visible in one sentence and one transaction sequence.
3. Target developers already maintaining contracts; avoid invented mass-market claims.
4. Use documented recent protocol capabilities intentionally.
5. Show one rejected and one executed release with independent evidence.
6. Present how the release manifest prevents substitution and replay; distinguish signatures from proof of security.
7. Ask an actual Stellar developer/mentor for review; incorporate relevant feedback and attribute it.
8. Benchmark real resource consumption, not synthetic numbers.
9. Prepare a one-command local demo and a known testnet deployment.
10. Label optional features as roadmap, not current functionality.
11. Use a polished UI to explain actual functionality rather than prioritize screens over integration.
12. Provide readable diagrams, a short README, licenses, setup, commit history and honest AI disclosure.
13. Submit early, check all links and comply with eligibility requirements.
14. Avoid contest manipulation, artificial engagement, plagiarism, misleading claims or attempts to influence judges improperly.

### 20.3 Internal scorecard form

For each category assign only after a reviewer has examined evidence:

| Category | Maximum | Self score | Evidence link / actual review |
|---|---:|---:|---|
| Working product | 30 | TBD | TBD |
| Innovation | 25 | TBD | TBD |
| Market fit | 25 | TBD | TBD |
| Code quality | 20 | TBD | TBD |
| Total | 100 | TBD | Not a winning probability |

---

## 21. Roadmap, business model and market validation

### 21.1 Roadmap

| Horizon | Direction | Milestone |
|---|---|---|
| Hackathon (Dec 2026) | Quantum-ready releases | Actual hybrid signature and upgrade workflow on Stellar Testnet |
| Next 30 days | Developer adoption | Integration SDK, independent review, reproducible builds and feedback |
| Next 90 days | Quantum migration | Readiness inventory, authenticated key rotation, better evidence registry, CI integration |
| 2027 target | Security platform | Contract account and classic-account migration support only as platform capabilities become available; governance and monitoring |
| 2028 target | Software supply chain | Portable software artifacts, additional environments, policy and provenance interoperability |
| Longer-term | Crypto-agile trust infrastructure | New standardized algorithms, multi-chain adapters, independent review and enterprise controls |

Dates are ambitions, not predictions of Stellar releases, future cryptographic security or customer adoption.

### 21.2 Future product opportunities

- Developer-first OSS CLI and integration library.
- Security review workflows for smart contract upgrade maintenance.
- PQ transition tool for contract operators.
- Verifiable release certificates for AI-assisted software delivery.
- Enterprise self-hosted release policies, segregation of duties and audit reporting.
- Trusted evidence exchange between maintainers, reviewers and external auditors.
- Integration with ecosystem contract registries and developer tools.

### 21.3 Go-to-market

Start with open-source maintainers, developers and security teams. Publish a real integration example and solicit reviews from Stellar communities. Interview 3–5 developers if feasible during the hackathon.

Questions:
1. How are your current upgrades approved?
2. Have you encountered unexpected behavior after a release?
3. Which artifacts or test results are reviewed?
4. Would an enforced exact-artifact hybrid policy help?
5. What integration cost and limitations would prevent adoption?

Report only real feedback and distinguish conversations from adopters. Iterate based on integration friction, not stars alone.

### 21.4 Sustainable business model (future)

Free local CLI/core library and public verification, optional paid enterprise self-hosted support, policy governance, organization integrations, compliance exports and training. Do not build billing, subscriptions, speculative tokens or a paid dependency for the hackathon. Long-term commercialization requires security review, legal/licensing assessment and demonstrated demand.

---

## 22. Risks, limitations, decisions and fallbacks

| Risk | Mitigation / fallback |
|---|---|
| AI-generated work disallowed or restricted | Confirm before generating substantial implementation; comply or withdraw |
| Official deadline differs from listings | Verify live rules and submit early |
| Similar competing submission exists | Update positioning based on verified evidence; do not claim exclusivity |
| SDK/host ML-DSA incompatibility | Pin compatible versions, prove one vector early, use official examples; if Testnet proof is unavailable, disclose it and reassess eligibility |
| Signature/transaction resources exceed limits | Measure first, simplify message and entrypoint, use one supported parameter set after explicit decision; never disable PQ silently |
| Hybrid policy design too complex | Fixed role pair and self-upgrading toy contract first; document mutable code limitation |
| Complex state migration | Minimal known state and one compatible upgrade fixture first |
| Report engine too large | Three well-defined real scenarios rather than generic scanners |
| Full frontend incomplete | CLI plus small verification/import page; remove nonfunctional navigation |
| Hosted backend unavailable | Local-first and static evidence page with reproducible Testnet deployment |
| Insufficient external feedback | Report actual feedback; prioritize honest reproducibility |
| Testnet reset | Record actual evidence and provide redeploy script |
| Keys lost or leaked | Use disposable identities, revoke/redeploy demo, remove leaked material from history as appropriate |
| Security assumptions invalidated | Version algorithms and policies; disclose residual risk; seek review before production |

### 22.1 Key decisions and why

- **ML-DSA-65 only for P0:** native support and manageable focused interoperability. All variants remain roadmap/benchmark choices.
- **Hybrid AND rather than OR:** prevents either isolated key from authorizing by itself, subject to assumptions.
- **SHA-256 for artifact:** aligns with exact Stellar WASM identifiers; do not conflate hashing with signatures.
- **Curated contract fixture:** safest, fastest and reproducible demonstration; not universal scanning.
- **Local-first CLI and read-only UI:** spend time on verified chain behavior and minimize secrets/backend complexity.
- **No independent on-chain computation of test truth:** state this explicitly; do not overclaim.
- **No Mainnet or real assets:** avoids cash expenditure and unnecessary custody risk.
- **No production readiness claim:** this prototype has not received a professional security audit.

### 22.2 Non-negotiable truthfulness

Do not claim: a guaranteed win, first-in-the-world status, fully quantum-proof network, proof of secure code, no possibility of key compromise, broad unverified contract support, actual customers without evidence, actual deployment before verifying it, formal cryptographic compliance validation or absolute funding-free operation beyond the stated assumptions.

---

## 23. Definition of done and final checklists

### Technical P0

- [ ] Eligibility and AI policy confirmed.
- [ ] Compatible Rust toolchain and SDK pinned.
- [ ] Known-answer vector and native PQ verification tested.
- [ ] Canonical manifest host/contract interoperability established.
- [ ] Both role signatures required; negatives tested.
- [ ] Exact candidate, network, target, epoch, sequence and expiry bound.
- [ ] Reproducible actual comparison reports for buggy and corrected candidates.
- [ ] Real rejected and successful Testnet transactions verified.
- [ ] Accepted candidate executable/version and existing state verified.
- [ ] Evidence packet independently verifies hashes/signatures and chain status within documented coverage.
- [ ] CLI instructions tested from clean working directory.
- [ ] UI presents actual evidence and correct incomplete/rejected statuses.
- [ ] No real private keys, tokens or secrets in repository or recordings.
- [ ] Critical authorization paths independently reviewed.
- [ ] Known limitations clearly documented.

### Submission

- [ ] Public repository, source, license, dependencies and dates.
- [ ] README, architecture, threat model and reproducible commands.
- [ ] Actual contract IDs, hashes, final statuses and evidence links.
- [ ] Original demo video with real workflow.
- [ ] Actual user feedback or honest statement that validation is pending.
- [ ] Submission form completed according to official rules.
- [ ] AI and prior-work disclosure provided when required.
- [ ] Links checked without owner-only permissions where possible.
- [ ] Submitted before official deadline; receipt retained.

### Final go/no-go

**Go:** the key crypto and upgrade workflow works on Testnet, the required form and eligibility are verified, evidence is genuine, and no unresolved high-impact defect undermines the claimed demo.

**No-go / narrow claim:** never claim a testnet upgrade if only local tests work. Never claim PQ enforcement if the chain did not verify PQ signatures. If an essential rule is unmet, ask organizers whether a narrower submission is eligible rather than misrepresenting results.

---

## 24. Research references

Accessed/reviewed for this plan on 22 December 2026. These references establish the technical and event context, not that ChivyxGurad has been implemented.

- **S1 — Event directory:** [Rise In — Stellar Hacks: Full Orbit](https://www.risein.com/programs/stellar-hacks-full-orbit). Open theme, developer tooling scope, dates, free participation and prizes.
- **S2 — Organizer newsletter:** [DoraHacks December 2026 hackathon newsletter](https://hidorahacks.medium.com/dorahacks-hackathon-newsletter-december-2026-ii-67f850a782a9). Event window.
- **S3 — Secondary rules summary:** [DevGrants Daily — Full Orbit](https://devgrantsdaily.com/items/2026-12-11-stellar-hacks-full-orbit/). Reported scoring, submission conditions and eligibility summary; confirm with official rules.
- **S4 — Ecosystem calendar:** [Lumen Loop — Full Orbit](https://lumenloop.com/events/stellar-hacks-full-orbit). Reported UTC submission window; verify official cutoff.
- **S5 — Official protocol release:** [Stellar Bell / Protocol 30 upgrade guide](https://stellar.org/blog/developers/bell-protocol-30-upgrade-guide).
- **S6 — Official roadmap/status:** [Stellar quantum preparedness update](https://stellar.org/blog/foundation-news/stellars-quantum-preparedness-update) and [Stellar Network Dashboard](https://dashboard.stellar.org/). Contract-level live support and planned account migration.
- **S7 — Protocol proposal:** [CAP-0087 — ML-DSA verification](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0087.md). Native host behavior and security boundaries.
- **S8 — Official implementation documentation:** [Soroban SDK v30](https://stellar.org/blog/developers/soroban-rust-sdk-v30) and [Stellar authorization docs](https://developers.stellar.org/docs/learn/fundamentals/contract-development/authorization). Supported signature parameters, context and host semantics.
- **S9 — Cryptography standards:** [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final). Related FIPS 203 and 205 are separate standards linked from NIST.
- **S10 — Upgrade framework:** [OpenZeppelin Stellar Upgrades and Migrations](https://docs.openzeppelin.com/stellar-contracts/utils/upgradeable) and [Stellar developer skill — development](https://github.com/stellar/stellar-dev-skill/blob/main/skills/smart-contracts/development.md). Upgrade mechanics and state constraints.
- **S11 — Existing upgrade checking:** [soroban-upgrades-cli](https://crates.io/crates/soroban-upgrades-cli). Existing read-only analysis capabilities.
- **S12 — Existing build verification:** [Stellar — Verify a deployed contract](https://developers.stellar.org/docs/build/guides/conventions/verify-deployed-contract). Provenance capabilities and limitations.
- **Official rules to verify directly:** [DoraHacks Full Orbit details](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/detail) and [rules](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/rules). These links were not directly retrievable during research; do not rely on an unverified rule.
- **Hackathon support:** [Telegram group](https://t.me/+xbR70co9lYU1YmQx), [Stellar Developer Discord](https://discord.gg/stellardev), [Stellar developer documentation](https://developers.stellar.org/).

---

## 25. Aerospace Intelligence & Verifiable Evidence — ChivyxGurad Space

### 25.1 Updated product vision and winning positioning

ChivyxGurad has two connected product lines:

1. **ChivyxGurad Core:** Rust-native post-quantum release assurance and authorization for Stellar smart contracts, as specified in sections 1–24.
2. **ChivyxGurad Space:** a space situational awareness and ground-station decision-support research extension that produces versioned, reproducible, cryptographically signed analytic evidence.

The unified proposition is **verifiable trust for critical software and scientific decisions**. A maintainer can sign and authorize an exact smart contract release; a satellite operator or researcher can independently verify the provenance and integrity of a specific orbital-risk or pass-quality report, including the software, model and inputs that produced it. These are distinct trust operations with a common signing and verification infrastructure.

The space modules execute off-chain. Stellar records and verifies authorized evidence commitments and, in the separate release product, enforces compatible contract upgrades. The blockchain does not propagate orbits, forecast space weather, run neural-network training, validate the physical truth of reports, or control spacecraft.

**Hackathon priority:** keep the real Protocol 30 hybrid release gate as the P0 vertical slice. Add the simplest end-to-end aerospace report verification demonstration after that slice works. Do not attempt to complete every satellite module by the Full Orbit deadline; the hackathon name alone does not give space features an advantage. The advantage is demonstrating why quantum-ready evidence and controlled software releases matter in a high-assurance domain.

**Long-term product:** an original Rust-centric platform for space traffic analysis, scientific software assurance, and verifiable aerospace intelligence, starting with research and retrospective datasets. Production flight use requires separate qualified engineering review and mission-specific validation.

### 25.2 Inspiration repositories and source verification

The user requested the following three independent repositories as feature inspiration. Do not rebrand their code or claim their results as our own. References [A1–A3] preserve the original repository names intentionally.

| Source | Features to incorporate | Evidence reviewed | Integration decision |
|---|---|---|---|
| Nishant7p/OrbitGuard | Batched/vectorized CCSDS OCM ephemeris ingestion; fast conjunction sieve; completeness/recall and precision benchmark; Foster 2D Pc; Chan series; independent mathematical and regression tests | Public README, algorithm and validation documents; repository displays MIT license | Implement a Rust engine following published standards and validated reference methods; explicitly attribute original inspiration and validate independently |
| nilabh-astrophysics/orbitguard | TLE-based pass windows; elevation and duration; NOAA Kp and F10.7; space-weather composite scoring; TEC integration; ground-station dashboard | Direct GitHub README and author's public discussion; README lists IONEX/TEC integration as future work, not implemented | Build original scoring + freshness and provenance controls; implement TEC as a separate validated enhancement; verify license before reusing code |
| CelestiAI-Org/Orbitguard | CDM timeline processing; skip-connection LSTM; trend/status inference; uncertainty visualization | Direct GitHub README describing ActInSpace prototype and model architecture | Build and evaluate an independent model; no borrowed weights, results or model claims; verify source/data license before reuse |

Original project-reported metrics are **not** ChivyxGurad benchmarks. A public repository is not permission to copy and relicence code. Keep citations and third-party notices, verify licenses at the exact revision and data terms, obtain permission where needed, and comply with hackathon originality policy. Use reference papers, specifications and independently implemented algorithms; no source code has been imported into this plan.

### 25.3 Additional problem definitions

| Problem | Proposed capability | Measurable evidence |
|---|---|---|
| Ground station or satellite team cannot efficiently inspect many possible close approaches | Batched OCM ingestion, conjunction screening and time-of-closest-approach analysis | Reproducible results on a fixed synthetic/reference scene |
| Screening algorithm silently misses events | Credibility validation engine using an independent reference and fixed event matching | Recall, precision, unmatched event list, runtime and dataset hash |
| Collision probability is unreliable without appropriate inputs | Foster 2D probability and Chan comparison, with covariance and applicability checks | Agreement with published/synthetic references and explicit unknown cases |
| Pass geometry alone does not describe communication conditions | Geometry, TLE freshness, Kp, F10.7 and local TEC context | Transparent feature breakdown and source timestamps |
| A sequence of conjunction updates is difficult to interpret | CDM time-series feature extraction and experimental residual/skip LSTM trend forecasting | Held-out event metrics, baseline comparisons, calibration and uncertainty |
| Analytic software or model changes can invalidate results | Build/version and model/dataset digests; regression testing using the core release assurance workflow | Re-run a fixed scenario after change and compare signed outputs |
| A report is changed after approval or its input provenance is missing | Signed canonical aerospace evidence manifest and optional Stellar registry | Valid original packet accepted; tampered bytes or unauthorized signature rejected |

### 25.4 Space feature matrix and scope

| ID | Module | Feature | Priority |
|---|---|---|---|
| SP-01 | SpaceData | Import small CCSDS OCM ephemeris fixtures (validated supported format/version) | P1 |
| SP-02 | SpaceData | Vectorized/batched epoch, position, velocity and optional covariance extraction in Rust | P1 |
| SP-03 | SpaceData | TLE/OMM and CDM parsers with validation and source freshness | P1 |
| SP-04 | Conjunction | Sieve/broad-phase candidate generation and exact narrow-phase reference comparison | P1 |
| SP-05 | Conjunction | Closest-approach time, miss distance and input-quality reporting for curated cases | P1 |
| SP-06 | Credibility | Completeness, precision, recall, event matching and false-negative report | P1 |
| SP-07 | Physics | Foster 2D-Pc with valid encounter-plane covariance and hard-body radius | P1 |
| SP-08 | Physics | Chan series with documented convergence and comparison to reference numerical integration | P1 |
| SP-09 | GroundPass | TLE freshness and SGP4-based pass computation; hypothetical/public research stations | P1 |
| SP-10 | SpaceWeather | Ingest NOAA Kp, F10.7, alerts and timestamps with offline snapshots | P1 |
| SP-11 | SpaceWeather | Explained, versioned composite pass-quality heuristic | P1 |
| SP-12 | SpaceWeather | IONEX/TEC data ingestion with time/location coverage and missing-value handling | P2 |
| SP-13 | RiskAI | Group CDMs by event and construct strictly chronological temporal sequences | P1 |
| SP-14 | RiskAI | Persistence/rolling trend baselines and residual skip-connection LSTM | P2 |
| SP-15 | RiskAI | Held-out trend prediction, uncertainty, calibration and out-of-distribution detection | P2 |
| SP-16 | SpaceProof | Sign an original generated small aerospace evidence packet using core hybrid signing | P1; preferred hackathon stretch demonstration |
| SP-17 | SpaceProof | Distinct on-chain report publication policy, integrity and independent verification | P1 after core release gate |
| SP-18 | Space Studio | Dioxus research dashboard: events, data freshness, test report, pass score and trend | P1 basic/P2 detailed |
| SP-19 | Credibility | Extensive deterministic Rust tests patterned on independent oracle methodology | P1 ongoing |
| SP-20 | Operations | Full validated-catalog processing, scalable parallel execution and external expert review | P2 |
| SP-21 | Operations | Read-only interfaces to research workflows; qualified review of operational feasibility | Future |

Priority definitions: all original P0 requirements remain mandatory. P1 items here are optional next steps, not hackathon promises; P2 is follow-on research. For the hackathon, the minimal aerospace proof may use curated synthetic OCM-like reference data and a real computed report; it need not implement the entire file-format family, all algorithms, live ingestion or AI training. Never show unimplemented features as operational.

### 25.5 Data and reproducibility architecture

Use only permitted public, licensed or synthetic research datasets. Do not submit third-party restricted ephemerides, CDMs, operational telemetry, proprietary files, credentials, station coordinates or model weights to a public ledger. The default demo uses fictional object IDs and documented synthetic conditions.

| Data source / format | Purpose | Requirements |
|---|---|---|
| CCSDS Orbit Comprehensive Message (OCM) | Sampled ephemeris, epochs, state and available covariance | Verify OCM standard/schema, reference frames, time scales, units and parser coverage |
| CCSDS CDM | Historical conjunction update sequences and available uncertainty | Group by event; validate current terms, timestamps, target identifiers and covariance metadata |
| TLE/OMM mean elements | Pass geometry via compatible SGP4 implementation | Source and element epoch; never imply TLEs supply reliable individual position covariance |
| Open reference conjunction verification dataset | Independent completeness/precision benchmark | Training/benchmark rights; use a small documented subset first; avoid leakage |
| NOAA SWPC | Planetary geomagnetic Kp estimates, F10.7 solar flux and alerts | Record observation/forecast status, timestamp, source and age; cache explicit snapshots |
| IONEX/TEC grids | Ionospheric column-electron-content context | Validate provider licensing/access and file metadata, spatial and temporal sampling |
| Public synthetic scenes | Known-answer validation, controlled regressions and demo | Fixed generation seeds, exact input hashes, expected results and reviewable assumptions |

Proposed canonical internal types:

- Ephemeris: object pseudonym, ordered epoch, state position/velocity with explicit units and reference frame, optional validated covariance, source, version, quality flags.
- ConjunctionCase: pseudonymous event ID, pair references, encounter time, miss geometry, covariance provenance, effective hard-body radius, algorithm assumptions, optional Pc and evidence state.
- WeatherSnapshot: source, observed/forecast period, issue time, quality/staleness flags, Kp, F10.7, optional TEC grid value and alerts.
- PassRecord: research station reference, element epoch, start/end, duration, elevation, scoring configuration, weather snapshot hash and quality.
- RiskSequence: event ID, strictly ordered available-at timestamps, observed features, missing-value mask, forecast target/horizon, validation partition.
- SpaceEvidenceReport: schema and run version, input/data/model hashes, algorithm configuration, frame/time conventions, results, uncertainty, coverage, caveats and reference checks.

Large scientific data remains off-chain. Pin exact files and versioned processing configuration so an authorized verifier can repeat the analysis. If evidence cannot be disclosed, publish only a permitted commitment and mark public verification incomplete. A digest is not encryption or an assurance that sensitive information cannot be guessed.

### 25.6 Module I — Conjunction assessment and credibility engine

#### Ingestion and computational model

- Parse only explicitly supported OCM versions/encodings; handle malformed input, inconsistent units, nonmonotonic epochs, missing segments and invalid covariance. Do not silently treat OCM, OMM and TLE as interchangeable.
- Use contiguous numeric buffers/column-oriented arrays, bounded batches and optional Rayon workers to efficiently process state arrays. Align comparison epochs and compatible coordinate/time systems; refuse incompatible data instead of silently combining it.
- Use a broad-phase conservative sieve to identify candidate close approaches, followed by a validated refinement step on small reference scenes.
- For missing times, interpolation gaps or unsupported frames, report incomplete coverage; do not guarantee completeness outside the validated domain.
- Use consistent units, covariance transformations and documented force/propagation model assumptions. Treat public TLE-derived screening as research-level, not a covariance-quality collision assessment.

#### Probability methods

**Foster 2D Pc:** implement or adapt documented Foster/Estes probability calculation using a validated encounter-plane relative position, projected covariance and combined hard-body radius under the method's assumptions. Require justified covariance combination and check positive definiteness, units and the relevant encounter approximation. The result is conditional on the model and inputs.

**Chan series:** implement a separately documented series approximation, with convergence criteria, applicability constraints and comparisons against independently evaluated reference cases. Report disagreement rather than arbitrarily choosing the higher or lower result.

Where the required covariance or other assumptions are absent, show **Pc unavailable / insufficient evidence**. Do not fabricate covariance, precision or a nominal risk percentage from distance alone. Do not interpret low Pc as inherently safe; covariance quality and probability dilution matter.

#### Credibility validation design

Implement a reproducible oracle harness independent of the optimized sieve:

- Small curated synthetic scenes with known close approaches and near misses.
- Dense/brute-force screening or suitable analytic reference on the same finite fixture, with predefined matching tolerance documented in the benchmark.
- Screening true positives, false positives, false negatives; recall = TP/(TP+FN), precision = TP/(TP+FP). Report undefined metrics for zero denominators; do not force a perfect percentage.
- Evaluate refined encounter-time and miss-distance errors against independent reference cases.
- Verify probability results against analytic special cases, qualified reference software or independently implemented numerical integration. Include Monte Carlo as an optional sanity check with its sampling error, not an exact oracle.
- Test input order, chunk size, repeatable seeds, units, frames, covariance validation, threshold boundary cases and missing observations.
- Record elapsed runtime, peak memory where measured and exact dataset/commit/algorithm hashes.
- Establish tolerances from authoritative references and qualified review, not arbitrary benchmarks. Publish actual failed cases.

**Acceptance:** demonstrate a small reproducible fixture with a measured completeness/precision report, independently cross-checked numerical Pc on valid cases, and explicit unavailable states otherwise. This is not flight certification, real-time tracking or autonomous collision avoidance.

### 25.7 Module II — Ground station pass and space-weather intelligence

#### Pass windows

Use a maintained SGP4-compatible Rust implementation and verified coordinate/time conversion. For a research station and valid elements, calculate observed arrival/departure windows from a declared minimum elevation mask, maximum elevation and duration. Define UTC timestamps, coordinate convention, station altitude, whether refraction is used and the data validity interval. Compare against an established reference for matched settings before relying on the outputs.

Never silently use old TLE data or pretend a cached historical snapshot is current. If a feed is unavailable, show last known issue time and a stale/unavailable status. Use source-specific validity guidance and clearly mark forecasts vs historical observations.

#### Space-weather-assisted heuristic

Combine:

- Maximum elevation and duration (geometry contribution).
- Planetary Kp estimate and its observation/forecast interval.
- F10.7 solar flux with units and observation date.
- Optional alerts and ionospheric TEC for the relevant time/region when the data and model support it.
- Mission-specific frequency and receiver assumptions only when explicitly supplied and validated.

Produce a bounded 0–100 **heuristic quality index**, components and reasons, not a calibrated link availability or probability of successful communication. Use a versioned, transparent configuration of normalized features and penalties; choose initial weights through clearly labeled hypotheses and evaluate against historical observations. Do not copy the source project's scoring thresholds, represent all geomagnetic events as equivalent or invent real-world accuracy. Without local/frequency-specific calibration, present the space-weather variables as contextual evidence rather than reliable predictions of link degradation.

#### Ionospheric TEC extension

The cited ground-station README identifies IONEX integration as a roadmap item. ChivyxGurad therefore treats it as new work:

1. Validate compatible IONEX files, grid epochs, units and metadata.
2. Interpolate a representative value only when the requested spatial/time coverage and interpolation assumptions are appropriate.
3. Keep TEC measurement provenance and uncertainty separate from more specific scintillation/link effects; a TEC value alone is not a scintillation or link-outage measurement.
4. Mark missing, stale or out-of-coverage values unknown; never replace missing values with zero without explicit meaning.
5. Compare extracted values with sample reference grids and independent parsers, then assess value with relevant observation data.

No automated antenna, transmitter, spacecraft or ground-station command integration is required. The prototype remains a read-only scheduling research aid.

### 25.8 Module III — Collision risk temporal AI research

#### Problem and data preparation

Successive CDMs for a single conjunction can contain changing orbital estimates. The research model should attempt to forecast a defined future observed risk metric or classify a trend, not predict confirmed physical collisions as if a labeled operational collision dataset existed.

- Define one prediction target, horizon and input availability convention before training.
- Group by unique conjunction event; sort by data issuance timestamp, not simply conjunction time.
- Validate timestamps, features and missing-value masks. Use documented transforms (for example, log transforms only for appropriate positive quantities) and avoid future-known fields in prior predictions.
- Partition by event and chronological period, preventing updates from the same event from appearing in both train and evaluation.
- Fit normalization and feature engineering on training data only.
- Evaluate distinct orbital regimes and data-quality shifts; exclude corrupted sequences with reported reasons.
- Keep provenance of exact dataset subset, version, license, seeds, preprocessing, model checkpoint and evaluation configuration.

#### Skip-connection LSTM

Proposed research architecture:

```text
past CDM feature sequence + missing masks
              |
   normalization / temporal features
              |
         LSTM encoder
              |                      latest available feature vector
         history embedding                      |
              +--------- concatenate residual --+
                                |
                     regression / trend head
                                |
             forecast + uncertainty + quality flags
```

The skip path preserves direct access to recent available observations while the recurrent encoder represents history. Compare it to persistence, rolling/linear trend and a conventional LSTM using identical held-out partitions. Do not assume the skip connection improves our results. Train on local CPU or existing RTX 3050 6GB where compatible; use small configurable models, no paid APIs, and a reproducible Rust ML library candidate such as Burn or Candle only after verifying actual recurrent layer/operator support. If needed, initially use a small Rust implementation of baselines and defer neural training; do not claim an LSTM has been implemented before it runs and is evaluated.

#### Predictions and uncertainty

- Show observed vs forecast trajectory, horizon, data gaps and validation scope.
- Evaluate numeric forecasts with MAE/RMSE on an explicitly defined scale; evaluate trend classes with class-balanced metrics and confusion matrix. Report baselines and actual sample counts.
- Test probabilistic calibration using appropriate metrics and coverage; Monte Carlo dropout or ensembles may estimate uncertainty but are not automatically calibrated confidence values.
- Flag low-support/OOD inputs; abstain rather than labeling an uncertain conjunction "safe".
- Recompute whenever a new valid research snapshot arrives. Compare predictions against subsequent observations, not a fictitious ground truth.
- Model output is advisory research evidence, never a spacecraft maneuver order, operational risk verdict or certified last-opportunity calculation.

**MVP fallback:** show a deterministic trend from a curated sequence with the baseline explicitly identified. Do not label it AI or LSTM. Reserve a complete trained neural model and uncertainty study for P2.

### 25.9 Module IV — Post-quantum space evidence protocol

The original release manifest from Section 9 applies to software upgrade authorization. Aerospace data requires its own **versioned report publication manifest**, distinct operation and domain; a report approval must never authorize a WASM upgrade.

Proposed tag: CHIVYXGURAD/SPACE-EVIDENCE/V1. Define canonical bytes, field sizes and encoding before implementation.

| Field | Purpose |
|---|---|
| Domain, format version, operation | Distinguish report evidence from release, configuration and key rotation |
| Network ID, registry contract ID, project/issuer ID | Prevent cross-context misuse |
| Report type and pseudonymous record identifier | Describe conjunction, pass, forecast or validation run without publishing sensitive data |
| Exact report hash | Integrity of exported report bytes |
| Input dataset and source snapshot commitment | Reproducibility of evidence inputs |
| Executable/model/configuration hashes | Bind output to software, model and method settings |
| Report creation interval and evidence coverage | Communicate data age and scope |
| Policy version, sequence and expiration | Authorization and anti-replay |
| Reviewer/issuer role and signer identifiers | Policy-enforced authorized publication |

Pipeline:

1. Execute a curated off-chain research fixture and export a factual analytic report.
2. Generate an evidence manifest binding report, algorithm and input hashes.
3. Explicitly review the limitations and obtain authorized Ed25519 AND ML-DSA-65 approvals.
4. Validate the exact signed message in a dedicated Soroban registry (or independently versioned operation on a reviewed registry interface).
5. Store minimal digest, policy/issuer ID, sequence and event receipt; keep raw scientific evidence off-chain in a portable packet.
6. Verify the export against the public receipt, applicable public policy keys, input commitments and signatures.
7. Change one report field or substitute a model digest; verification must fail. Replay, wrong-operation or unauthorized signature must fail.
8. Display the difference between **cryptographically verified** and **scientifically validated**. Neither a signature nor a ledger proves or guarantees that a model, source data or scientific conclusion is correct.

A release of the orbital engine or model-processing software can go through the original core release assurance workflow; a deployed contract can enforce the WASM upgrade gate. Signing a report is separate from upgrading code. An off-chain application update is recorded as an attestation only unless a separately implemented enforcement mechanism exists.

### 25.10 Rust architecture and dependency candidates

Extend the existing workspace only as real features are built.

```text
chivyxgurad/
├── crates/
│   ├── space-data/          # bounded CCSDS/TLE/OCM/CDM parsing, source metadata
│   ├── space-frames/        # explicit coordinates, time scale and units
│   ├── conjunction/        # conservative sieve and curated event refinement
│   ├── collision-pc/       # validated Foster and Chan method adapters
│   ├── credibility/        # oracle harness, benchmark results
│   ├── ground-pass/        # SGP4, geometry, freshness
│   ├── space-weather/      # NOAA and optional TEC snapshots
│   ├── space-risk-ml/      # baseline first, then recurrent model
│   └── space-evidence/     # versioned report schema and verified commitments
├── contracts/
│   └── space-evidence-registry/ # separate publication policy (optional P1)
├── apps/
│   ├── cli/                 # extend core CLI with research commands
│   └── studio/              # space research screens; real data only
├── fixtures/space/          # licensed/synthetic compact validation data
├── tests/space/             # independent oracle & workflow tests
└── docs/space/              # assumptions, references, benchmark limitations
```

| Layer | Rust candidate / method |
|---|---|
| Parsing and types | serde, quick-xml or appropriate CCSDS parser; explicit units and schema |
| Numerical arrays and geometry | ndarray / nalgebra; validate dimensions and conditioning |
| Batching | rayon, bounded memory; verify deterministic result invariants |
| Orbit propagation | maintained SGP4 Rust crate and independently validated frame/time conversion |
| Probability integration | vetted numerical methods or independently checked reference adapter |
| Space data clients | reqwest, Tokio, local offline cache and rate limiting |
| AI | Burn or Candle candidate; check LSTM support and train/infer compatibility; do not force unvalidated dependencies |
| Test framework | cargo test, proptest where appropriate; independent reference results |
| Visualization | Dioxus charts/tables with data provenance |
| Evidence | existing protocol, crypto, verifier and separate Soroban policy |

These libraries are candidates, not guaranteed feature coverage or currently pinned dependency versions. Research actual APIs, standards, licenses and test interoperability before selecting.

Example commands (proposed, not yet implemented):

```bash
chivyxgurad space ingest --fixture ./fixtures/space/scene.json
chivyxgurad space validate --suite ./fixtures/space/reference-suite.json
chivyxgurad space conjunction --fixture ./fixtures/space/scene.json
chivyxgurad space passes --fixture ./fixtures/space/pass.json --weather ./fixtures/space/weather.json
chivyxgurad space forecast --fixture ./fixtures/space/cdm-sequence.json --model baseline
chivyxgurad space evidence prepare --report ./report.json
chivyxgurad space evidence verify --packet ./space-packet
```

Implement only documented supported formats. Do not expose endpoints that autonomously command real spacecraft, steer antennas or generate maneuver/uplink instructions.

### 25.11 Research dashboard and user journeys

| Screen | Important real elements |
|---|---|
| Space Overview | Research dataset/epoch, available modules, current vs stale snapshots, validation status |
| Conjunction Lab | Curated event list, supported reference geometry, input quality, optional conditional Pc |
| Credibility Lab | Actual recall/precision, missed event details, convergence checks, configuration and dataset hash |
| Ground Pass Lab | Geometry windows for research fixtures, elevation/duration, TLE epoch and source |
| Space Weather | Timestamped Kp, F10.7, alerts and TEC availability; observed vs forecast |
| Risk Evolution | Actual historical timeline, baseline or validated model forecast, uncertainty and evaluation scope |
| Evidence Center | Report hash, source/model/build digests, hybrid signatures, policy and registry receipt |
| Release Governance | Original core contract versions, verified release and policy history |

A research user imports a permitted fixture, inspects data coverage and computes a report. A reviewer checks assumptions and the specific test evidence, then authorizes its publication. A third party imports the public packet and sees whether it matches registered commitments and authorized signatures. An analyst can compare two engine versions and determine whether specific test or forecast results changed. Avoid aircraft/spacecraft-cockpit designs or implied live operational control.

### 25.12 Validation and acceptance tests

| Case | Expected evidence |
|---|---|
| Known-good OCM sample | Correct epoch, units, state vectors and optional covariance |
| Invalid file, mixed units or unsupported frame | Explicit rejection/unsupported status |
| Batched vs reference ingestion | Matching supported data values |
| Planted event and near-miss fixture | Actual matching and missed-event results |
| Sieve vs independent small-scene oracle | Report recall/precision and failures, not assumed perfect accuracy |
| Foster isotropic/anisotropic reference case | Numerically checked with documented tolerance and limitations |
| Chan valid and difficult cases | Convergence or unavailable status; compare reference |
| Missing/invalid covariance or radius | No invented Pc |
| Fresh vs stale TLE/weather | Explicit data quality status and honest pass-result availability |
| Known pass geometry reference | Compare times/elevation/duration under matched settings |
| Missing TEC or invalid IONEX | Unknown, no fabricated penalty |
| Quality score with configuration change | Report components and config hash; no operational guarantee |
| Temporal dataset partition | No event or future-data leakage |
| Baseline vs LSTM evaluation | Reproducible actual metrics and sample counts |
| Uncertain/out-of-distribution sequence | Uncertainty flag or abstention |
| Original report packet | Hybrid signature, report integrity and receipt verified where supported |
| Modified evidence/model/data hash | Verification fails |
| Wrong operation or target | No authorization reuse across report and upgrade policies |

All aviation/space decisions remain subject to qualified flight-dynamics and mission-specific review. Use offline synthetic/public retrospective research only for the hackathon. No user should rely on this prototype to command or protect an operating spacecraft or decide an actual collision-avoidance maneuver.

### 25.13 Updated hackathon phases

| Phase | Work | Delivery gate |
|---|---|---|
| Core A–D (Dec 22–24) | Confirm rules; verify real native PQ; canonical release policy; real guarded Testnet upgrade | Original P0 mandatory |
| Core E–F (Dec 25–26) | Actual contract test evidence, CLI and Dioxus viewer | End-to-end core verified |
| Space spike (only after P0) | Build one small original space reference fixture and report; capture exact data/algorithm hashes | Actual reproducible calculation |
| Evidence stretch (Dec 27 only if stable) | Sign report with shared hybrid layer; implement separate registry operation if securely feasible | Show valid and altered evidence results; ledger proof only if actually deployed |
| Submission (Dec 28) | Record core story, optional real space proof, document all three source references, licenses and unimplemented modules | Honest evidence and early submission |
| Future 30–90 days | Rust OCM/CDM ingestion, sieve/oracle validation, Foster/Chan, pass geometry, NOAA weather | Each module independently tested |
| Future 2027 research | TEC grids, baseline and independent LSTM evaluation, uncertainty, stronger provenance, qualified review | Report genuine validation results; no operational readiness assumption |

If the hackathon organizers do not score reused code, implement original compatible modules and disclose any permitted dependencies; do not claim prior projects' development. If the full aerospace proof is not ready, present it explicitly as a roadmap/use case, not a current capability.

### 25.14 Demo and judge pitch extension

Keep the 3-minute core demo from Section 19. If the aerospace evidence extension is actually verified, replace a nonessential UI segment with a short proof:

- Show a generated conjunction or pass-quality research report with its real input and method hashes.
- Review what is and is not scientifically validated.
- Hybrid-sign and independently verify the packet; show a ledger receipt only if the dedicated on-chain operation was deployed and confirmed.
- Alter the report bytes and demonstrate verification failure.
- Explain that ChivyxGurad helps protect *who approved which exact version and evidence*, not predict or prevent a real physical collision through blockchain.

Updated optional one-line pitch:

> ChivyxGurad connects post-quantum release authorization with independently verifiable scientific and software evidence on Stellar, using aerospace intelligence as a concrete high-assurance application.

### 25.15 New risks and honest claims

| Risk | Response |
|---|---|
| Space features dilute the event focus | Core P0 is mandatory; deliver small connected vertical slice before additional modules |
| Mathematical model or coordinate error | Explicit assumptions, independent reference checks and qualified review |
| Misleading precision or stale data | Data freshness, unavailable states and transparent quality flags |
| Invalid covariance or unsupported approach assumptions | Withhold conditional probability |
| Inaccurate or uncalibrated AI forecast | Strong baselines, grouped chronological evaluation, uncertainty, abstention |
| Sensitive data/metadata disclosed | Minimal commitments, pseudonyms, permitted datasets, restricted storage |
| Scientific error signed by an authorized reviewer | Explain signature guarantees; scientific validity requires independent validation |
| Copying external projects / incompatible licensing | Original work, permission and license checks, citations and attribution |
| Excess compute/dataset size | Small fixed benchmark subset, local CPU/available GPU, no paid training |
| Real operational use of prototype | Research-only status, no command paths, external flight-dynamics review required |

### 25.16 Aerospace references

Reviewed as source inspiration and relevant technical context. Repository results are the authors' own reported results, not ours.

- **A1:** [Nishant7p/OrbitGuard](https://github.com/Nishant7p/OrbitGuard), [validation methodology](https://github.com/Nishant7p/OrbitGuard/blob/main/docs/VALIDATION.md), [algorithms](https://github.com/Nishant7p/OrbitGuard/blob/main/docs/ALGORITHMS.md). Public repository describes conjunction analysis and independent validation. Verify license at selected revision before reuse.
- **A2:** [nilabh-astrophysics/orbitguard](https://github.com/nilabh-astrophysics/orbitguard), [README](https://github.com/nilabh-astrophysics/orbitguard/blob/main/README.md), [author discussion on SatNOGS](https://community.libre.space/t/space-weather-aware-pass-quality-scorer-for-ground-station-operators-looking-for-feedback/14836). Geometry/weather scoring; TEC is listed as a planned integration in the README.
- **A3:** [CelestiAI-Org/Orbitguard](https://github.com/CelestiAI-Org/Orbitguard), [README](https://github.com/CelestiAI-Org/Orbitguard/blob/main/README.md). Describes historical CDM preprocessing and the team's skip-connection LSTM. Claims and results require independent evaluation for our implementation.
- **A4:** [NASA CARA 2D probability of collision SDK](https://software.nasa.gov/software/GSC-18016-1) and [public CARA software](https://www.nasa.gov/cara/publicly-available-cara-software/). Authoritative reference for collision probability calculations and their scope.
- **A5:** [NASA conjunction event prediction](https://www.nasa.gov/cara/step-1-conjunction-event-prediction/). Distinction between screening and collision-risk assessment.
- **A6:** [NOAA Planetary K-index](https://www.spaceweather.gov/products/planetary-k-index) and [NOAA geophysical alert data](https://www.spaceweather.gov/products/geophysical-alert-wwv-text). Official sources for geomagnetic context and solar flux information.
- **A7:** [NOAA SWPC data directory](https://services.swpc.noaa.gov/products/). Verify current product formats and terms before coding ingestion.
- **A8:** [CCSDS publications](https://public.ccsds.org/Publications/AllPubs.aspx). Resolve and review appropriate current OCM, OMM and CDM message standards before implementing any standards-compliance claim.

---

## Final recommendation

Build the smallest complete demonstration of **post-quantum hybrid release authorization with verified artifact identity, real behavioral test evidence, and an actual guarded Stellar smart contract upgrade**. A general scanner, wallet, AI chatbot or huge security dashboard is not the target. A trustworthy, reproducible project with a coherent threat model and one technically meaningful native Stellar innovation is more compelling than many unverified features.

**First implementation task:** confirm hackathon AI eligibility and run a local plus Testnet ML-DSA-65 verification spike before writing the full application. After achieving P0, integrate the first independently computed aerospace evidence packet. The full orbital and AI engine remains a clearly defined, separately validated product roadmap.
