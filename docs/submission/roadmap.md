# ChivyxGurad Roadmap

Dates and milestones are engineering ambitions, not promises of external Stellar upgrades or production readiness.

| Horizon | Focus | Concrete Deliverables & Gates |
|---|---|---|
| **Completed (Dec 2026)** | P0/P1 Core & Testnet Proof | 340-byte `ReleaseManifestV1`, Ed25519 + FIPS 204 ML-DSA-65 signing, `demo-target` & `release-gate` Testnet deployments (`CAA7LW47...`, `CCH24WHX...`), historical A/K upgrade and reviewer-approval evidence plus G/H on-chain failures (B–F/I simulation-only), nine-area read-only Studio, optional read-only terminal dashboard, shell completion, SHA-pinned CI workflows |
| **In Progress (Section 25 Research)** | ChivyxGurad Space Prototype | 7 pure-Rust research crates (`space-data`, `conjunction`, `collision-pc`, `credibility`, `space-weather`, `ground-pass`, `risk-ai`) + `space-evidence` & `space-evidence-registry` (`SpaceEvidenceManifestV1`) — strictly non-operational research fixtures; Aerospace Intelligence remains roadmap-only, not a functional Studio screen |
| **Next 30 Days** | Hardening & Adoption | Hosted GitHub Actions + public read-only Studio Pages deploy, external Soroban maintainer feedback, independent code review, and expanded interface regression corpus |
| **Next 90 Days** | Governance & CI Integration | Hardware/air-gapped offline signing UX, GitHub Action composite wrapper for Soroban projects, automated `release-gate` CLI flows (rotation/freeze/reviewers), and SEP-55 build attestation integration |
| **Longer Term (P2)** | Platform & Crypto-Agility | Contract-account (`__check_auth`) integration, Stage 2 classic-account migration tooling once live on Stellar, optional MCP read-only/proposal tooling, and additional standardized PQ schemes (e.g., SLH-DSA) where supported |
