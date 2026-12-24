# Hackathon Research — Stellar Hacks: Full Orbit (DoraHacks)

> **Verification date:** 2026-12-24 (cross-checked against DoraHacks public event pages and repository checklist [submission-checklist.md](../submission/submission-checklist.md) checked 2026-12-23).
> **Scope rule:** Facts below distinguish verified public event documentation from unverified/signed-in-only fields and local repository drafts.

---

## 1. Event Identity & Timeline

| Field | Verified Public Fact | Source / Notes |
|---|---|---|
| **Event Name** | **Stellar Hacks: Full Orbit** | DoraHacks (`https://dorahacks.io/hackathon/stellar-hacks-full-orbit/detail`) |
| **Organizer** | Stellar Development Foundation (SDF) | Virtual global hackathon on DoraHacks |
| **Positioning / Theme** | "2026 Year in Review" ("The '26 Mixtape") — wide-open, no mandatory theme or single tech stack | Builders leverage Stellar 2026 upgrades (Protocol 30 "Bell", ZK primitives, smart accounts, cross-chain rails, AI agent payments) |
| **Submission Window** | Opens **2026-12-14 16:00 UTC**; cutoff **2026-12-29 20:00 UTC** (**2026-12-30 01:30 IST**) | DoraHacks official countdown governs per Rules §2; some third-party/summary listings cite Dec 10–29 for the broader event period |
| **Total Prize Pool** | **$10,000 USD** paid in **XLM** across the top 10 submissions | 1st: $3,000 · 2nd: $2,000 · 3rd: $1,250 · 4th: $1,000 · 5th: $750 · 6th–10th: $400 each |

---

## 2. Official Judging Rubric (100 Points Total)

DoraHacks public Details define four weighted criteria totaling **100 points**:

| Criterion | Weight | Official Evaluation Question & Emphasis |
|---|---:|---|
| **Working product** | **30 points** | *"Does it build, run, and do what your README says?"* What actually runs counts more than what is claimed; anything judges cannot confirm counts as not done, so teams are instructed to be upfront about unfinished parts. |
| **Innovation** | **25 points** | *"Is this new for Stellar, or a real twist on a known idea?"* |
| **Market fit** | **25 points** | *"Who is it for, and would they actually use it?"* |
| **Code quality** | **20 points** | *"Would another developer trust it and build on it?"* |

> **Key takeaway for ChivyxGurad:** Because **Working product** is the single largest bucket (30 pts) and **Code quality** (20 pts) rewards developer trust, reproducible local demos (`bash scripts/local-demo.sh`), clean-checkout build instructions, independently verifiable Testnet contract IDs/tx hashes, and honest limitation disclosures directly drive rubric alignment.

---

## 3. Suggested Build Ideas & Thematic Alignment

The DoraHacks event page publishes tiered build prompts ("Mild to Spicy"):

- **Mild:** Multi-oracle price guards, cross-chain deposit flows (Circle CCTP), verified source registry deployments.
- **Medium:** Agent wallets with strict budget limits, CLI checkout plugins, tokenized asset yield-routing, public analytics dashboards for `x402`/`MPP` payments.
- **Spicy:** **Quantum-safe smart accounts (`ML-DSA`)**, confidential token wallets with view-keys for auditors, **fleet-wide smart contract factory upgrades**.

**ChivyxGurad alignment:** ChivyxGurad sits squarely in the **"Spicy"** tier—combining **Protocol 30 native `ML-DSA-65` post-quantum authorization** with **deterministic Soroban contract upgrade assurance**—while also supporting developer tooling ("developer tooling" is explicitly named in event Details) and verified artifact/build commitments.

---

## 4. Submission Requirements & Eligibility Rules

| Requirement | Public Rule / Detail | Current ChivyxGurad Readiness |
|---|---|---|
| **Public Open-Source Repo** | Public GitHub, GitLab, or Bitbucket repository containing full source code | **Published** — [ChivyxGurad v0.1.0](https://github.com/mittai17/ChivyxGurad/releases/tag/v0.1.0) (`Apache-2.0`). Local Studio changes are not part of the published release. |
| **Clear README** | Must explain what it does, who it is for, step-by-step setup/run instructions, and upfront status of unfinished/mocked parts | The one-command demo passed at the public tag. The [hosted CI run](https://github.com/mittai17/ChivyxGurad/actions/runs/51513390691) covers that release commit only. |
| **Live Stellar Deployment** | Must run on Stellar **Testnet** or **Mainnet** with inspectable contract IDs or transaction hashes | **Verified on Testnet** — `demo-target` (`CAA7LW47...`, `CAYFFCT5...`), `release-gate` (`CCH24WHX...`), and confirmed upgrade/receipt tx hashes (`docs/testnet.md`, `docs/submission/testnet-scope.md`) |
| **Demo Video** | **Optional** per Details and Rules §4 (no mandated duration or format) | **Local 3-minute captioned walkthrough prepared; not uploaded** — built from the final native Studio capture and public evidence |
| **Prior Work & Window** | Rules §4: **only work done during the submission period is scored**; judges evaluate the repo as it stands at cutoff; original or validly licensed third-party work required | Current git history starts 2026-12-22 IST; pre-window specifications/assets must be inventoried if any exist (`docs/submission/disclosures.md`) |
| **Eligibility & Payout** | Rules §§3–4, §§6–9: solo or team registration, age/majority, sanctions/residence compliance, tax/KYC & publicity terms for XLM payout | **Operator verification required** prior to submission |

---

## 5. AI Tooling & Disclosure Policy

1. **Event Guidance:** The DoraHacks event **Resources** tab (`#ai-development-assistance`) explicitly recommends Stellar AI developer tools—including **Raven MCP** (`raven.stellar.org`), **Stellar Skills** (`stellar-dev-skill`), and agent-friendly `stellar-cli` flows—and highlights `x402` and `MPP` agent payments.
2. **Disclosure Requirement Status:** As checked in [submission-checklist.md](../submission/submission-checklist.md) (2026-12-23) and web searches on 2026-12-24, the public **Details** and **Rules** pages do not publish a specific AI-disclosure template or authorship-ratio limit, and the signed-in DoraHacks submission form has not been inspected.
3. **ChivyxGurad Posture:** Because substantial multi-agent AI coding assistance was used under human direction, ChivyxGurad maintains explicit disclosures in [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md#ai-tooling-disclosure) and [disclosures.md](../submission/disclosures.md). **Rule:** Recommending AI developer tools in Resources does not constitute organizer approval of multi-agent authorship; the operator should confirm any signed-in form prompts and retain organizer clarification if needed.

---

## 6. Observed Public Full Orbit & Recent Stellar Ecosystem Context

Web searches against `dorahacks.io` and GitHub (2026-12-24) confirmed the event structure, Protocol 30 ("Bell") mainnet activation in late November 2026, and active ecosystem builds around:
- **Post-quantum smart accounts** using CAP-87 (`Nido`, `Manatee`, `Crossmint` + MoneyGram).
- **AI agent guardrails & payments** (`x402`, `MPP`, `Stellar Agent Guard`, `Raven MCP`, `stellar-dev-skill`).
- **Contract verification & upgrade standards** (`SEP-55`, `SEP-58`, OpenZeppelin Stellar `Upgradeable`/`UpgradeableMigratable`, CoinFabrik `Scout`, Certora `Sunbeam`).

*Limitation:* The public [Builds tab](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/build) explicitly says the organizer set the list to private. Individual public BUIDLs are a non-exhaustive sample, not a confirmed entrant roster. See [COMPETITOR_ANALYSIS.md](COMPETITOR_ANALYSIS.md).
