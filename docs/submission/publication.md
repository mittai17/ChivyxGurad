# ChivyxGurad publication handoff

**Draft for review.** Intended destination: `https://github.com/mittai17/ChivyxGurad`. The operator selected [Apache-2.0](../../LICENSE) for project-owned source. No repository creation, push, Pages deployment, or hackathon submission is authorized by this document.

## Public submission copy

**One line:** ChivyxGurad helps Soroban maintainers test and authorize the exact WASM bytes they intend to deploy.

**Description:** Compare an installed contract executable with an upgrade candidate, review the differential test report, and approve a manifest that binds the candidate and report to a specific contract, policy epoch, release sequence and expiry. The guarded counter requires both Ed25519 and ML-DSA-65 approval signatures. The verifier checks the packet independently; a confirmed Testnet upgrade also requires matching ledger state and a receipt. The Studio and terminal dashboard are read-only evidence viewers.

**How to run:** Run `bash scripts/local-demo.sh` from the repository root after installing the pinned tools. See the [README](../../README.md#how-to-run) and [local fixture demo](demo-storyboard.md#local-recording-commands). The local demo needs no account, disposable keys, funding, or live RPC. The [fresh Testnet run](testnet-scope.md#completed-evidence-and-independent-replay) was independently replayed from the completed packet. Use the [dated Testnet record](../testnet.md) for separate historical evidence and its limits. Add the bundle download URL only after publication is approved and the download is accessible.

**Limitations:** This is an unaudited Testnet prototype for one guarded Soroban ABI. Hybrid signatures protect contract-level approval, not the outer Stellar account transaction. A signed report does not prove that tests were exhaustive. Aerospace components are research only and not part of the demo. See [known limitations](../limitations.md), [dependency notices](../../THIRD_PARTY_NOTICES.md), and [draft AI/prior-work disclosures](disclosures.md).

## Review before pushing

- [ ] Select the exact commit and inspect the complete source candidate, including newly added and previously untracked files. Exclude private configuration, signing and recovery files, local journals, caches and temporary QA artifacts.
- [ ] Confirm eligibility, registration, prior-work inventory, AI disclosure and any required organizer clarification against the [submission checklist](submission-checklist.md). Review the signed-in form before submission; a video is optional.
- [ ] Re-run the documented [clean-checkout checks](../ci.md#clean-checkout-onboarding-verification) on the selected commit. Report raw RustSec findings separately from the accepted CI gate. A source-only release does not authorize binaries; review actual dependency notices and redistribution requirements before attaching compiled artifacts.
- [ ] Verify the exact public-safe evidence set, not just the working directory. Confirm packet contents, hash manifest and re-verification instructions. Keep simulation errors distinct from failed ledger transactions. Check that referenced files and URLs are accessible without owner access.
- [ ] Obtain final approval for the exact destination, commit and public scope. Then run hosted CI and verify the run from the published commit. Do not run the optional Pages publication job or submit to DoraHacks without separate approval.
