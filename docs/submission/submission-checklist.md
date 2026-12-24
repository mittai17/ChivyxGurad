# Full Orbit submission checklist

**Draft only.** No organizer approval, public release, or submission is recorded here.

**Decision:** Go for local preparation; no-go for publication or submission. See the [verification handoff and remaining gates](phase-1-verification.md#go--no-go).

The [publication handoff](publication.md) contains the proposed public submission copy and exact-destination review checklist.

## Official public rules, checked 2026-12-23

| Item | What the first-party sources say |
|---|---|
| Cutoff | The [DoraHacks event timeline](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/detail) shows opening **2026-12-14 16:00 UTC** and cutoff **2026-12-29 20:00 UTC** (**2026-12-30 01:30 IST**). The [Official Rules §2](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/rules) designate the DoraHacks countdown as the official clock; no late entries. Recheck before acting. |
| Entry and scope | [Details](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/detail) names developer tooling and explicitly accepts Testnet. [Rules §§3–4](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/rules) allow solo or team entries and require registration; every entrant must satisfy the age/majority, residence/sanctions, lawful crypto holding, affiliation and agreement conditions. This is not a determination that any entrant qualifies. |
| Source and evidence | [Details](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/detail) requires public full source on GitHub, GitLab or Bitbucket; a clear README with audience, scope and reproducible run instructions; and inspectable Stellar contract IDs or transaction hashes. Put setup, non-secret environment requirements and a demo start command in a “How to run” section (or supply a live link for the run path). Mark unfinished or mocked parts. |
| Prior work and originality | [Rules §4](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/rules) says **only work done during the submission period is scored** and judges use the repository as it stands at the cutoff. Work must be original or used under valid third-party licenses. Do not claim older work as new; the rule does not establish blanket approval for this project's prior material. |
| AI | [Event Resources: AI Development Assistance](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/resources#ai-development-assistance) recommends Stellar AI developer tools. The public [Details](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/detail) and [Rules](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/rules) reviewed do not state a dedicated AI disclosure rule, required format or scope-of-authorship limit. Tool guidance is **not** organizer approval for substantial multi-agent implementation. See [draft disclosures](disclosures.md). |
| Video | [Details](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/detail) and [Rules §4](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/rules) say a video is **optional**. They specify no duration or format; three minutes is our target. The signed-in form was not inspected. |
| Prize acceptance | Review [Rules §§6–9](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/rules) separately: XLM payment, designated payee, identity/sanctions checks and possible team verification, tax paperwork, and publicity terms. Do not put personal verification data in the repo. |

## Evidence to package

- [ ] Point the README at the [local demo commands](demo-storyboard.md#local-recording-commands), [architecture and trust boundaries](release-flow.md), [limitations](../limitations.md) and [third-party notices](../../THIRD_PARTY_NOTICES.md). Run from the intended public commit in a clean checkout without relying on private files. Link test/CI results only after they are observed on that commit; hosted Actions and a public Studio URL are not evidenced by local runs.
- [ ] Use the [2026-12-23 Testnet record](../testnet.md#read-only-acceptance-recheck) for full IDs, receipts, ledger heights and final statuses. A and K are confirmed historical upgrade transactions; G and H are confirmed broadcast failures. B–F and I are original simulation/offline outcomes, not on-chain failures or part of the independent recheck. Case J documents state preservation. The standalone gate reviewer approval recorded an approval, not an upgrade.
- [ ] Recover the original public-safe packet/report bytes and simulation transcripts if available. The original A/K CLI verifications were recorded, not replayed in the read-only recheck. K supersedes A, so A cannot verify as the **current** release. Replay K only if its original packet is available, its V3 scope still matches active policy/executable/version/sequence, and the RPC still serves the needed evidence. Otherwise show ledger evidence and state the packet limitation; do not recreate missing production bytes from local builds.
- [x] Complete and independently replay the [fresh Testnet release](testnet-scope.md#completed-evidence-and-independent-replay). A separate import verified the same upgrade transaction, receipt and current executable; this does not recover historical A/K evidence.
- [ ] Review and approve the completed public-safe bundle for upload. Link it only after its download URL exists and can be opened without owner access.
- [ ] Review intended public source, commit history, license files/notices, artifacts and screenshots for secrets, credentials, local identity aliases, private data and unpublished material. Review [P0](../p0-handoff.md), [P1](../p1-handoff.md) and [P2](../p2-handoff.md) evidence separately. Leave aerospace research out of the core Testnet claim.
- [ ] If recording, use the [three-minute storyboard](demo-storyboard.md). Verify that audience-facing links work without owner access. No video or dashboard URL until one exists.
- [ ] Re-run the [full working-tree checks](phase-1-verification.md) on the exact public commit in a clean checkout and record hosted Actions results separately. The current locked test run passed all 111 tests, including the research packages; it is not evidence for an exact public commit.
- [ ] Keep Aerospace Intelligence out of the Studio/demo claim: it is roadmap-only research, not a shipped screen or operational capability.

## Operator decisions before any release

1. Confirm entrant eligibility and prior-work inventory. Approve the exact disclosure; if eligibility for the actual AI workflow or treatment of any prior material remains unclear, obtain and retain written organizer clarification before proceeding. Do not treat silence as approval.
2. Choose and authorize the exact public remote and commit after license and redaction review. Decide whether to include an optional video or dashboard. Neither a public push nor deployment is implied by this checklist.
3. Use the completed fresh Testnet packet as the reproducible demo evidence. Keep unavailable original packets and transcripts labeled as historical limitations. Any further Testnet write requires new exact scope approval.
4. Operator only: review the current countdown and form before entering. Aim for December 28 IST if ready; do not submit if an essential requirement remains unmet. Keep the submission receipt privately if entry is later authorized.
