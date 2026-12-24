# Draft disclosures for operator review

**AI assistance.** We used substantial AI assistance under human direction, including multiple coding agents for architecture, implementation, review, verification and documentation. The maintainer is responsible for reviewing the final code, checking the evidence and approving any release. This was not an external security audit. [Third-party notices](../../THIRD_PARTY_NOTICES.md) record tooling, dependencies and reference attributions.

**Prior work and attribution.** The current repository history begins on December 22, 2026 IST, within the published window. Commit timestamps do not establish when specifications, templates, code or assets were originally created. Before publishing, inventory any pre-window material and third-party inputs: record source, earliest known date, license or permission, files used, and the work done within the window. Describe pre-window items separately; do not claim them for scoring. Review the project's license and preserve all required notices. Do not certify “no prior work” without operator confirmation.

**Rules status.** [Public Rules §4](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/rules) limit scoring to work during the submission period and require original/licensed work. The [Resources tab](https://dorahacks.io/hackathon/stellar-hacks-full-orbit/resources#ai-development-assistance) recommends AI development tools; it does not approve this project's authorship mix. No specific AI disclosure mandate or format was found in the public event Details or Rules, no signed-in fields were inspected, and no organizer response or project-specific approval is on record. See the [checklist](submission-checklist.md#official-public-rules-checked-2026-12-23).

## Technical limits to keep with the pitch

- Experimental, unaudited Testnet prototype. Not for Mainnet, real funds or general-purpose contract scanning. See the [security policy](../../SECURITY.md) and [known limitations and advisories](../limitations.md).
- The hybrid Ed25519 + ML-DSA-65 policy protects contract-level release approvals. The observed outer transactions use standard Stellar Ed25519 account authorization, not post-quantum transaction signing.
- The signed manifest commits to exact WASM and report bytes. On-chain verification checks approvals, not whether the off-chain tests were truthful, sufficient or exhaustive.
- An authorized replacement of the self-upgrading fixture can remove future guard checks. The standalone gate records policy approvals separately; its receipt does not establish that an external target upgraded.
- Any aerospace material is separate, non-operational research. It is not flight-certified or suitable for spacecraft command or collision-avoidance decisions, and is not evidence for the Stellar release workflow.
