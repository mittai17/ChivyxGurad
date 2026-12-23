# ADR 004: Bind P1 policy changes without changing the manifest wire format

**Status:** Implemented for local verification. No Testnet policy transition is claimed.

Use the existing `OperationKind` discriminants and the exact 340-byte V1 manifest. Distinguish
operation-specific effects at the contract entrypoints. A standalone gate records approvals;
only the target can change its executable.

- Independent Ed25519 review approvals sign the digest of the canonical manifest under a
  separate domain. They count keys, not identities. The roster cannot contain the classical
  approval key and is independent of the hybrid signing pair.
- Use `report_hash` for the domain-separated replacement key commitment in a rotation manifest.
  Freeze and unfreeze use a zero report hash. All three operations require the next sequence and
  advance the policy epoch under the current approvals. Standard upgrade manifest meanings do
  not change.
- Keep the historical persistent policy layout readable when both reviewer fields are absent.
  Do not accept a partially populated reviewer policy as legacy. A valid, authorized mutation
  writes the current layout without discarding the counter or earlier receipts.
- Transport P1 review data and rotation preimages as separate public JSON evidence. The offline
  verifier checks it against the supplied pre-transition policy. Live verification requires
  more than an unchanged executable and is not inferred from an offline policy packet.

The shared native contract implementation and host implementation are checked against the
same [domain vectors](../../fixtures/test-vectors/policy_v1_golden.txt).
