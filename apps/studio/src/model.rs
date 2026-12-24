//! View models, status taxonomy, and cryptographic posture summaries for ChivyxGurad Studio.

use chivyxgurad_evidence::metadata::PolicyAuthorization;
use chivyxgurad_evidence::{
    BuildInfo, DiffReport, InterfaceReport, PolicyPublic, ReceiptRecord, ReleasePacket,
    ReleaseStatus,
};
use chivyxgurad_protocol::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, OperationKind,
    SignerRole,
};
use chivyxgurad_verifier::{CheckStatus, VerificationReport};

use crate::json_mini::{EventPageData, MldsaResourceReport};

/// The nine Studio workspace screens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Screen {
    /// Workspace summary: network, contract ID, active algorithms, release history, verification.
    Overview,
    /// Target and WASM context from local contract evidence.
    Explorer,
    /// Static WASM interface compatibility and deterministic behavioral comparison.
    Comparison,
    /// Scenario failures, regressions, skipped checks, and static interface incompatibilities.
    Findings,
    /// Hybrid cryptographic inventory, ML-DSA resource metering, and PQ protection boundary.
    Quantum,
    /// Canonical manifest fields, lifecycle states, submission journal, and release queue.
    Release,
    /// Pinned hybrid policy, key roles, reviewer threshold, and anti-replay invariants.
    Policy,
    /// Seven-check verification report, artifact inventory, and digest cross-checks.
    Verification,
    /// Indexed Stellar contract events, stored execution receipt, and transaction history.
    History,
}

impl Screen {
    /// Ordered navigation list matching the workspace information architecture.
    pub(crate) const ALL: [Self; 9] = [
        Self::Overview,
        Self::Explorer,
        Self::Comparison,
        Self::Findings,
        Self::Quantum,
        Self::Release,
        Self::Policy,
        Self::Verification,
        Self::History,
    ];

    /// Short sidebar navigation label.
    pub(crate) const fn nav_label(self) -> &'static str {
        match self {
            Self::Overview => "Command Center",
            Self::Explorer => "Contract Explorer",
            Self::Comparison => "Contract Intelligence",
            Self::Findings => "Regression Findings",
            Self::Quantum => "Quantum Security",
            Self::Release => "Releases",
            Self::Policy => "Policy & Authorization",
            Self::Verification => "Evidence Explorer",
            Self::History => "Transactions",
        }
    }

    /// Navigation group heading for sidebar organization.
    pub(crate) const fn group(self) -> &'static str {
        match self {
            Self::Overview | Self::Explorer => "Workspace",
            Self::Comparison | Self::Findings | Self::Quantum => "Analysis",
            Self::Release | Self::Policy | Self::Verification | Self::History => {
                "Governance & Proof"
            }
        }
    }

    /// Full page title rendered in the screen header.
    pub(crate) const fn title(self) -> &'static str {
        match self {
            Self::Overview => "Command Center",
            Self::Explorer => "Smart Contract Explorer",
            Self::Comparison => "Contract Intelligence",
            Self::Findings => "Regression Findings",
            Self::Quantum => "Quantum Security Center",
            Self::Release => "Release Management",
            Self::Policy => "Policy & Authorization",
            Self::Verification => "Evidence Explorer",
            Self::History => "Transaction Explorer",
        }
    }

    /// Concise screen purpose displayed below the heading.
    pub(crate) const fn subtitle(self) -> &'static str {
        match self {
            Self::Overview => {
                "Review the current release, its evidence, and what still needs confirmation."
            }
            Self::Explorer => {
                "Inspect the contract, policy snapshot, and WASM interface in your loaded evidence."
            }
            Self::Comparison => {
                "Static WASM interface compatibility and deterministic behavioral comparison."
            }
            Self::Findings => {
                "Observed scenario failures, execution errors, skipped checks, and interface regressions."
            }
            Self::Quantum => {
                "Hybrid Ed25519 + ML-DSA-65 posture, cryptographic readiness, and Soroban host resource metering."
            }
            Self::Release => {
                "Canonical 340-byte manifest fields, release lifecycle state, and submission journal."
            }
            Self::Policy => {
                "Pinned gate policy, signer roles, independent reviewer threshold, and anti-replay bounds."
            }
            Self::Verification => {
                "Independent seven-check verification report, artifact inventory, and digest commitments."
            }
            Self::History => {
                "Indexed finalized contract events, stored execution receipts, and transaction reconciliation."
            }
        }
    }

    /// Tests whether every word in the palette query matches this page's navigation metadata.
    pub(crate) fn matches_query(self, query: &str) -> bool {
        let aliases = match self {
            Self::Overview => "overview home pipeline",
            Self::Explorer => "contract target wasm abi inventory",
            Self::Comparison => "diff tests baseline candidate",
            Self::Findings => "failures regressions scenarios",
            Self::Quantum => "post quantum pq mldsa ed25519",
            Self::Release => "manifest upgrade approvals",
            Self::Policy => "keys roles epoch authorization",
            Self::Verification => "verify signature digest packet",
            Self::History => "tx events ledger receipts history",
        };
        let searchable = format!("{} {} {aliases}", self.title(), self.nav_label()).to_lowercase();
        query
            .to_lowercase()
            .split_whitespace()
            .all(|word| searchable.contains(word))
    }
}

/// Visual tone for status badges and notices.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StatusTone {
    /// Confirmed success or verified check.
    Success,
    /// Ready or active primary capability.
    Accent,
    /// Pending, draft, or awaiting action.
    Warn,
    /// Failed, rejected, or incompatible.
    Danger,
    /// Unavailable, incomplete, superseded, or not checked.
    Neutral,
}

impl StatusTone {
    pub(crate) const fn css_class(self) -> &'static str {
        match self {
            Self::Success => "tone-success",
            Self::Accent => "tone-accent",
            Self::Warn => "tone-warn",
            Self::Danger => "tone-danger",
            Self::Neutral => "tone-neutral",
        }
    }
}

/// Unified Studio status covering all Master Plan §13.3 states plus Pending and Unavailable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum StudioStatus {
    /// Unsigned manifest.
    Draft,
    /// Observed differential test failures.
    TestsFailed,
    /// Missing one or both required hybrid approvals.
    AwaitingApprovals,
    /// Hybrid signatures and local checks pass; not yet executed on-chain.
    Ready,
    /// Submission recorded; final ledger result not confirmed.
    Submitted,
    /// Transaction or reconciliation is actively pending confirmation.
    Pending,
    /// Policy, signature, digest, or ledger transaction failed.
    Rejected,
    /// On-chain execution recorded or confirmed, without full independent live verification.
    Executed,
    /// Receipt imported without a matching, locally checked release packet.
    ImportedReceipt,
    /// Indexed event imported without independent release reconciliation.
    IndexedEvent,
    /// Independent verifier confirmed all seven checks including live ledger outcome.
    Verified,
    /// Missing required packet files, unsupported policy, or partial evidence.
    Incomplete,
    /// Historical release no longer matching the active contract executable.
    Superseded,
    /// No evidence, packet, or ledger data loaded for this surface.
    Unavailable,
}

impl StudioStatus {
    /// Ordered lifecycle states for display in the Release Management state matrix.
    pub(crate) const ALL: [Self; 14] = [
        Self::Draft,
        Self::TestsFailed,
        Self::AwaitingApprovals,
        Self::Ready,
        Self::Submitted,
        Self::Pending,
        Self::Rejected,
        Self::Executed,
        Self::ImportedReceipt,
        Self::IndexedEvent,
        Self::Verified,
        Self::Incomplete,
        Self::Superseded,
        Self::Unavailable,
    ];

    /// Human-readable status badge label.
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Draft => "Draft",
            Self::TestsFailed => "Tests failed",
            Self::AwaitingApprovals => "Awaiting approvals",
            Self::Ready => "Ready",
            Self::Submitted => "Submitted",
            Self::Pending => "Pending",
            Self::Rejected => "Rejected",
            Self::Executed => "Receipt recorded",
            Self::ImportedReceipt => "Imported receipt — unverified",
            Self::IndexedEvent => "Indexed event",
            Self::Verified => "Verified",
            Self::Incomplete => "Incomplete",
            Self::Superseded => "Superseded",
            Self::Unavailable => "Unavailable",
        }
    }

    /// Semantic CSS tone for this status.
    pub(crate) const fn tone(self) -> StatusTone {
        match self {
            Self::Verified => StatusTone::Success,
            Self::Ready => StatusTone::Accent,
            Self::Draft | Self::AwaitingApprovals | Self::Submitted | Self::Pending => {
                StatusTone::Warn
            }
            Self::Rejected | Self::TestsFailed => StatusTone::Danger,
            Self::Incomplete
            | Self::Superseded
            | Self::Unavailable
            | Self::Executed
            | Self::ImportedReceipt
            | Self::IndexedEvent => StatusTone::Neutral,
        }
    }

    /// Honest explanation of what this status establishes and what remains unverified.
    pub(crate) const fn explanation(self) -> &'static str {
        match self {
            Self::Draft => {
                "No signed release has been established. A passing local comparison alone cannot authorize an upgrade."
            }
            Self::TestsFailed => {
                "Differential test suite reported failing or incomplete scenarios; release is blocked."
            }
            Self::AwaitingApprovals => {
                "One hybrid signature is valid; the second independent Ed25519 or ML-DSA-65 signature is still missing."
            }
            Self::Ready => {
                "Offline artifact, differential test, signature, and policy checks pass. On-chain execution is not confirmed here."
            }
            Self::Submitted => {
                "A transaction hash was recorded locally, but final ledger outcome has not been reconciled."
            }
            Self::Pending => {
                "Submission or ledger confirmation is pending final settlement; do not treat as executed."
            }
            Self::Rejected => {
                "Evidence could not be loaded or did not pass validation. Check the details before relying on this release."
            }
            Self::Executed => {
                "The stored receipt matches the manifest. Studio did not verify the live transaction or executable."
            }
            Self::ImportedReceipt => {
                "This local receipt has not been reconciled with a verified release."
            }
            Self::IndexedEvent => "This imported event does not establish release execution.",
            Self::Verified => {
                "All seven independent verification checks passed, including live finalized transaction and observed executable."
            }
            Self::Incomplete => {
                "Required packet artifacts or pinned policy metadata are missing; verification cannot complete."
            }
            Self::Superseded => {
                "Historical release no longer matches the currently observed active contract executable."
            }
            Self::Unavailable => {
                "No release packet, comparison report, or indexed ledger page is currently loaded."
            }
        }
    }

    /// Maps a [`ReleaseStatus`] from `chivyxgurad-evidence` into [`StudioStatus`].
    pub(crate) fn from_release_status(status: ReleaseStatus) -> Self {
        match status {
            ReleaseStatus::Draft => Self::Draft,
            ReleaseStatus::TestsFailed => Self::TestsFailed,
            ReleaseStatus::AwaitingApprovals => Self::AwaitingApprovals,
            ReleaseStatus::Ready => Self::Ready,
            ReleaseStatus::Submitted => Self::Submitted,
            ReleaseStatus::Rejected => Self::Rejected,
            ReleaseStatus::Executed => Self::Executed,
            ReleaseStatus::Verified => Self::Verified,
            ReleaseStatus::Superseded => Self::Superseded,
            _ => Self::Incomplete,
        }
    }
}

/// Parsed state of a local `submission.txt` journal file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SubmissionJournal {
    /// Single valid 64-hex transaction hash awaiting final confirmation.
    Pending { tx_hash: String },
    /// Recorded transaction hash marked `FAILED`.
    Failed { tx_hash: String },
    /// Empty, truncated, or unparseable journal requiring manual reconciliation.
    Malformed {
        /// Bounded, printable preview of the local journal bytes.
        raw_preview: String,
    },
}

/// Presence classification for a canonical packet file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ArtifactPresence {
    /// Regular non-symlink file exists in the packet directory.
    Present,
    /// File is absent from the packet directory.
    #[default]
    Absent,
}

impl ArtifactPresence {
    pub(crate) const fn is_present(self) -> bool {
        matches!(self, Self::Present)
    }
}

/// Presence status of canonical files inside a loaded packet directory.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct PacketArtifactInventory {
    pub(crate) manifest_bin: ArtifactPresence,
    pub(crate) manifest_json: ArtifactPresence,
    pub(crate) candidate_wasm: ArtifactPresence,
    pub(crate) report_json: ArtifactPresence,
    pub(crate) build_info_json: ArtifactPresence,
    pub(crate) classical_sig_bin: ArtifactPresence,
    pub(crate) pq_sig_bin: ArtifactPresence,
    pub(crate) policy_public_json: ArtifactPresence,
    pub(crate) policy_authorization_json: ArtifactPresence,
    pub(crate) receipt_json: ArtifactPresence,
    pub(crate) submission_txt: ArtifactPresence,
}

impl PacketArtifactInventory {
    /// Returns ordered `(filename, presence, constraint)` tuples for the Verification screen.
    pub(crate) fn rows(&self) -> [(&'static str, ArtifactPresence, &'static str); 11] {
        [
            (
                "manifest.bin",
                self.manifest_bin,
                "Exact 340 bytes (required)",
            ),
            (
                "manifest.json",
                self.manifest_json,
                "Derived JSON view (<= 1 MiB)",
            ),
            (
                "candidate.wasm",
                self.candidate_wasm,
                "Compiled contract (<= 2 MiB)",
            ),
            (
                "report.json",
                self.report_json,
                "Differential suite output (<= 4 MiB)",
            ),
            (
                "build-info.json",
                self.build_info_json,
                "Build provenance (<= 1 MiB)",
            ),
            (
                "classical-signature.bin",
                self.classical_sig_bin,
                "Ed25519 signature (exact 64 bytes)",
            ),
            (
                "pq-signature.bin",
                self.pq_sig_bin,
                "ML-DSA-65 signature (exact 3,309 bytes)",
            ),
            (
                "policy-public.json",
                self.policy_public_json,
                "Pinned policy snapshot (<= 1 MiB)",
            ),
            (
                "policy-authorization.json",
                self.policy_authorization_json,
                "Reviewer / rotation evidence (<= 1 MiB)",
            ),
            (
                "receipt.json",
                self.receipt_json,
                "Stored execution receipt (<= 1 MiB)",
            ),
            (
                "submission.txt",
                self.submission_txt,
                "Local broadcast journal (<= 80 B)",
            ),
        ]
    }
}

/// Readiness state aligned with `chivyxgurad-cli inventory`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadinessLevel {
    Verified,
    Configured,
    Supported,
    NotSupported,
    Unknown,
}

impl ReadinessLevel {
    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Configured => "configured",
            Self::Supported => "supported",
            Self::NotSupported => "not supported",
            Self::Unknown => "unknown",
        }
    }

    pub(crate) const fn tone(self) -> StatusTone {
        match self {
            Self::Verified => StatusTone::Success,
            Self::Configured | Self::Supported => StatusTone::Accent,
            Self::NotSupported => StatusTone::Danger,
            Self::Unknown => StatusTone::Neutral,
        }
    }
}

/// One row in the Quantum Security Center algorithm posture table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AlgorithmPosture {
    pub(crate) scope: &'static str,
    pub(crate) algorithm: &'static str,
    pub(crate) pubkey_bytes: Option<usize>,
    pub(crate) sig_bytes: Option<usize>,
    pub(crate) readiness: ReadinessLevel,
    pub(crate) note: &'static str,
}

/// One historical release or receipt item observed from loaded packets/receipts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReleaseHistoryEntry {
    pub(crate) label: String,
    pub(crate) release_seq: Option<u64>,
    pub(crate) target_version: Option<u32>,
    pub(crate) policy_epoch: Option<u64>,
    pub(crate) status: StudioStatus,
    pub(crate) wasm_hash_hex: Option<String>,
    pub(crate) tx_hash: Option<String>,
    pub(crate) ledger: Option<u32>,
}

/// Paths entered by the user in the Evidence Source Bar.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct EvidenceInputs {
    /// Primary packet directory or single evidence JSON file.
    pub(crate) primary: String,
    /// Optional supplemental `interface-report.json` path.
    pub(crate) interface_report: String,
    /// Optional supplemental `EventPage` JSON path (`index-events`).
    pub(crate) event_page: String,
    /// Optional supplemental `mldsa-resources.json` path.
    pub(crate) mldsa_resources: String,
}

/// Complete read-only workspace state bound to genuine loaded evidence files.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LoadedWorkspace {
    pub(crate) inputs: EvidenceInputs,
    pub(crate) packet_dir: Option<String>,
    pub(crate) packet: Option<ReleasePacket>,
    pub(crate) verification: Option<VerificationReport>,
    pub(crate) diff_report: Option<DiffReport>,
    pub(crate) interface_report: Option<InterfaceReport>,
    pub(crate) standalone_policy: Option<PolicyPublic>,
    pub(crate) standalone_receipt: Option<ReceiptRecord>,
    pub(crate) event_pages: Vec<EventPageData>,
    pub(crate) resource_report: Option<MldsaResourceReport>,
    pub(crate) submission_journal: Option<SubmissionJournal>,
    pub(crate) artifacts: PacketArtifactInventory,
    pub(crate) release_history: Vec<ReleaseHistoryEntry>,
    pub(crate) errors: Vec<String>,
    pub(crate) warnings: Vec<String>,
}

impl LoadedWorkspace {
    /// Returns the decoded manifest view without making any claim about approvals or finality.
    pub(crate) fn manifest(&self) -> Option<&chivyxgurad_evidence::ManifestView> {
        self.verification.as_ref()?.manifest.as_ref()
    }

    /// Compact workspace network label derived from local evidence rather than connectivity.
    pub(crate) fn network_context(&self) -> String {
        if let Some(m) = self.manifest() {
            return network_name_from_id(&m.network_id).to_owned();
        }
        if let Some(policy) = self.active_policy() {
            return format!(
                "{} · policy snapshot",
                network_name_from_id(&policy.network_id)
            );
        }
        if let Some(receipt) = self.active_receipt() {
            return format!(
                "{} · imported receipt",
                network_name_from_id(&receipt.network_id)
            );
        }
        let mut networks = self.event_pages.iter().map(|page| page.network.as_str());
        if let Some(network) = networks.next() {
            return if networks.all(|other| other.eq_ignore_ascii_case(network)) {
                format!("{} · indexed", canonical_network_label(network))
            } else {
                "Multiple networks · indexed".to_owned()
            };
        }
        "No network in evidence".to_owned()
    }

    /// Derives the honest top-level [`StudioStatus`] across all loaded evidence.
    pub(crate) fn overall_status(&self) -> StudioStatus {
        if !self.errors.is_empty() && self.verification.is_none() && self.diff_report.is_none() {
            return StudioStatus::Rejected;
        }
        if let Some(report) = &self.verification {
            let mut status = StudioStatus::from_release_status(report.overall_status);
            if matches!(status, StudioStatus::Executed | StudioStatus::Ready)
                && let (Some(manifest), Some(policy)) =
                    (report.manifest.as_ref(), self.active_policy())
                && policy.last_release_seq > manifest.release_seq
                && policy.current_wasm_hash != manifest.new_wasm_hash
            {
                status = StudioStatus::Superseded;
            }
            if status == StudioStatus::Submitted
                && matches!(
                    self.submission_journal,
                    Some(SubmissionJournal::Pending { .. })
                )
                && self.active_receipt().is_none()
            {
                return StudioStatus::Pending;
            }
            return status;
        }
        if let Some(diff) = &self.diff_report {
            return if diff.verdict == chivyxgurad_protocol::EvidenceVerdict::Passed {
                StudioStatus::Draft
            } else if diff.verdict == chivyxgurad_protocol::EvidenceVerdict::Incomplete {
                StudioStatus::Incomplete
            } else {
                StudioStatus::TestsFailed
            };
        }
        if self.active_receipt().is_some() {
            return StudioStatus::ImportedReceipt;
        }
        if self.interface_report.is_some()
            || !self.event_pages.is_empty()
            || self.standalone_policy.is_some()
            || self.resource_report.is_some()
        {
            return StudioStatus::Incomplete;
        }
        StudioStatus::Unavailable
    }

    /// Returns the active [`PolicyPublic`] from either the loaded packet or standalone policy file.
    pub(crate) fn active_policy(&self) -> Option<&PolicyPublic> {
        self.packet
            .as_ref()
            .and_then(|p| p.policy_public.as_ref())
            .or(self.standalone_policy.as_ref())
    }

    /// Returns the active [`ReceiptRecord`] from either the loaded packet or standalone receipt file.
    pub(crate) fn active_receipt(&self) -> Option<&ReceiptRecord> {
        self.packet
            .as_ref()
            .and_then(|p| p.receipt.as_ref())
            .or(self.standalone_receipt.as_ref())
    }

    /// Returns the active [`DiffReport`] from either the loaded packet or standalone report file.
    pub(crate) fn active_diff_report(&self) -> Option<&DiffReport> {
        self.packet
            .as_ref()
            .and_then(|p| p.report.as_ref())
            .or(self.diff_report.as_ref())
    }

    /// Returns an interface report only when it belongs to the comparison or stands alone.
    pub(crate) fn active_interface_report(&self) -> Option<&InterfaceReport> {
        let report = self.interface_report.as_ref()?;
        if let Some(manifest) = self.verification.as_ref().and_then(|v| v.manifest.as_ref()) {
            return (report.baseline_sha256 == manifest.expected_prev_wasm_hash
                && report.candidate_sha256 == manifest.new_wasm_hash)
                .then_some(report);
        }
        if self.packet_dir.is_some() {
            return None;
        }
        if let Some(diff) = self.active_diff_report() {
            return (report.baseline_sha256 == diff.baseline_wasm_hash
                && report.candidate_sha256 == diff.candidate_wasm_hash)
                .then_some(report);
        }
        Some(report)
    }

    /// Checks whether an event page can be shown alongside the active release.
    pub(crate) fn event_page_in_scope(&self, page: &EventPageData) -> bool {
        let scope = self
            .verification
            .as_ref()
            .and_then(|v| v.manifest.as_ref())
            .map(|m| (&m.network_id, &m.target_contract_id))
            .or_else(|| {
                self.active_policy()
                    .map(|p| (&p.network_id, &p.target_contract_id))
            });
        match scope {
            Some((network, target)) => {
                let name = network_name_from_id(network);
                name != "Unknown network"
                    && page.network.eq_ignore_ascii_case(name)
                    && page.contract_id == stellar_strkey::Contract(*target).to_string().as_str()
            }
            None => self.packet_dir.is_none() && self.active_receipt().is_none(),
        }
    }

    /// Returns the active [`BuildInfo`] from the loaded packet, if present.
    pub(crate) fn active_build_info(&self) -> Option<&BuildInfo> {
        self.packet.as_ref().and_then(|p| p.build_info.as_ref())
    }

    /// Returns the active [`PolicyAuthorization`] from the loaded packet, if present.
    pub(crate) fn active_policy_authorization(&self) -> Option<&PolicyAuthorization> {
        self.packet
            .as_ref()
            .and_then(|p| p.policy_authorization.as_ref())
    }

    /// Resolves a human-readable network label without silently assuming Mainnet.
    pub(crate) fn network_label(&self) -> String {
        if let Some(policy) = self.active_policy() {
            if let Some(passphrase) = &policy.network_passphrase {
                return format!(
                    "{} ({})",
                    network_name_from_id(&policy.network_id),
                    passphrase
                );
            }
            return network_name_from_id(&policy.network_id).to_owned();
        }
        if let Some(manifest) = self.verification.as_ref().and_then(|v| v.manifest.as_ref()) {
            return network_name_from_id(&manifest.network_id).to_owned();
        }
        if let Some(receipt) = self.active_receipt() {
            return format!(
                "{} ({})",
                receipt.network,
                network_name_from_id(&receipt.network_id)
            );
        }
        if let Some(page) = self
            .event_pages
            .iter()
            .find(|page| self.event_page_in_scope(page))
        {
            return page.network.clone();
        }
        "Unavailable".to_owned()
    }

    /// Computes cryptographic readiness rows matching `chivyxgurad-cli inventory`.
    pub(crate) fn algorithm_inventory(&self) -> Vec<AlgorithmPosture> {
        let approval_readiness = |check: Option<CheckStatus>| -> ReadinessLevel {
            match check {
                Some(CheckStatus::Pass) => ReadinessLevel::Verified,
                Some(CheckStatus::NotChecked)
                    if self
                        .verification
                        .as_ref()
                        .is_some_and(|r| r.policy_binding.status == CheckStatus::Pass) =>
                {
                    ReadinessLevel::Configured
                }
                None => ReadinessLevel::Supported,
                Some(_) => ReadinessLevel::Unknown,
            }
        };

        let ed_status = self
            .verification
            .as_ref()
            .map(|r| r.classical_signature.status);
        let pq_status = self.verification.as_ref().map(|r| r.pq_signature.status);

        vec![
            AlgorithmPosture {
                scope: "Packet release approval",
                algorithm: "Ed25519 (RFC 8032 strict)",
                pubkey_bytes: Some(ED25519_PUBKEY_LEN),
                sig_bytes: Some(ED25519_SIG_LEN),
                readiness: approval_readiness(ed_status),
                note: "Classical half of required hybrid AND-policy.",
            },
            AlgorithmPosture {
                scope: "Packet release approval",
                algorithm: "ML-DSA-65 (FIPS 204 pure)",
                pubkey_bytes: Some(MLDSA65_PUBKEY_LEN),
                sig_bytes: Some(MLDSA65_SIG_LEN),
                readiness: approval_readiness(pq_status),
                note: "Post-quantum half of required hybrid AND-policy (empty context).",
            },
            AlgorithmPosture {
                scope: "ChivyxGurad release gate",
                algorithm: "ML-DSA-44",
                pubkey_bytes: Some(1312),
                sig_bytes: Some(2420),
                readiness: ReadinessLevel::NotSupported,
                note: "Measured in host resource benchmarks only; not accepted by V1 gate.",
            },
            AlgorithmPosture {
                scope: "ChivyxGurad release gate",
                algorithm: "ML-DSA-87",
                pubkey_bytes: Some(2592),
                sig_bytes: Some(4627),
                readiness: ReadinessLevel::NotSupported,
                note: "Measured in host resource benchmarks only; not accepted by V1 gate.",
            },
            AlgorithmPosture {
                scope: "Deployed transaction envelope",
                algorithm: "Stellar account tx auth",
                pubkey_bytes: None,
                sig_bytes: None,
                readiness: ReadinessLevel::Unknown,
                note: "Separate from contract-level release approval; governed by Stellar account signers.",
            },
            AlgorithmPosture {
                scope: "Deployed contract-account auth",
                algorithm: "CAP-87 / __check_auth",
                pubkey_bytes: None,
                sig_bytes: None,
                readiness: ReadinessLevel::Unknown,
                note: "Not observed by offline Studio packet inspection.",
            },
        ]
    }
}

fn canonical_network_label(network: &str) -> &'static str {
    if network.eq_ignore_ascii_case("testnet") {
        "Testnet"
    } else if network.eq_ignore_ascii_case("futurenet") {
        "Futurenet"
    } else if network.eq_ignore_ascii_case("standalone") {
        "Standalone"
    } else {
        "Unknown network"
    }
}

/// Maps known Stellar non-mainnet `network_id` hashes to readable names.
pub(crate) fn network_name_from_id(network_id: &[u8; 32]) -> &'static str {
    // Precomputed SHA-256 of the three supported passphrases is checked via known constants:
    // Testnet: "Test SDF Network ; September 2015"
    // Standalone: "Standalone Network ; February 2017"
    // Futurenet: "Test SDF Future Network ; October 2022"
    const TESTNET_ID: [u8; 32] = [
        0xce, 0xe0, 0x30, 0x2d, 0x59, 0x84, 0x4d, 0x32, 0xbd, 0xca, 0x91, 0x5c, 0x82, 0x03, 0xdd,
        0x44, 0xb3, 0x3f, 0xbb, 0x7e, 0xdc, 0x19, 0x05, 0x1e, 0xa3, 0x7a, 0xbe, 0xdf, 0x28, 0xec,
        0xd4, 0x72,
    ];
    const STANDALONE_ID: [u8; 32] = [
        0xf5, 0x2b, 0x50, 0x62, 0xbd, 0x2f, 0xd8, 0x7e, 0x99, 0x48, 0x42, 0xd7, 0xb2, 0x3f, 0xc3,
        0xf9, 0x14, 0xb1, 0x5e, 0xe0, 0x6f, 0x2c, 0x96, 0xa8, 0xe4, 0x94, 0xd4, 0xb0, 0xbd, 0x4d,
        0xc0, 0x26,
    ];
    const FUTURENET_ID: [u8; 32] = [
        0xcb, 0x76, 0xd2, 0x63, 0x68, 0xae, 0x89, 0xd6, 0x55, 0x4d, 0x3b, 0xa0, 0xf2, 0xa3, 0x03,
        0xd8, 0x1f, 0xe3, 0xa1, 0xd5, 0xef, 0x54, 0x6a, 0x7d, 0x59, 0x34, 0xd6, 0x59, 0x9e, 0x32,
        0xc3, 0x39,
    ];
    if *network_id == TESTNET_ID {
        "Testnet"
    } else if *network_id == STANDALONE_ID {
        "Standalone"
    } else if *network_id == FUTURENET_ID {
        "Futurenet"
    } else {
        "Unknown network"
    }
}

/// Formats a 32-byte digest into a short prefix + suffix string.
pub(crate) fn short_hex(bytes: &[u8]) -> String {
    let encoded = hex::encode(bytes);
    short_identifier(&encoded)
}

/// Shortens long public contract IDs or hex digests while preserving leading and trailing characters.
pub(crate) fn short_identifier(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() > 20 {
        format!("{}…{}", &trimmed[..8], &trimmed[trimmed.len() - 8..])
    } else {
        trimmed.to_owned()
    }
}

/// Formats an [`OperationKind`] cleanly.
pub(crate) fn format_operation(op: OperationKind) -> &'static str {
    match op {
        OperationKind::ContractUpgrade => "ContractUpgrade",
        OperationKind::KeyRotation => "KeyRotation",
        OperationKind::PolicyFreeze => "PolicyFreeze",
        OperationKind::PolicyUnfreeze => "PolicyUnfreeze",
        OperationKind::SpaceEvidence => "SpaceEvidence",
        _ => "Unknown",
    }
}

/// Formats a [`SignerRole`] cleanly.
pub(crate) fn format_role(role: SignerRole) -> &'static str {
    match role {
        SignerRole::Maintainer => "Maintainer",
        SignerRole::SecurityReviewer => "SecurityReviewer",
        SignerRole::Governance => "Governance",
        _ => "Unknown",
    }
}

/// Returns whether a human-readable network label names Stellar Testnet.
fn is_testnet_label(network_label: &str) -> bool {
    let trimmed = network_label.trim();
    trimmed.eq_ignore_ascii_case("testnet")
        || trimmed.get(..7).is_some_and(|prefix| {
            prefix.eq_ignore_ascii_case("testnet")
                && matches!(trimmed.as_bytes().get(7), Some(b' ' | b'('))
        })
}

/// Builds a Stellar Expert Testnet transaction URL when `tx_hash` is valid 64-hex and network is Testnet.
pub(crate) fn testnet_tx_url(network_label: &str, tx_hash: &str) -> Option<String> {
    let trimmed = tx_hash.trim();
    if !is_testnet_label(network_label) {
        return None;
    }
    let decoded = hex::decode(trimmed).ok()?;
    if decoded.len() != 32 {
        return None;
    }
    Some(format!(
        "https://stellar.expert/explorer/testnet/tx/{}",
        hex::encode(decoded)
    ))
}

/// Builds a Stellar Expert Testnet contract URL for a valid `C...` StrKey.
pub(crate) fn testnet_contract_url(network_label: &str, contract: &str) -> Option<String> {
    let trimmed = contract.trim();
    if !is_testnet_label(network_label) {
        return None;
    }
    let parsed = stellar_strkey::Contract::from_string(trimmed).ok()?;
    Some(format!(
        "https://stellar.expert/explorer/testnet/contract/{}",
        stellar_strkey::Contract(parsed.0)
    ))
}
