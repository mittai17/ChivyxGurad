//! Deterministic differential test suite and scenario specifications.

use chivyxgurad_crypto::sha256;
use chivyxgurad_protocol::Digest32;

/// Default differential test suite identifier for the `demo-target` upgrade flow.
pub const DEFAULT_SUITE_NAME: &str = "guarded-counter-upgrade";

/// Domain separation prefix for deterministic `suite_hash` computation.
const SUITE_HASH_DOMAIN: &[u8] = b"CHIVYXGURAD/SUITE-SPEC/V1";

/// Expected Soroban protocol version for compiled Protocol 30 contracts.
pub const EXPECTED_SOROBAN_PROTOCOL_VERSION: u32 = 30;

/// Maximum number of baseline increments in a generated storage fixture.
pub const MAX_FIXTURE_INCREMENTS: u8 = 16;

/// Built-in deterministic differential test scenario category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ScenarioKind {
    /// Inspect WASM structure, Protocol 30 metadata, exports, and `contractspecv0` signatures.
    WasmMetadataAndAbiMatch,
    /// Verify one-time initialization, policy pinning, and replay rejection.
    InitializeAndReplayProtection,
    /// Verify candidate contract version strictly advances past baseline version.
    VersionMonotonicTransition,
    /// Verify `increment(caller)` fails closed when caller authorization is absent.
    IncrementAuthEnforcement,
    /// Verify authorized `increment(caller)` advances the persisted counter by `expected_delta`.
    IncrementDeltaInvariant,
    /// Verify tampered manifests, invalid signatures, and stale/expired proposals fail closed.
    NegativeUpgradeAuthRejection,
    /// Execute a real hybrid-signed V1 -> candidate V2 upgrade and verify state & post-upgrade invariants.
    UpgradePreservesStateAndEnforcesPostUpgradeInvariants,
    /// Exercise a guarded upgrade from legacy policy storage and bounded baseline increments.
    StorageStateUpgrade {
        /// Number of authorized increments before the upgrade; zero leaves the counter untouched.
        pre_upgrade_increments: u8,
    },
}

impl ScenarioKind {
    /// Returns a stable canonical tag for hashing and diagnostics.
    #[must_use]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::WasmMetadataAndAbiMatch => "wasm_metadata_and_abi_match",
            Self::InitializeAndReplayProtection => "initialize_and_replay_protection",
            Self::VersionMonotonicTransition => "version_monotonic_transition",
            Self::IncrementAuthEnforcement => "increment_auth_enforcement",
            Self::IncrementDeltaInvariant => "increment_delta_invariant",
            Self::NegativeUpgradeAuthRejection => "negative_upgrade_auth_rejection",
            Self::UpgradePreservesStateAndEnforcesPostUpgradeInvariants => {
                "upgrade_preserves_state_and_enforces_post_upgrade_invariants"
            }
            Self::StorageStateUpgrade { .. } => "storage_state_upgrade",
        }
    }
}

/// Whether a scenario failure must fail the overall release verdict or only emit a warning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum ScenarioRequirement {
    /// Failure causes [`chivyxgurad_protocol::EvidenceVerdict::Failed`].
    Required,
    /// Failure causes [`chivyxgurad_protocol::EvidenceVerdict::PassedWithWarnings`] if no required check fails.
    Advisory,
}

impl ScenarioRequirement {
    /// Returns a stable canonical byte code for hashing.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Required => 1,
            Self::Advisory => 2,
        }
    }
}

/// Specification for a single deterministic differential test scenario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioSpec {
    /// Stable scenario identifier recorded in `DiffReport`.
    pub id: String,
    /// Built-in deterministic behavior check executed for this scenario.
    pub kind: ScenarioKind,
    /// Human-readable description of inputs and invariants checked.
    pub description: String,
    /// Documented expected outcome.
    pub expected: String,
    /// Whether failure blocks release approval.
    pub requirement: ScenarioRequirement,
    /// Expected counter increment delta per authorized `increment` call.
    pub expected_delta: u64,
}

/// Ordered specification of differential test scenarios and protocol expectations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuiteSpec {
    /// Stable suite name recorded in `DiffReport`.
    pub name: String,
    /// Suite schema/definition version.
    pub version: u16,
    /// Expected Soroban protocol version embedded in `contractenvmetav0`.
    pub expected_protocol_version: u32,
    /// Ordered list of differential scenarios to execute.
    pub scenarios: Vec<ScenarioSpec>,
}

impl SuiteSpec {
    /// Builds the default P0 differential test suite for `contracts/demo-target` V1 -> V2 upgrades.
    #[must_use]
    pub fn default_demo_target() -> Self {
        Self {
            name: DEFAULT_SUITE_NAME.to_owned(),
            version: 3,
            expected_protocol_version: EXPECTED_SOROBAN_PROTOCOL_VERSION,
            scenarios: vec![
                ScenarioSpec {
                    id: "wasm_spec_and_exports_match".to_owned(),
                    kind: ScenarioKind::WasmMetadataAndAbiMatch,
                    description: "Validate Protocol 30 WASM structure, exported functions, and contractspecv0 signatures without executing untrusted host calls".to_owned(),
                    expected: "Both contracts target Protocol 30 and expose matching guarded counter functions".to_owned(),
                    requirement: ScenarioRequirement::Required,
                    expected_delta: 1,
                },
                ScenarioSpec {
                    id: "initialize_and_reject_reinit".to_owned(),
                    kind: ScenarioKind::InitializeAndReplayProtection,
                    description: "Verify policy fails closed before init, initialize pins hybrid key IDs once, and second initialize returns AlreadyInitialized".to_owned(),
                    expected: "First initialize succeeds; uninitialized policy and repeat initialize fail closed".to_owned(),
                    requirement: ScenarioRequirement::Required,
                    expected_delta: 1,
                },
                ScenarioSpec {
                    id: "version_monotonic_transition".to_owned(),
                    kind: ScenarioKind::VersionMonotonicTransition,
                    description: "Invoke version() on isolated baseline and candidate contracts to verify monotonic version progression".to_owned(),
                    expected: "candidate version strictly exceeds baseline version".to_owned(),
                    requirement: ScenarioRequirement::Required,
                    expected_delta: 1,
                },
                ScenarioSpec {
                    id: "increment_requires_caller_auth".to_owned(),
                    kind: ScenarioKind::IncrementAuthEnforcement,
                    description: "Invoke increment(caller) with zero authorizations on both baseline and candidate contracts".to_owned(),
                    expected: "Unauthorized increment fails closed with host trap and counter remains 0".to_owned(),
                    requirement: ScenarioRequirement::Required,
                    expected_delta: 1,
                },
                ScenarioSpec {
                    id: "increment_delta_invariant".to_owned(),
                    kind: ScenarioKind::IncrementDeltaInvariant,
                    description: "Invoke authorized increment(caller) twice on baseline and candidate and assert exact delta +1 per call".to_owned(),
                    expected: "Counter advances strictly by +1 per authorized call (0 -> 1 -> 2)".to_owned(),
                    requirement: ScenarioRequirement::Required,
                    expected_delta: 1,
                },
                ScenarioSpec {
                    id: "negative_upgrade_auth_rejected".to_owned(),
                    kind: ScenarioKind::NegativeUpgradeAuthRejection,
                    description: "Submit corrupted ML-DSA-65 sig, corrupted Ed25519 sig, wrong WASM hash, wrong target ID, wrong network ID, expired ledger, stale seq, and Failed verdict without mock auth".to_owned(),
                    expected: "Every invalid/tampered approval fails closed with unchanged policy and executable".to_owned(),
                    requirement: ScenarioRequirement::Required,
                    expected_delta: 1,
                },
                ScenarioSpec {
                    id: "upgrade_v1_to_candidate_preserves_state".to_owned(),
                    kind: ScenarioKind::UpgradePreservesStateAndEnforcesPostUpgradeInvariants,
                    description: "Execute a hybrid-signed upgrade from baseline to candidate, then check counter, receipt, replay rejection and increment invariants".to_owned(),
                    expected: "Contract upgrades to candidate hash, preserves counter=2, records receipt, rejects replay, and post-upgrade increment enforces auth and +1 delta".to_owned(),
                    requirement: ScenarioRequirement::Required,
                    expected_delta: 1,
                },
                ScenarioSpec::storage_state_upgrade(0),
                ScenarioSpec::storage_state_upgrade(8),
            ],
        }
    }

    /// Computes the deterministic domain-separated SHA-256 commitment over this suite definition.
    #[must_use]
    pub fn compute_suite_hash(&self) -> Digest32 {
        let mut buf = Vec::new();
        buf.extend_from_slice(SUITE_HASH_DOMAIN);
        push_len_prefixed(&mut buf, self.name.as_bytes());
        buf.extend_from_slice(&self.version.to_be_bytes());
        buf.extend_from_slice(&self.expected_protocol_version.to_be_bytes());

        let count = u32::try_from(self.scenarios.len()).unwrap_or(u32::MAX);
        buf.extend_from_slice(&count.to_be_bytes());
        for scenario in &self.scenarios {
            push_len_prefixed(&mut buf, scenario.id.as_bytes());
            push_len_prefixed(&mut buf, scenario.kind.tag().as_bytes());
            push_len_prefixed(&mut buf, scenario.description.as_bytes());
            push_len_prefixed(&mut buf, scenario.expected.as_bytes());
            buf.push(scenario.requirement.code());
            buf.extend_from_slice(&scenario.expected_delta.to_be_bytes());
            if let ScenarioKind::StorageStateUpgrade {
                pre_upgrade_increments,
            } = scenario.kind
            {
                buf.push(pre_upgrade_increments);
            }
        }

        sha256(&buf)
    }
}

impl ScenarioSpec {
    /// Defines a storage fixture. Requests above [`MAX_FIXTURE_INCREMENTS`] cannot execute.
    #[must_use]
    pub fn storage_state_upgrade(pre_upgrade_increments: u8) -> Self {
        Self {
            id: format!("upgrade_storage_after_{pre_upgrade_increments}_increments"),
            kind: ScenarioKind::StorageStateUpgrade {
                pre_upgrade_increments,
            },
            description: format!(
                "Use a legacy policy and {pre_upgrade_increments} baseline increments before a hybrid-signed upgrade"
            ),
            expected: format!(
                "Counter stays {pre_upgrade_increments} across upgrade and advances by one only with caller authorization"
            ),
            requirement: ScenarioRequirement::Required,
            expected_delta: 1,
        }
    }
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(bytes);
}
