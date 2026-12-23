//! Deterministic Soroban local host differential scenario execution.

use chivyxgurad_crypto::{Ed25519SigningKey, MlDsa65SigningKey, sha256};
use chivyxgurad_evidence::{ScenarioResult, ScenarioStatus};
use chivyxgurad_protocol::{
    ContractId32, Digest32, EvidenceVerdict, MLDSA65_PUBKEY_LEN, MLDSA65_SIG_LEN, NetworkId32,
    OperationKind, ReleaseManifestV1, SignerRole,
};
use soroban_sdk::{
    Address, Bytes, BytesN, Env, Executable, IntoVal, InvokeError, Map, Symbol, TryFromVal, Val,
    testutils::{Address as _, EnvTestConfig, Ledger as _, MockAuth, MockAuthInvoke},
    xdr::{ContractId, Hash, Limits, ReadXdr, ScAddress, ScVal, ToXdr},
};

use crate::RunnerError;
use crate::spec::{ScenarioKind, ScenarioRequirement, ScenarioSpec, SuiteSpec};
use crate::wasm_inspect::{ProtocolAlignment, WasmComparison, compare_wasms};

/// Expected exported functions on the `contracts/demo-target` fixture.
const DEMO_TARGET_REQUIRED_EXPORTS: [&str; 7] = [
    "approve_and_execute",
    "counter",
    "increment",
    "initialize",
    "policy",
    "release_receipt",
    "version",
];

/// `GuardError` discriminant values from `contracts/guard-interface`.
const GUARD_ERR_NOT_INITIALIZED: u32 = 1;
const GUARD_ERR_ALREADY_INITIALIZED: u32 = 2;
const GUARD_ERR_NETWORK_MISMATCH: u32 = 6;
const GUARD_ERR_TARGET_MISMATCH: u32 = 7;
const GUARD_ERR_STALE_SEQUENCE: u32 = 9;
const GUARD_ERR_EXPIRED_PROPOSAL: u32 = 10;
const GUARD_ERR_STATE_MISMATCH: u32 = 11;
const GUARD_ERR_INVALID_VERDICT: u32 = 12;

/// Initial ledger sequence used in isolated deterministic Soroban test environments.
const INITIAL_LEDGER_SEQUENCE: u32 = 100;
/// Valid future proposal expiry ledger sequence for happy-path upgrade tests.
const VALID_EXPIRES_AT_LEDGER: u32 = 500;

/// Executes all scenarios in `suite` against real compiled Soroban WASMs in isolated local
/// `soroban_sdk::Env` instances.
///
/// Release-gate verification (`approve_and_execute`) is NEVER mocked: it executes real
/// Ed25519 + pure FIPS 204 ML-DSA-65 signatures inside the Soroban Protocol 30 host.
///
/// # Errors
///
/// Returns [`RunnerError`] if `suite.scenarios` is empty, WASM inspection fails, or ephemeral
/// CSPRNG key generation fails.
pub fn execute_demo_target_scenarios(
    suite: &SuiteSpec,
    baseline_wasm: &[u8],
    candidate_wasm: &[u8],
) -> Result<(WasmComparison, Vec<ScenarioResult>), RunnerError> {
    if suite.scenarios.is_empty() {
        return Err(RunnerError::InvalidInput(
            "suite contains no scenarios".to_owned(),
        ));
    }

    let comparison = compare_wasms(baseline_wasm, candidate_wasm)?;
    let mut results = Vec::with_capacity(suite.scenarios.len());

    for spec in &suite.scenarios {
        let outcome = match spec.kind {
            ScenarioKind::WasmMetadataAndAbiMatch => {
                run_wasm_metadata_scenario(spec, suite.expected_protocol_version, &comparison)
            }
            ScenarioKind::InitializeAndReplayProtection => {
                run_initialize_scenario(spec, baseline_wasm, candidate_wasm)?
            }
            ScenarioKind::VersionMonotonicTransition => {
                run_version_scenario(spec, baseline_wasm, candidate_wasm)
            }
            ScenarioKind::IncrementAuthEnforcement => {
                run_increment_auth_scenario(spec, baseline_wasm, candidate_wasm)
            }
            ScenarioKind::IncrementDeltaInvariant => {
                run_increment_delta_scenario(spec, baseline_wasm, candidate_wasm)
            }
            ScenarioKind::NegativeUpgradeAuthRejection => {
                run_negative_upgrade_scenario(spec, baseline_wasm, candidate_wasm)?
            }
            ScenarioKind::UpgradePreservesStateAndEnforcesPostUpgradeInvariants => {
                run_upgrade_preservation_scenario(spec, baseline_wasm, candidate_wasm, 2)?
            }
            ScenarioKind::StorageStateUpgrade {
                pre_upgrade_increments,
            } => run_upgrade_preservation_scenario(
                spec,
                baseline_wasm,
                candidate_wasm,
                pre_upgrade_increments,
            )?,
        };
        results.push(outcome);
    }

    Ok((comparison, results))
}

/// Computes the overall [`EvidenceVerdict`] from ordered scenario results and specs.
pub(crate) fn derive_verdict(
    specs: &[ScenarioSpec],
    results: &[ScenarioResult],
) -> EvidenceVerdict {
    if results.is_empty() || results.len() != specs.len() {
        return EvidenceVerdict::Incomplete;
    }

    if results
        .iter()
        .any(|result| matches!(result.status, ScenarioStatus::Error))
    {
        return EvidenceVerdict::Incomplete;
    }

    let has_required_failure = specs.iter().zip(results.iter()).any(|(spec, result)| {
        spec.requirement == ScenarioRequirement::Required && result.status == ScenarioStatus::Fail
    });
    if has_required_failure {
        return EvidenceVerdict::Failed;
    }

    let has_warning = specs.iter().zip(results.iter()).any(|(spec, result)| {
        result.status == ScenarioStatus::Skip
            || (spec.requirement == ScenarioRequirement::Advisory
                && result.status == ScenarioStatus::Fail)
    });
    if has_warning {
        return EvidenceVerdict::PassedWithWarnings;
    }

    EvidenceVerdict::Passed
}

fn new_isolated_env() -> Env {
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.ledger().set_sequence_number(INITIAL_LEDGER_SEQUENCE);
    env
}

struct EphemeralHybridKeys {
    ed: Ed25519SigningKey,
    pq: MlDsa65SigningKey,
}

impl EphemeralHybridKeys {
    fn generate() -> Result<Self, RunnerError> {
        Ok(Self {
            ed: Ed25519SigningKey::try_generate()?,
            pq: MlDsa65SigningKey::try_generate()?,
        })
    }

    fn ed_pubkey_bn(&self, env: &Env) -> BytesN<32> {
        BytesN::from_array(env, &self.ed.verifying_key_bytes())
    }

    fn pq_pubkey_bn(&self, env: &Env) -> BytesN<MLDSA65_PUBKEY_LEN> {
        BytesN::from_array(env, &self.pq.verifying_key_bytes())
    }

    fn sign_manifest(
        &self,
        env: &Env,
        manifest: &ReleaseManifestV1,
    ) -> Result<(Bytes, BytesN<64>, BytesN<MLDSA65_SIG_LEN>), RunnerError> {
        let raw = manifest.encode_bytes();
        let ed_sig = self.ed.sign(&raw);
        let pq_sig = self.pq.sign(&raw)?;
        Ok((
            Bytes::from_slice(env, &raw),
            BytesN::from_array(env, &ed_sig),
            BytesN::from_array(env, &pq_sig),
        ))
    }
}

fn extract_contract_id(env: &Env, addr: &Address) -> Result<ContractId32, RunnerError> {
    let xdr_bytes = addr.to_xdr(env);
    let len = usize::try_from(xdr_bytes.len())
        .map_err(|_| RunnerError::Execution("contract address XDR length overflow".to_owned()))?;
    let mut raw = vec![0_u8; len];
    xdr_bytes.copy_into_slice(&mut raw);
    let val = ScVal::from_xdr(&raw, Limits::len(raw.len())).map_err(|err| {
        RunnerError::Execution(format!("failed to decode contract address XDR: {err}"))
    })?;
    match val {
        ScVal::Address(ScAddress::Contract(ContractId(Hash(bytes)))) => Ok(ContractId32(bytes)),
        _ => Err(RunnerError::Execution(
            "expected Soroban contract address".to_owned(),
        )),
    }
}

fn build_upgrade_manifest(
    env: &Env,
    contract_id: &Address,
    prev_wasm_hash: Digest32,
    new_wasm_hash: Digest32,
    target_version: u32,
    keys: &EphemeralHybridKeys,
) -> Result<ReleaseManifestV1, RunnerError> {
    let cid = extract_contract_id(env, contract_id)?;
    Ok(ReleaseManifestV1 {
        operation: OperationKind::ContractUpgrade,
        network_id: NetworkId32(env.ledger().network_id().to_array()),
        gate_contract_id: cid,
        target_contract_id: cid,
        expected_prev_wasm_hash: prev_wasm_hash,
        new_wasm_hash,
        target_version,
        report_hash: Digest32([0x55; 32]),
        build_commitment: Digest32::zero(),
        verdict: EvidenceVerdict::Passed,
        policy_epoch: 1,
        release_seq: 1,
        expires_at_ledger: VALID_EXPIRES_AT_LEDGER,
        classical_key_id: keys.ed.key_id(),
        pq_key_id: keys.pq.key_id(),
        classical_role: SignerRole::Maintainer,
        pq_role: SignerRole::SecurityReviewer,
    })
}

fn invoke_initialize(
    env: &Env,
    contract_id: &Address,
    keys: &EphemeralHybridKeys,
    initial_wasm_hash: Digest32,
    initial_version: u32,
) -> Result<(), InvokeError> {
    let args = (
        keys.ed_pubkey_bn(env),
        keys.pq_pubkey_bn(env),
        BytesN::from_array(env, &initial_wasm_hash.0),
        initial_version,
    )
        .into_val(env);
    match env.try_invoke_contract::<(), InvokeError>(
        contract_id,
        &Symbol::new(env, "initialize"),
        args,
    ) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) | Err(Err(_)) => Err(InvokeError::Abort),
        Err(Ok(err)) => Err(err),
    }
}

fn invoke_version(env: &Env, contract_id: &Address) -> Result<u32, InvokeError> {
    match env.try_invoke_contract::<u32, InvokeError>(
        contract_id,
        &Symbol::new(env, "version"),
        soroban_sdk::Vec::new(env),
    ) {
        Ok(Ok(ver)) => Ok(ver),
        Ok(Err(_)) | Err(Err(_)) => Err(InvokeError::Abort),
        Err(Ok(err)) => Err(err),
    }
}

fn invoke_counter(env: &Env, contract_id: &Address) -> Result<u64, InvokeError> {
    match env.try_invoke_contract::<u64, InvokeError>(
        contract_id,
        &Symbol::new(env, "counter"),
        soroban_sdk::Vec::new(env),
    ) {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(_)) | Err(Err(_)) => Err(InvokeError::Abort),
        Err(Ok(err)) => Err(err),
    }
}

fn invoke_increment(
    env: &Env,
    contract_id: &Address,
    caller: &Address,
) -> Result<u64, InvokeError> {
    let args = (caller.clone(),).into_val(env);
    match env.try_invoke_contract::<u64, InvokeError>(
        contract_id,
        &Symbol::new(env, "increment"),
        args,
    ) {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(_)) | Err(Err(_)) => Err(InvokeError::Abort),
        Err(Ok(err)) => Err(err),
    }
}

fn invoke_increment_authorized(
    env: &Env,
    contract_id: &Address,
    caller: &Address,
) -> Result<u64, InvokeError> {
    env.mock_auths(&[MockAuth {
        address: caller,
        invoke: &MockAuthInvoke {
            contract: contract_id,
            fn_name: "increment",
            args: (caller.clone(),).into_val(env),
            sub_invokes: &[],
        },
    }]);
    let res = invoke_increment(env, contract_id, caller);
    env.set_auths(&[]);
    res
}

fn invoke_policy_raw(env: &Env, contract_id: &Address) -> Result<Map<Symbol, Val>, InvokeError> {
    match env.try_invoke_contract::<Map<Symbol, Val>, InvokeError>(
        contract_id,
        &Symbol::new(env, "policy"),
        soroban_sdk::Vec::new(env),
    ) {
        Ok(Ok(map)) => Ok(map),
        Ok(Err(_)) | Err(Err(_)) => Err(InvokeError::Abort),
        Err(Ok(err)) => Err(err),
    }
}

fn invoke_receipt_raw(
    env: &Env,
    contract_id: &Address,
    release_seq: u64,
) -> Result<Option<Map<Symbol, Val>>, InvokeError> {
    let args = (release_seq,).into_val(env);
    match env.try_invoke_contract::<Option<Map<Symbol, Val>>, InvokeError>(
        contract_id,
        &Symbol::new(env, "release_receipt"),
        args,
    ) {
        Ok(Ok(opt)) => Ok(opt),
        Ok(Err(_)) | Err(Err(_)) => Err(InvokeError::Abort),
        Err(Ok(err)) => Err(err),
    }
}

fn invoke_approve_and_execute(
    env: &Env,
    contract_id: &Address,
    manifest: &Bytes,
    classical_sig: &BytesN<64>,
    pq_sig: &BytesN<MLDSA65_SIG_LEN>,
) -> Result<(), InvokeError> {
    // Strictly clear any test auths so release verification relies exclusively on real signatures.
    env.set_auths(&[]);
    let args = (manifest.clone(), classical_sig.clone(), pq_sig.clone()).into_val(env);
    match env.try_invoke_contract::<(), InvokeError>(
        contract_id,
        &Symbol::new(env, "approve_and_execute"),
        args,
    ) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) | Err(Err(_)) => Err(InvokeError::Abort),
        Err(Ok(err)) => Err(err),
    }
}

fn map_get_u32(env: &Env, map: &Map<Symbol, Val>, field: &str) -> Result<u32, String> {
    let val = map
        .get(Symbol::new(env, field))
        .ok_or_else(|| format!("missing policy/receipt field `{field}`"))?;
    u32::try_from_val(env, &val).map_err(|_| format!("invalid u32 in `{field}`"))
}

fn map_get_u64(env: &Env, map: &Map<Symbol, Val>, field: &str) -> Result<u64, String> {
    let val = map
        .get(Symbol::new(env, field))
        .ok_or_else(|| format!("missing policy/receipt field `{field}`"))?;
    u64::try_from_val(env, &val).map_err(|_| format!("invalid u64 in `{field}`"))
}

fn map_get_bytes32(env: &Env, map: &Map<Symbol, Val>, field: &str) -> Result<[u8; 32], String> {
    let val = map
        .get(Symbol::new(env, field))
        .ok_or_else(|| format!("missing policy/receipt field `{field}`"))?;
    let bn = BytesN::<32>::try_from_val(env, &val)
        .map_err(|_| format!("invalid BytesN<32> in `{field}`"))?;
    Ok(bn.to_array())
}

fn run_wasm_metadata_scenario(
    spec: &ScenarioSpec,
    expected_protocol: u32,
    cmp: &WasmComparison,
) -> ScenarioResult {
    let base_missing: Vec<&str> = DEMO_TARGET_REQUIRED_EXPORTS
        .iter()
        .copied()
        .filter(|name| !cmp.baseline.exports.contains_key(*name))
        .collect();
    let cand_missing: Vec<&str> = DEMO_TARGET_REQUIRED_EXPORTS
        .iter()
        .copied()
        .filter(|name| !cmp.candidate.exports.contains_key(*name))
        .collect();

    let base_spec_count = cmp.baseline.spec_functions.len();
    let cand_spec_count = cmp.candidate.spec_functions.len();

    let actual_baseline = format!(
        "size={}B protocol={:?} exports={} spec_fns={}",
        cmp.baseline.size_bytes,
        cmp.baseline.protocol_version,
        cmp.baseline.exports.len(),
        base_spec_count
    );
    let actual_candidate = format!(
        "size={}B protocol={:?} exports={} spec_fns={} delta={:+}B",
        cmp.candidate.size_bytes,
        cmp.candidate.protocol_version,
        cmp.candidate.exports.len(),
        cand_spec_count,
        cmp.size_delta_bytes
    );

    let mut problems = Vec::new();
    match cmp.protocol_alignment {
        ProtocolAlignment::Matched(proto) if proto == expected_protocol => {}
        other => problems.push(format!(
            "expected Protocol {expected_protocol} alignment, observed {other:?}"
        )),
    }
    if !base_missing.is_empty() {
        problems.push(format!("baseline missing exports: {base_missing:?}"));
    }
    if !cand_missing.is_empty() {
        problems.push(format!("candidate missing exports: {cand_missing:?}"));
    }
    if !cmp.removed_exports.is_empty() {
        problems.push(format!("removed exports: {:?}", cmp.removed_exports));
    }
    if !cmp.removed_spec_functions.is_empty() {
        problems.push(format!(
            "removed spec functions: {:?}",
            cmp.removed_spec_functions
        ));
    }
    if !cmp.changed_spec_functions.is_empty() {
        problems.push(format!(
            "changed spec signatures: {:?}",
            cmp.changed_spec_functions
        ));
    }

    let (status, detail) = if problems.is_empty() {
        (ScenarioStatus::Pass, None)
    } else if !base_missing.is_empty() {
        (ScenarioStatus::Error, Some(problems.join("; ")))
    } else {
        (ScenarioStatus::Fail, Some(problems.join("; ")))
    };

    ScenarioResult {
        id: spec.id.clone(),
        description: spec.description.clone(),
        expected: spec.expected.clone(),
        actual_baseline,
        actual_candidate,
        status,
        detail,
    }
}

fn check_single_init(
    wasm: &[u8],
    keys: &EphemeralHybridKeys,
) -> Result<String, (ScenarioStatus, String)> {
    let env = new_isolated_env();
    let contract_id = env.register(wasm, ());
    let version = invoke_version(&env, &contract_id)
        .map_err(|e| (ScenarioStatus::Error, format!("version failed: {e:?}")))?;

    if invoke_policy_raw(&env, &contract_id)
        != Err(InvokeError::Contract(GUARD_ERR_NOT_INITIALIZED))
    {
        return Err((
            ScenarioStatus::Fail,
            "uninitialized policy() did not return NotInitialized".to_owned(),
        ));
    }

    let wasm_hash = sha256(wasm);
    if let Err(err) = invoke_initialize(&env, &contract_id, keys, wasm_hash, version) {
        return Err((
            ScenarioStatus::Error,
            format!("initialize failed unexpectedly: {err:?}"),
        ));
    }

    let policy = invoke_policy_raw(&env, &contract_id)
        .map_err(|err| (ScenarioStatus::Fail, format!("policy() failed: {err:?}")))?;
    let recorded_ed = map_get_bytes32(&env, &policy, "classical_key_id")
        .map_err(|err| (ScenarioStatus::Fail, err))?;
    let recorded_pq =
        map_get_bytes32(&env, &policy, "pq_key_id").map_err(|err| (ScenarioStatus::Fail, err))?;
    if recorded_ed != keys.ed.key_id().0 || recorded_pq != keys.pq.key_id().0 {
        return Err((
            ScenarioStatus::Fail,
            "initialized policy key IDs do not match pinned public keys".to_owned(),
        ));
    }

    let reinit = invoke_initialize(&env, &contract_id, keys, wasm_hash, version);
    if reinit != Err(InvokeError::Contract(GUARD_ERR_ALREADY_INITIALIZED)) {
        return Err((
            ScenarioStatus::Fail,
            format!("second initialize returned {reinit:?}, expected AlreadyInitialized"),
        ));
    }

    Ok(
        "NotInitialized before init; pinned hybrid KeyIds; re-init rejected (AlreadyInitialized)"
            .to_owned(),
    )
}

fn run_initialize_scenario(
    spec: &ScenarioSpec,
    baseline_wasm: &[u8],
    candidate_wasm: &[u8],
) -> Result<ScenarioResult, RunnerError> {
    let keys = EphemeralHybridKeys::generate()?;
    let base_res = check_single_init(baseline_wasm, &keys);
    let cand_res = check_single_init(candidate_wasm, &keys);

    let (actual_baseline, base_err) = match base_res {
        Ok(msg) => (msg, None),
        Err((status, msg)) => (msg.clone(), Some((status, msg))),
    };
    let (actual_candidate, cand_err) = match cand_res {
        Ok(msg) => (msg, None),
        Err((status, msg)) => (msg.clone(), Some((status, msg))),
    };

    let (status, detail) = match (base_err, cand_err) {
        (Some((ScenarioStatus::Error, msg)), _) => (ScenarioStatus::Error, Some(msg)),
        (Some((_, msg)), _) => (
            ScenarioStatus::Error,
            Some(format!("baseline failed: {msg}")),
        ),
        (None, Some((status, msg))) => (status, Some(msg)),
        (None, None) => (ScenarioStatus::Pass, None),
    };

    Ok(ScenarioResult {
        id: spec.id.clone(),
        description: spec.description.clone(),
        expected: spec.expected.clone(),
        actual_baseline,
        actual_candidate,
        status,
        detail,
    })
}

fn isolated_version(wasm: &[u8]) -> Result<u32, InvokeError> {
    let env = new_isolated_env();
    let id = env.register(wasm, ());
    invoke_version(&env, &id)
}

/// Reads the contract's `version()` in an isolated host after checking the WASM.
///
/// # Errors
/// Returns an error for invalid metadata or an unsuccessful version call.
pub fn contract_version(wasm: &[u8]) -> Result<u32, RunnerError> {
    let metadata = crate::inspect_wasm(wasm)?;
    if !metadata.spec_functions.contains_key("version")
        || metadata.protocol_version != Some(crate::EXPECTED_SOROBAN_PROTOCOL_VERSION)
    {
        return Err(RunnerError::InvalidInput(
            "expected Protocol 30 WASM with version()".into(),
        ));
    }
    isolated_version(wasm)
        .map_err(|e| RunnerError::InvalidInput(format!("version() failed: {e:?}")))
}

fn run_version_scenario(
    spec: &ScenarioSpec,
    baseline_wasm: &[u8],
    candidate_wasm: &[u8],
) -> ScenarioResult {
    let base_ver = isolated_version(baseline_wasm);
    let cand_ver = isolated_version(candidate_wasm);

    match (base_ver, cand_ver) {
        (Ok(b), Ok(c)) if c > b => ScenarioResult {
            id: spec.id.clone(),
            description: spec.description.clone(),
            expected: spec.expected.clone(),
            actual_baseline: format!("version={b}"),
            actual_candidate: format!("version={c}"),
            status: ScenarioStatus::Pass,
            detail: None,
        },
        (Ok(b), Ok(c)) => ScenarioResult {
            id: spec.id.clone(),
            description: spec.description.clone(),
            expected: spec.expected.clone(),
            actual_baseline: format!("version={b}"),
            actual_candidate: format!("version={c}"),
            status: ScenarioStatus::Fail,
            detail: Some(format!(
                "candidate version {c} does not advance past baseline version {b}"
            )),
        },
        (Err(err), _) => ScenarioResult {
            id: spec.id.clone(),
            description: spec.description.clone(),
            expected: spec.expected.clone(),
            actual_baseline: format!("error={err:?}"),
            actual_candidate: format!("{cand_ver:?}"),
            status: ScenarioStatus::Error,
            detail: Some(format!("baseline version() invocation failed: {err:?}")),
        },
        (Ok(b), Err(err)) => ScenarioResult {
            id: spec.id.clone(),
            description: spec.description.clone(),
            expected: spec.expected.clone(),
            actual_baseline: format!("version={b}"),
            actual_candidate: format!("error={err:?}"),
            status: ScenarioStatus::Fail,
            detail: Some(format!("candidate version() invocation failed: {err:?}")),
        },
    }
}

fn check_unauthenticated_increment(wasm: &[u8]) -> Result<(bool, u64), InvokeError> {
    let env = new_isolated_env();
    let contract_id = env.register(wasm, ());
    let caller = Address::generate(&env);
    env.set_auths(&[]);
    let call_res = invoke_increment(&env, &contract_id, &caller);
    let counter_after = invoke_counter(&env, &contract_id)?;
    match call_res {
        Err(_) => Ok((true, counter_after)),
        Ok(_) => Ok((false, counter_after)),
    }
}

fn run_increment_auth_scenario(
    spec: &ScenarioSpec,
    baseline_wasm: &[u8],
    candidate_wasm: &[u8],
) -> ScenarioResult {
    let base = check_unauthenticated_increment(baseline_wasm);
    let cand = check_unauthenticated_increment(candidate_wasm);

    match (base, cand) {
        (Ok((true, 0)), Ok((true, 0))) => ScenarioResult {
            id: spec.id.clone(),
            description: spec.description.clone(),
            expected: spec.expected.clone(),
            actual_baseline: "rejected (Abort); counter=0".to_owned(),
            actual_candidate: "rejected (Abort); counter=0".to_owned(),
            status: ScenarioStatus::Pass,
            detail: None,
        },
        (Ok((true, 0)), Ok((false, counter_after))) => ScenarioResult {
            id: spec.id.clone(),
            description: spec.description.clone(),
            expected: spec.expected.clone(),
            actual_baseline: "rejected (Abort); counter=0".to_owned(),
            actual_candidate: format!("ACCEPTED without caller auth! counter={counter_after}"),
            status: ScenarioStatus::Fail,
            detail: Some(format!(
                "missing authorization regression in candidate increment(): succeeded unauthenticated and mutated counter to {counter_after}"
            )),
        },
        (Ok((true, 0)), Ok((true, counter_after))) => ScenarioResult {
            id: spec.id.clone(),
            description: spec.description.clone(),
            expected: spec.expected.clone(),
            actual_baseline: "rejected (Abort); counter=0".to_owned(),
            actual_candidate: format!("rejected; counter={counter_after}"),
            status: ScenarioStatus::Fail,
            detail: Some(format!(
                "candidate mutated counter to {counter_after} despite rejection"
            )),
        },
        (Ok((true, 0)), Err(err)) => ScenarioResult {
            id: spec.id.clone(),
            description: spec.description.clone(),
            expected: spec.expected.clone(),
            actual_baseline: "rejected (Abort); counter=0".to_owned(),
            actual_candidate: format!("error={err:?}"),
            status: ScenarioStatus::Error,
            detail: Some(format!("candidate execution error: {err:?}")),
        },
        (Ok((true, b_after)), _) => ScenarioResult {
            id: spec.id.clone(),
            description: spec.description.clone(),
            expected: spec.expected.clone(),
            actual_baseline: format!("rejected; counter={b_after}"),
            actual_candidate: format!("{cand:?}"),
            status: ScenarioStatus::Error,
            detail: Some(format!(
                "baseline mutated counter to {b_after} despite rejection"
            )),
        },
        (Ok((false, b_after)), _) => ScenarioResult {
            id: spec.id.clone(),
            description: spec.description.clone(),
            expected: spec.expected.clone(),
            actual_baseline: format!("accepted unauthenticated (counter={b_after})"),
            actual_candidate: format!("{cand:?}"),
            status: ScenarioStatus::Error,
            detail: Some("baseline failed authorization invariant".to_owned()),
        },
        (Err(err), _) => ScenarioResult {
            id: spec.id.clone(),
            description: spec.description.clone(),
            expected: spec.expected.clone(),
            actual_baseline: format!("error={err:?}"),
            actual_candidate: format!("{cand:?}"),
            status: ScenarioStatus::Error,
            detail: Some(format!("baseline execution error: {err:?}")),
        },
    }
}

fn check_increment_deltas(wasm: &[u8]) -> Result<(u64, u64, u64), InvokeError> {
    let env = new_isolated_env();
    let contract_id = env.register(wasm, ());
    let caller = Address::generate(&env);
    let first = invoke_increment_authorized(&env, &contract_id, &caller)?;
    let second = invoke_increment_authorized(&env, &contract_id, &caller)?;
    let final_counter = invoke_counter(&env, &contract_id)?;
    Ok((first, second, final_counter))
}

fn run_increment_delta_scenario(
    spec: &ScenarioSpec,
    baseline_wasm: &[u8],
    candidate_wasm: &[u8],
) -> ScenarioResult {
    let delta = spec.expected_delta;
    let base = check_increment_deltas(baseline_wasm);
    let cand = check_increment_deltas(candidate_wasm);

    let want_first = delta;
    let want_second = delta.saturating_mul(2);

    match (base, cand) {
        (Ok((b1, b2, bc)), Ok((c1, c2, cc))) => {
            let actual_baseline = format!("calls=[{b1}, {b2}] final_counter={bc}");
            let actual_candidate = format!("calls=[{c1}, {c2}] final_counter={cc}");
            if b1 != want_first || b2 != want_second || bc != want_second {
                ScenarioResult {
                    id: spec.id.clone(),
                    description: spec.description.clone(),
                    expected: spec.expected.clone(),
                    actual_baseline,
                    actual_candidate,
                    status: ScenarioStatus::Error,
                    detail: Some("baseline failed expected counter delta invariant".to_owned()),
                }
            } else if c1 != want_first || c2 != want_second || cc != want_second {
                ScenarioResult {
                    id: spec.id.clone(),
                    description: spec.description.clone(),
                    expected: spec.expected.clone(),
                    actual_baseline,
                    actual_candidate,
                    status: ScenarioStatus::Fail,
                    detail: Some(format!(
                        "counter delta regression: expected [{want_first}, {want_second}] (delta +{delta}), observed [{c1}, {c2}]"
                    )),
                }
            } else {
                ScenarioResult {
                    id: spec.id.clone(),
                    description: spec.description.clone(),
                    expected: spec.expected.clone(),
                    actual_baseline,
                    actual_candidate,
                    status: ScenarioStatus::Pass,
                    detail: None,
                }
            }
        }
        (Err(err), _) => ScenarioResult {
            id: spec.id.clone(),
            description: spec.description.clone(),
            expected: spec.expected.clone(),
            actual_baseline: format!("error={err:?}"),
            actual_candidate: format!("{cand:?}"),
            status: ScenarioStatus::Error,
            detail: Some(format!("baseline increment error: {err:?}")),
        },
        (Ok((b1, b2, bc)), Err(err)) => ScenarioResult {
            id: spec.id.clone(),
            description: spec.description.clone(),
            expected: spec.expected.clone(),
            actual_baseline: format!("calls=[{b1}, {b2}] final_counter={bc}"),
            actual_candidate: format!("error={err:?}"),
            status: ScenarioStatus::Fail,
            detail: Some(format!("candidate increment failed: {err:?}")),
        },
    }
}

fn check_negative_crypto_traps(
    env: &Env,
    contract_id: &Address,
    valid_manifest: &ReleaseManifestV1,
    valid_bytes: &Bytes,
    valid_ed: &BytesN<64>,
    valid_pq: &BytesN<MLDSA65_SIG_LEN>,
) -> Result<(), (ScenarioStatus, String)> {
    let mut bad_pq_arr = valid_pq.to_array();
    bad_pq_arr[0] ^= 0xAA;
    let bad_pq = BytesN::from_array(env, &bad_pq_arr);
    if invoke_approve_and_execute(env, contract_id, valid_bytes, valid_ed, &bad_pq).is_ok() {
        return Err((
            ScenarioStatus::Fail,
            "corrupted ML-DSA-65 signature was accepted".to_owned(),
        ));
    }

    let mut bad_ed_arr = valid_ed.to_array();
    bad_ed_arr[0] ^= 0xAA;
    let bad_ed = BytesN::from_array(env, &bad_ed_arr);
    if invoke_approve_and_execute(env, contract_id, valid_bytes, &bad_ed, valid_pq).is_ok() {
        return Err((
            ScenarioStatus::Fail,
            "corrupted Ed25519 signature was accepted".to_owned(),
        ));
    }

    let mut tampered = *valid_manifest;
    tampered.new_wasm_hash = Digest32([0xFE; 32]);
    let tampered_bytes = Bytes::from_slice(env, &tampered.encode_bytes());
    if invoke_approve_and_execute(env, contract_id, &tampered_bytes, valid_ed, valid_pq).is_ok() {
        return Err((
            ScenarioStatus::Fail,
            "tampered manifest new_wasm_hash was accepted".to_owned(),
        ));
    }

    Ok(())
}

fn check_negative_policy_rejections(
    env: &Env,
    contract_id: &Address,
    valid_manifest: &ReleaseManifestV1,
    keys: &EphemeralHybridKeys,
) -> Result<(), (ScenarioStatus, String)> {
    type Mutator = fn(&mut ReleaseManifestV1);
    let cases: [(&str, Mutator, u32); 6] = [
        (
            "wrong target_contract_id",
            |m| m.target_contract_id = ContractId32([0x99; 32]),
            GUARD_ERR_TARGET_MISMATCH,
        ),
        (
            "wrong network_id",
            |m| m.network_id = NetworkId32([0x88; 32]),
            GUARD_ERR_NETWORK_MISMATCH,
        ),
        (
            "expired proposal",
            |m| m.expires_at_ledger = INITIAL_LEDGER_SEQUENCE - 1,
            GUARD_ERR_EXPIRED_PROPOSAL,
        ),
        (
            "wrong release_seq",
            |m| m.release_seq = 2,
            GUARD_ERR_STALE_SEQUENCE,
        ),
        (
            "wrong expected_prev_wasm_hash",
            |m| m.expected_prev_wasm_hash = Digest32([0x77; 32]),
            GUARD_ERR_STATE_MISMATCH,
        ),
        (
            "EvidenceVerdict::Failed",
            |m| m.verdict = EvidenceVerdict::Failed,
            GUARD_ERR_INVALID_VERDICT,
        ),
    ];

    for (label, mutate, expected_code) in cases {
        let mut mutated = *valid_manifest;
        mutate(&mut mutated);
        let (b, es, ms) = keys
            .sign_manifest(env, &mutated)
            .map_err(|err| (ScenarioStatus::Error, err.to_string()))?;
        let res = invoke_approve_and_execute(env, contract_id, &b, &es, &ms);
        if res != Err(InvokeError::Contract(expected_code)) {
            return Err((
                ScenarioStatus::Fail,
                format!("{label} returned {res:?}, expected GuardError({expected_code})"),
            ));
        }
    }

    Ok(())
}

fn check_negative_upgrade_cases(
    wasm: &[u8],
    keys: &EphemeralHybridKeys,
) -> Result<String, (ScenarioStatus, String)> {
    let env = new_isolated_env();
    let contract_id = env.register(wasm, ());
    let initial_hash = sha256(wasm);
    let version = invoke_version(&env, &contract_id)
        .map_err(|e| (ScenarioStatus::Error, format!("version failed: {e:?}")))?;
    if let Err(err) = invoke_initialize(&env, &contract_id, keys, initial_hash, version) {
        return Err((
            ScenarioStatus::Error,
            format!("initialize failed during negative auth setup: {err:?}"),
        ));
    }

    let uploaded_dummy_v_next = env
        .deployer()
        .upload_contract_wasm(Bytes::from_slice(&env, wasm));
    let new_hash = Digest32(uploaded_dummy_v_next.to_array());
    let initial_policy = invoke_policy_raw(&env, &contract_id)
        .map_err(|err| (ScenarioStatus::Error, format!("policy() failed: {err:?}")))?;

    let valid_manifest = build_upgrade_manifest(
        &env,
        &contract_id,
        initial_hash,
        new_hash,
        version.saturating_add(1),
        keys,
    )
    .map_err(|err| (ScenarioStatus::Error, err.to_string()))?;

    let (valid_bytes, valid_ed, valid_pq) = keys
        .sign_manifest(&env, &valid_manifest)
        .map_err(|err| (ScenarioStatus::Error, err.to_string()))?;

    check_negative_crypto_traps(
        &env,
        &contract_id,
        &valid_manifest,
        &valid_bytes,
        &valid_ed,
        &valid_pq,
    )?;
    check_negative_policy_rejections(&env, &contract_id, &valid_manifest, keys)?;

    let final_policy = invoke_policy_raw(&env, &contract_id)
        .map_err(|err| (ScenarioStatus::Fail, format!("policy() failed: {err:?}")))?;
    if final_policy != initial_policy {
        return Err((
            ScenarioStatus::Fail,
            "policy state mutated after rejected upgrade attempts".to_owned(),
        ));
    }
    if invoke_receipt_raw(&env, &contract_id, 1) != Ok(None) {
        return Err((
            ScenarioStatus::Fail,
            "unexpected receipt recorded after rejected upgrade attempts".to_owned(),
        ));
    }
    if contract_id.executable() != Some(Executable::Wasm(BytesN::from_array(&env, &initial_hash.0)))
    {
        return Err((
            ScenarioStatus::Fail,
            "contract executable changed after rejected upgrade attempts".to_owned(),
        ));
    }

    Ok(
        "all 9 negative auth/policy cases rejected fail-closed; policy and executable unchanged"
            .to_owned(),
    )
}

fn run_negative_upgrade_scenario(
    spec: &ScenarioSpec,
    baseline_wasm: &[u8],
    candidate_wasm: &[u8],
) -> Result<ScenarioResult, RunnerError> {
    let keys = EphemeralHybridKeys::generate()?;
    let base_res = check_negative_upgrade_cases(baseline_wasm, &keys);
    let cand_res = check_negative_upgrade_cases(candidate_wasm, &keys);

    let (actual_baseline, base_err) = match base_res {
        Ok(msg) => (msg, None),
        Err((status, msg)) => (msg.clone(), Some((status, msg))),
    };
    let (actual_candidate, cand_err) = match cand_res {
        Ok(msg) => (msg, None),
        Err((status, msg)) => (msg.clone(), Some((status, msg))),
    };

    let (status, detail) = match (base_err, cand_err) {
        (Some((ScenarioStatus::Error, msg)), _) => (ScenarioStatus::Error, Some(msg)),
        (Some((_, msg)), _) => (
            ScenarioStatus::Error,
            Some(format!("baseline failed: {msg}")),
        ),
        (None, Some((status, msg))) => (status, Some(msg)),
        (None, None) => (ScenarioStatus::Pass, None),
    };

    Ok(ScenarioResult {
        id: spec.id.clone(),
        description: spec.description.clone(),
        expected: spec.expected.clone(),
        actual_baseline,
        actual_candidate,
        status,
        detail,
    })
}

fn verify_post_upgrade_policy_and_receipt(
    env: &Env,
    contract_id: &Address,
    manifest: &ReleaseManifestV1,
    candidate_hash: Digest32,
    failures: &mut Vec<String>,
) {
    match invoke_policy_raw(env, contract_id) {
        Ok(map) => {
            if map_get_u64(env, &map, "last_release_seq") != Ok(1) {
                failures.push("policy.last_release_seq != 1".to_owned());
            }
            if map_get_u32(env, &map, "current_version") != Ok(manifest.target_version) {
                failures.push("policy version differs from approved version".to_owned());
            }
            if map_get_bytes32(env, &map, "current_wasm_hash") != Ok(candidate_hash.0) {
                failures.push("policy.current_wasm_hash != candidate_hash".to_owned());
            }
        }
        Err(err) => failures.push(format!("post-upgrade policy() failed: {err:?}")),
    }

    match invoke_receipt_raw(env, contract_id, 1) {
        Ok(Some(map)) => {
            let expected_manifest_digest = sha256(&manifest.encode_bytes()).0;
            if map_get_bytes32(env, &map, "manifest_digest") != Ok(expected_manifest_digest) {
                failures.push("receipt.manifest_digest mismatch".to_owned());
            }
            if map_get_bytes32(env, &map, "new_wasm_hash") != Ok(candidate_hash.0) {
                failures.push("receipt.new_wasm_hash mismatch".to_owned());
            }
        }
        Ok(None) => failures.push("release_receipt(1) missing after upgrade".to_owned()),
        Err(err) => failures.push(format!("release_receipt(1) failed: {err:?}")),
    }
}

struct SignedApproval<'a> {
    manifest: &'a ReleaseManifestV1,
    manifest_bytes: &'a Bytes,
    ed_sig: &'a BytesN<64>,
    pq_sig: &'a BytesN<MLDSA65_SIG_LEN>,
    expected_counter: u64,
}

fn verify_post_upgrade_contract(
    env: &Env,
    contract_id: &Address,
    caller: &Address,
    approval: &SignedApproval<'_>,
    candidate_hash: Digest32,
    expected_delta: u64,
) -> (String, Vec<String>) {
    let mut failures = Vec::new();
    let expected_wasm = BytesN::from_array(env, &candidate_hash.0);
    if contract_id.executable() != Some(Executable::Wasm(expected_wasm)) {
        failures.push("contract executable mismatch after approve_and_execute".to_owned());
    }
    let post_version = invoke_version(env, contract_id);
    if post_version != Ok(approval.manifest.target_version) {
        failures.push(format!(
            "post-upgrade version={post_version:?}, expected {}",
            approval.manifest.target_version
        ));
    }
    let post_counter = invoke_counter(env, contract_id);
    if post_counter != Ok(approval.expected_counter) {
        failures.push(format!(
            "persisted counter={post_counter:?}, expected preserved {}",
            approval.expected_counter
        ));
    }

    verify_post_upgrade_policy_and_receipt(
        env,
        contract_id,
        approval.manifest,
        candidate_hash,
        &mut failures,
    );

    let replay = invoke_approve_and_execute(
        env,
        contract_id,
        approval.manifest_bytes,
        approval.ed_sig,
        approval.pq_sig,
    );
    if replay != Err(InvokeError::Contract(GUARD_ERR_STALE_SEQUENCE)) {
        failures.push(format!(
            "replayed seq=1 returned {replay:?}, expected StaleSequence"
        ));
    }

    env.set_auths(&[]);
    let unauth_post = invoke_increment(env, contract_id, caller);
    if unauth_post.is_ok() {
        failures.push(format!(
            "post-upgrade increment succeeded without caller auth ({unauth_post:?})"
        ));
    }

    if invoke_counter(env, contract_id) != Ok(approval.expected_counter) {
        failures.push("counter changed after replay or unauthorized increment".to_owned());
    }
    let auth_post = invoke_increment_authorized(env, contract_id, caller);
    let want_post = approval.expected_counter.checked_add(expected_delta);
    if auth_post.ok() != want_post
        || want_post.is_none()
        || invoke_counter(env, contract_id).ok() != want_post
    {
        failures.push(format!(
            "post-upgrade authorized increment returned {auth_post:?}, expected counter {want_post:?}"
        ));
    }

    let summary = format!(
        "upgraded version={post_version:?} preserved_counter={post_counter:?} unauth_inc={unauth_post:?} auth_inc={auth_post:?}"
    );
    (summary, failures)
}

fn scenario_err(
    spec: &ScenarioSpec,
    baseline: String,
    candidate: String,
    detail: String,
) -> ScenarioResult {
    ScenarioResult {
        id: spec.id.clone(),
        description: spec.description.clone(),
        expected: spec.expected.clone(),
        actual_baseline: baseline,
        actual_candidate: candidate,
        status: ScenarioStatus::Error,
        detail: Some(detail),
    }
}

fn seed_counter(env: &Env, contract: &Address, caller: &Address, count: u64) -> Result<(), String> {
    for expected in 1..=count {
        let result = invoke_increment_authorized(env, contract, caller);
        if result != Ok(expected) {
            return Err(format!(
                "baseline increment returned {result:?}, expected {expected}"
            ));
        }
    }
    let counter = invoke_counter(env, contract);
    if counter != Ok(count) {
        return Err(format!(
            "baseline counter was {counter:?}, expected {count}"
        ));
    }
    Ok(())
}

fn seed_legacy_policy(env: &Env, contract: &Address) -> Result<(), String> {
    env.as_contract(contract, || {
        // Soroban encodes the original single-variant Policy data key as a one-item vector.
        let key = soroban_sdk::vec![env, Symbol::new(env, "Policy")];
        let storage = env.storage().instance();
        let mut map: Map<Symbol, Val> = storage.get(&key).ok_or("baseline policy not found")?;
        let _ = map.remove(Symbol::new(env, "reviewer_pubkeys"));
        let _ = map.remove(Symbol::new(env, "reviewer_threshold"));
        if map.len() != 13 {
            return Err("fixture cannot produce the historical policy layout".into());
        }
        storage.set(&key, &map);
        Ok(())
    })
}

fn scenario_not_run(spec: &ScenarioSpec, detail: String) -> ScenarioResult {
    scenario_err(spec, "not completed".into(), "not reached".into(), detail)
}

fn run_upgrade_preservation_scenario(
    spec: &ScenarioSpec,
    baseline_wasm: &[u8],
    candidate_wasm: &[u8],
    pre_upgrade_increments: u8,
) -> Result<ScenarioResult, RunnerError> {
    if pre_upgrade_increments > crate::spec::MAX_FIXTURE_INCREMENTS {
        return Ok(scenario_not_run(
            spec,
            "storage fixture exceeds baseline increment limit".into(),
        ));
    }
    let keys = EphemeralHybridKeys::generate()?;
    let env = new_isolated_env();
    let contract_id = env.register(baseline_wasm, ());
    let baseline_hash = sha256(baseline_wasm);
    let candidate_hash = sha256(candidate_wasm);

    let (Ok(current), Ok(next)) = (
        invoke_version(&env, &contract_id),
        isolated_version(candidate_wasm),
    ) else {
        return Ok(scenario_not_run(
            spec,
            "could not read both versions".into(),
        ));
    };
    if let Err(err) = invoke_initialize(&env, &contract_id, &keys, baseline_hash, current) {
        return Ok(scenario_not_run(
            spec,
            format!("baseline initialize failed: {err:?}"),
        ));
    }
    if matches!(spec.kind, ScenarioKind::StorageStateUpgrade { .. })
        && let Err(detail) = seed_legacy_policy(&env, &contract_id)
    {
        return Ok(scenario_not_run(spec, detail));
    }

    let caller = Address::generate(&env);
    let expected_counter = u64::from(pre_upgrade_increments);
    if let Err(detail) = seed_counter(&env, &contract_id, &caller, expected_counter) {
        return Ok(scenario_not_run(spec, detail));
    }
    let actual_baseline = format!("version={current} counter={expected_counter} before upgrade");

    let uploaded_hash = env
        .deployer()
        .upload_contract_wasm(Bytes::from_slice(&env, candidate_wasm));
    if uploaded_hash.to_array() != candidate_hash.0 {
        return Ok(scenario_err(
            spec,
            actual_baseline,
            "uploaded WASM hash mismatch".to_owned(),
            "Soroban host upload_contract_wasm hash differed from sha256".to_owned(),
        ));
    }

    let manifest = build_upgrade_manifest(
        &env,
        &contract_id,
        baseline_hash,
        candidate_hash,
        next,
        &keys,
    )?;
    let (manifest_bytes, ed_sig, pq_sig) = keys.sign_manifest(&env, &manifest)?;

    if let Err(err) =
        invoke_approve_and_execute(&env, &contract_id, &manifest_bytes, &ed_sig, &pq_sig)
    {
        return Ok(ScenarioResult {
            id: spec.id.clone(),
            description: spec.description.clone(),
            expected: spec.expected.clone(),
            actual_baseline,
            actual_candidate: format!("approve_and_execute failed: {err:?}"),
            status: ScenarioStatus::Fail,
            detail: Some(format!("real hybrid upgrade failed: {err:?}")),
        });
    }

    let approval = SignedApproval {
        manifest: &manifest,
        manifest_bytes: &manifest_bytes,
        ed_sig: &ed_sig,
        pq_sig: &pq_sig,
        expected_counter,
    };
    let (actual_candidate, failures) = verify_post_upgrade_contract(
        &env,
        &contract_id,
        &caller,
        &approval,
        candidate_hash,
        spec.expected_delta,
    );

    Ok(ScenarioResult {
        id: spec.id.clone(),
        description: spec.description.clone(),
        expected: spec.expected.clone(),
        actual_baseline,
        actual_candidate,
        status: if failures.is_empty() {
            ScenarioStatus::Pass
        } else {
            ScenarioStatus::Fail
        },
        detail: (!failures.is_empty()).then(|| failures.join("; ")),
    })
}
