use super::{Output, ledger, write_new};
use anyhow::{Context, Result, bail, ensure};
use chivyxgurad_crypto::{LoadedSigningKey, load_key_file, sha256};
use chivyxgurad_evidence::{
    BuildInfo, DiffReport, InterfaceCompatibility, MAX_JSON_METADATA_BYTES, PolicyPublic,
    ReleasePacket, ReleaseStatus, ScenarioStatus,
    packet::{FILE_CLASSICAL_SIG, FILE_PQ_SIG, FILE_REPORT_JSON, read_bounded_file},
};
use chivyxgurad_protocol::{
    ContractId32, Digest32, EvidenceVerdict, KeyId, NetworkId32, OperationKind, ReleaseManifestV1,
};
use chivyxgurad_runner::{
    RunnerConfig, compare_wasms, read_wasm_bounded, run_differential_suite_bytes,
    soroban_exec::contract_version,
};
use chivyxgurad_verifier::verify_packet_offline;
use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

fn format_unix_utc_rfc3339(unix_secs: u64) -> Result<String> {
    let secs_of_day = unix_secs % 86_400;
    let days = i64::try_from(unix_secs / 86_400).context("timestamp out of range")?;
    // Howard Hinnant's civil-from-days algorithm (proleptic Gregorian calendar, epoch 1970-01-01).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);

    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    Ok(format!(
        "{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

fn utc_now_rfc3339() -> Result<String> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock precedes UNIX_EPOCH")?;
    format_unix_utc_rfc3339(elapsed.as_secs())
}

fn run_suite(baseline: &[u8], candidate: &[u8]) -> Result<DiffReport> {
    let config = RunnerConfig::new("baseline.wasm", "candidate.wasm")
        .with_generated_at_utc(utc_now_rfc3339()?);
    Ok(run_differential_suite_bytes(&config, baseline, candidate)?)
}

pub(super) fn compare(from: &Path, to: &Path, out: &Path) -> Result<DiffReport> {
    let report = run_suite(&read_wasm_bounded(from)?, &read_wasm_bounded(to)?)?;
    write_new(out, &report.to_canonical_json()?)?;
    Ok(report)
}

pub(super) fn interface(from: &Path, to: &Path, out: &Path) -> Result<Output> {
    ensure!(!out.try_exists()?, "choose a new interface report path");
    let comparison = compare_wasms(&read_wasm_bounded(from)?, &read_wasm_bounded(to)?)?;
    let report = comparison.to_interface_report();
    write_new(out, &report.to_canonical_json()?)?;
    let code = match report.compatibility {
        InterfaceCompatibility::Compatible => 0,
        InterfaceCompatibility::Incompatible => 3,
        _ => 5,
    };
    Ok((code, serde_json::to_value(&report)?))
}

fn assemble(
    policy: PolicyPublic,
    report: &DiffReport,
    candidate: Vec<u8>,
    expiry: u32,
    build_info: Option<BuildInfo>,
) -> Result<ReleasePacket> {
    policy.validate_key_ids()?;
    ensure!(
        policy.reviewer_threshold == 0,
        "use the reviewed contract entrypoint for a nonzero reviewer threshold"
    );
    ensure!(
        !policy.frozen && policy.gate_contract_id == policy.target_contract_id,
        "expected an active self-upgrade policy"
    );
    ensure!(
        report.verdict == EvidenceVerdict::Passed
            && report.baseline_wasm_hash == policy.current_wasm_hash
            && report.candidate_wasm_hash == sha256(&candidate).0
            && !report.scenarios.is_empty()
            && report.skipped_checks.is_empty()
            && report
                .scenarios
                .iter()
                .all(|s| s.status == ScenarioStatus::Pass),
        "incomplete or mismatched comparison"
    );
    let target_version = contract_version(&candidate)?;
    ensure!(
        target_version > policy.current_version,
        "version did not advance"
    );
    let manifest = ReleaseManifestV1 {
        operation: OperationKind::ContractUpgrade,
        network_id: NetworkId32(policy.network_id),
        gate_contract_id: ContractId32(policy.gate_contract_id),
        target_contract_id: ContractId32(policy.target_contract_id),
        expected_prev_wasm_hash: Digest32(policy.current_wasm_hash),
        new_wasm_hash: Digest32(report.candidate_wasm_hash),
        target_version,
        report_hash: report.compute_report_hash()?,
        build_commitment: build_info
            .as_ref()
            .map(BuildInfo::compute_commitment)
            .transpose()?
            .unwrap_or_else(Digest32::zero),
        verdict: report.verdict,
        policy_epoch: policy.policy_epoch,
        release_seq: policy
            .last_release_seq
            .checked_add(1)
            .context("sequence exhausted")?,
        expires_at_ledger: expiry,
        classical_key_id: KeyId(policy.classical_key_id),
        pq_key_id: KeyId(policy.pq_key_id),
        classical_role: policy.classical_role,
        pq_role: policy.pq_role,
    };
    let mut packet = ReleasePacket::from_manifest(manifest);
    packet.report_bytes = Some(report.to_canonical_json()?);
    packet.candidate_wasm = Some(candidate);
    packet.policy_public = Some(policy);
    packet.build_info = build_info;
    Ok(packet)
}

pub(super) fn prepare(
    live: &ledger::Scope,
    candidate: &Path,
    build_info: Option<&Path>,
    expiry: u32,
    out: &Path,
) -> Result<Output> {
    ensure!(!out.try_exists()?, "choose a new output directory");
    let candidate = read_wasm_bounded(candidate)?;
    let build_info = build_info
        .map(|path| load_build_info(path, &candidate))
        .transpose()?;
    let policy = live.policy()?;
    let baseline = ledger::Scope::fetch_wasm(Digest32(policy.current_wasm_hash))?;
    ensure!(
        contract_version(&baseline)? == policy.current_version,
        "deployed version and policy disagree"
    );
    let report = run_suite(&baseline, &candidate)?;
    if report.verdict != EvidenceVerdict::Passed {
        fs::create_dir(out)?;
        write_new(&out.join(FILE_REPORT_JSON), &report.to_canonical_json()?)?;
        return Ok((
            3,
            json!({"status":"Blocked","report":out.join(FILE_REPORT_JSON),"scenarios":report.scenarios}),
        ));
    }
    let packet = assemble(policy, &report, candidate, expiry, build_info)?;
    live.check_current(&packet)?;
    fs::create_dir(out)?;
    packet.write_to_dir(out)?;
    ensure!(
        verify_packet_offline(out)?.overall_status == ReleaseStatus::Draft,
        "invalid draft"
    );
    Ok((
        0,
        json!({"packet":out,"network":"testnet","target":live.target,"version":packet.manifest.target_version,
        "candidate_sha256":hex::encode(packet.manifest.new_wasm_hash.0),
        "manifest_sha256":hex::encode(sha256(&packet.manifest_bytes).0),"status":"Draft"}),
    ))
}

fn load_build_info(path: &Path, candidate: &[u8]) -> Result<BuildInfo> {
    let bytes = read_bounded_file(path, MAX_JSON_METADATA_BYTES)?;
    let info = BuildInfo::from_json_bytes(&bytes)?;
    ensure!(
        info.artifact_sha256 == sha256(candidate).0,
        "build-info.json artifact_sha256 does not match candidate WASM"
    );
    ensure!(
        info.target_triple == "wasm32v1-none",
        "unexpected build target"
    );
    Ok(info)
}

pub(super) fn sign(dir: &Path, key: &Path, digest: &str, live: &ledger::Scope) -> Result<Value> {
    let packet = ReleasePacket::read_from_dir(dir)?;
    ensure!(
        hex::encode(sha256(&packet.manifest_bytes).0) == digest,
        "reviewed manifest digest differs"
    );
    ensure!(
        matches!(
            verify_packet_offline(dir)?.overall_status,
            ReleaseStatus::Draft | ReleaseStatus::AwaitingApprovals
        ) && packet.receipt.is_none(),
        "packet is not awaiting signatures"
    );
    // Re-run the suite independently instead of trusting a supplied PASS field.
    live.check_current(&packet)?;
    let baseline = ledger::Scope::fetch_wasm(packet.manifest.expected_prev_wasm_hash)?;
    let candidate = packet
        .candidate_wasm
        .as_deref()
        .context("missing candidate")?;
    let policy = packet.policy_public.as_ref().context("missing policy")?;
    ensure!(
        contract_version(&baseline)? == policy.current_version
            && contract_version(candidate)? == packet.manifest.target_version,
        "contract version mismatch"
    );
    let mut replay = run_suite(&baseline, candidate)?;
    let supplied = packet.report.as_ref().context("missing comparison")?;
    replay
        .generated_at_utc
        .clone_from(&supplied.generated_at_utc);
    ensure!(
        replay == *supplied && replay.verdict == EvidenceVerdict::Passed,
        "independent comparison differs from supplied report"
    );
    live.check_current(&packet)?;
    ensure!(
        ReleasePacket::read_from_dir(dir)? == packet,
        "packet changed during review"
    );
    let bytes = &packet.manifest_bytes;
    match load_key_file(key)? {
        LoadedSigningKey::Ed25519(k) if k.key_id() == packet.manifest.classical_key_id => {
            write_new(&dir.join(FILE_CLASSICAL_SIG), &k.sign(bytes))?;
        }
        LoadedSigningKey::MlDsa65(k) if k.key_id() == packet.manifest.pq_key_id => {
            write_new(&dir.join(FILE_PQ_SIG), &k.sign(bytes)?)?;
        }
        _ => bail!("key not authorized by this manifest"),
    }
    let status = verify_packet_offline(dir)?.overall_status;
    ensure!(
        matches!(
            status,
            ReleaseStatus::AwaitingApprovals | ReleaseStatus::Ready
        ),
        "signature verification failed"
    );
    Ok(json!({"status":format!("{status:?}"),"manifest_sha256":digest}))
}

#[cfg(test)]
mod tests {
    use super::format_unix_utc_rfc3339;

    #[test]
    fn utc_rfc3339_formats_epoch_and_leap_boundaries() {
        assert_eq!(
            format_unix_utc_rfc3339(0).expect("epoch"),
            "1970-01-01T00:00:00Z"
        );
        assert_eq!(
            format_unix_utc_rfc3339(1_709_251_199).expect("2024 leap day"),
            "2024-02-29T23:59:59Z"
        );
        assert_eq!(
            format_unix_utc_rfc3339(951_782_400).expect("2000 leap day"),
            "2000-02-29T00:00:00Z"
        );
        assert_eq!(
            format_unix_utc_rfc3339(4_107_542_400).expect("2100 non-leap"),
            "2100-03-01T00:00:00Z"
        );
        assert_eq!(
            format_unix_utc_rfc3339(1_798_017_000).expect("2026 date"),
            "2026-12-23T09:10:00Z"
        );
    }
}
