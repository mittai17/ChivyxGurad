use std::{collections::BTreeMap, fs, path::Path};

use anyhow::{Context, Result, ensure};
use chivyxgurad_crypto::sha256;
use chivyxgurad_evidence::{
    MAX_JSON_METADATA_BYTES, MAX_REPORT_BYTES, MAX_WASM_BYTES, ReleasePacket, ReleaseStatus,
    packet::{
        FILE_BUILD_INFO, FILE_CANDIDATE_WASM, FILE_CLASSICAL_SIG, FILE_MANIFEST_BIN,
        FILE_MANIFEST_JSON, FILE_POLICY_AUTHORIZATION, FILE_POLICY_PUBLIC, FILE_PQ_SIG,
        FILE_RECEIPT, FILE_REPORT_JSON, FILE_SUBMISSION, read_bounded_file,
    },
};
use chivyxgurad_verifier::{CheckStatus, verify_packet_offline};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::write_new;

// Only public evidence is portable; the human-readable manifest and local journals are omitted.
const FILES: &[(&str, usize)] = &[
    (FILE_BUILD_INFO, MAX_JSON_METADATA_BYTES),
    (FILE_CANDIDATE_WASM, MAX_WASM_BYTES),
    (FILE_CLASSICAL_SIG, 64),
    (FILE_MANIFEST_BIN, 340),
    (FILE_POLICY_AUTHORIZATION, MAX_JSON_METADATA_BYTES),
    (FILE_POLICY_PUBLIC, MAX_JSON_METADATA_BYTES),
    (FILE_PQ_SIG, 3309),
    (FILE_RECEIPT, MAX_JSON_METADATA_BYTES),
    (FILE_REPORT_JSON, MAX_REPORT_BYTES),
];
const MAX_EXPORT_BYTES: usize =
    2 * (MAX_WASM_BYTES + MAX_REPORT_BYTES + 4 * MAX_JSON_METADATA_BYTES) + 16 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PortablePacket {
    version: u8,
    files: BTreeMap<String, String>,
}

fn collect(dir: &Path) -> Result<PortablePacket> {
    let metadata = fs::symlink_metadata(dir)?;
    ensure!(
        metadata.file_type().is_dir(),
        "expected a real packet directory"
    );
    let mut files = BTreeMap::new();
    for &(name, limit) in FILES {
        let path = dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => {
                files.insert(
                    name.to_owned(),
                    hex::encode(read_bounded_file(&path, limit)?),
                );
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok(PortablePacket { version: 1, files })
}

fn validate_into(packet: &PortablePacket, dir: &Path) -> Result<ReleasePacket> {
    ensure!(packet.version == 1, "unsupported portable packet version");
    for (name, encoded) in &packet.files {
        let (_, limit) = FILES
            .iter()
            .find(|(file, _)| file == name)
            .context("unexpected portable packet filename")?;
        ensure!(encoded.len() <= 2 * limit, "oversized portable artifact");
        let bytes = hex::decode(encoded).context("invalid portable artifact encoding")?;
        ensure!(
            hex::encode(&bytes) == *encoded,
            "non-canonical artifact encoding"
        );
        write_new(&dir.join(name), &bytes)?;
    }
    let proof = verify_packet_offline(dir)?;
    ensure!(
        proof.checks()[..6]
            .iter()
            .all(|c| c.status == CheckStatus::Pass)
            && proof.ledger_receipt.status != CheckStatus::Fail
            && proof.overall_status != ReleaseStatus::Submitted,
        "portable packet must pass all offline artifact, policy, and signature checks"
    );
    Ok(ReleasePacket::read_from_dir(dir)?)
}

pub(super) fn export(dir: &Path, out: &Path) -> Result<Value> {
    let packet = collect(dir)?;
    let snapshot = tempfile::tempdir()?;
    // Check the local submission state, but do not transport the journal.
    let journal = dir.join(FILE_SUBMISSION);
    match fs::symlink_metadata(&journal) {
        Ok(_) => write_new(
            &snapshot.path().join(FILE_SUBMISSION),
            &read_bounded_file(&journal, 80)?,
        )?,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    validate_into(&packet, snapshot.path())?;
    let bytes = serde_json::to_vec(&packet)?;
    write_new(out, &bytes)?;
    Ok(
        json!({"output":out,"sha256":hex::encode(sha256(&bytes).0),"scope":"offline_evidence","ledger_verified":false}),
    )
}

pub(super) fn import(file: &Path, out: &Path) -> Result<Value> {
    let bytes = read_bounded_file(file, MAX_EXPORT_BYTES)?;
    let packet: PortablePacket = serde_json::from_slice(&bytes)?;
    ensure!(
        serde_json::to_vec(&packet)? == bytes,
        "non-canonical portable packet"
    );
    let snapshot = tempfile::tempdir()?;
    let evidence = validate_into(&packet, snapshot.path())?;
    fs::create_dir(out)?;
    for name in packet.files.keys() {
        // Names were checked against FILES and the contents were verified in the snapshot.
        fs::copy(snapshot.path().join(name), out.join(name))?;
    }
    let view = chivyxgurad_evidence::ManifestView::from_manifest(&evidence.manifest);
    write_new(&out.join(FILE_MANIFEST_JSON), &view.to_canonical_json()?)?;
    Ok(
        json!({"output":out,"sha256":hex::encode(sha256(&bytes).0),"scope":"offline_evidence","ledger_verified":false}),
    )
}
