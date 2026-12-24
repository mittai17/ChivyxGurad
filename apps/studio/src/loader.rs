//! Bounded, fail-closed filesystem loader for ChivyxGurad Studio evidence sources.

use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use chivyxgurad_evidence::packet::{
    FILE_BUILD_INFO, FILE_CANDIDATE_WASM, FILE_CLASSICAL_SIG, FILE_MANIFEST_BIN,
    FILE_MANIFEST_JSON, FILE_POLICY_AUTHORIZATION, FILE_POLICY_PUBLIC, FILE_PQ_SIG, FILE_RECEIPT,
    FILE_REPORT_JSON, FILE_SUBMISSION, read_bounded_file,
};
use chivyxgurad_evidence::{
    DiffReport, InterfaceReport, MAX_JSON_METADATA_BYTES, MAX_REPORT_BYTES, PolicyPublic,
    ReceiptRecord, ReleasePacket,
};
use chivyxgurad_verifier::verify_packet_offline;

use crate::json_mini::{EventPageData, MldsaResourceReport};
use crate::model::{
    ArtifactPresence, EvidenceInputs, LoadedWorkspace, PacketArtifactInventory,
    ReleaseHistoryEntry, StudioStatus, SubmissionJournal,
};

/// Maximum size for `submission.txt` local journal (matching verifier limit).
const MAX_SUBMISSION_BYTES: usize = 80;

/// Loads all workspace evidence cleanly and fail-closed from `inputs`.
pub(crate) fn load_workspace(inputs: &EvidenceInputs) -> LoadedWorkspace {
    let mut ws = LoadedWorkspace {
        inputs: inputs.clone(),
        ..LoadedWorkspace::default()
    };

    let primary_trimmed = inputs.primary.trim();
    if !primary_trimmed.is_empty() {
        load_primary(Path::new(primary_trimmed), &mut ws);
    }

    let iface_trimmed = inputs.interface_report.trim();
    if !iface_trimmed.is_empty() {
        match load_interface_file(Path::new(iface_trimmed)) {
            Ok(report) => ws.interface_report = Some(report),
            Err(err) => ws.errors.push(format!("Interface report: {err}")),
        }
    }

    let events_trimmed = inputs.event_page.trim();
    if !events_trimmed.is_empty() {
        match load_events_file(Path::new(events_trimmed)) {
            Ok(page) => ws.event_pages.push(page),
            Err(err) => ws.errors.push(format!("Event page: {err}")),
        }
    }

    let resources_trimmed = inputs.mldsa_resources.trim();
    if !resources_trimmed.is_empty() {
        match load_resources_file(Path::new(resources_trimmed)) {
            Ok(report) => ws.resource_report = Some(report),
            Err(err) => ws.errors.push(format!("ML-DSA resources: {err}")),
        }
    }

    add_contextual_warnings(&mut ws);
    build_release_history(&mut ws);
    ws
}

fn load_primary(path: &Path, ws: &mut LoadedWorkspace) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) => {
            ws.errors
                .push(format!("Cannot inspect '{}': {err}", path.display()));
            return;
        }
    };
    if meta.file_type().is_symlink() {
        ws.errors.push(format!(
            "Refusing symlink evidence path '{}'",
            path.display()
        ));
        return;
    }
    if meta.file_type().is_dir() {
        load_directory(path, ws);
    } else if meta.file_type().is_file() {
        load_single_file(path, ws);
    } else {
        ws.errors.push(format!(
            "Unsupported filesystem entry '{}' (must be regular file or directory)",
            path.display()
        ));
    }
}

fn load_directory(dir: &Path, ws: &mut LoadedWorkspace) {
    let has_manifest = is_regular_non_symlink(&dir.join(FILE_MANIFEST_BIN));
    let looks_like_packet_dir = has_manifest
        || is_regular_non_symlink(&dir.join(FILE_POLICY_PUBLIC))
        || is_regular_non_symlink(&dir.join(FILE_RECEIPT))
        || is_regular_non_symlink(&dir.join(FILE_SUBMISSION));

    if looks_like_packet_dir {
        load_packet_directory(dir, ws);
        auto_discover_siblings(dir, ws);
        return;
    }

    // Check for sub-packet directories or standalone reports in the folder.
    let mut sub_packets = find_sub_packet_dirs(dir);
    let mut loaded_any = false;

    if !sub_packets.is_empty() {
        sub_packets.sort();
        for sub in &sub_packets {
            if let Some(entry) = inspect_history_packet(sub, ws) {
                ws.release_history.push(entry);
            }
        }
        if let Some(latest_dir) = sub_packets.last() {
            load_packet_directory(latest_dir, ws);
            loaded_any = true;
        }
    }

    if is_regular_non_symlink(&dir.join(FILE_REPORT_JSON)) && ws.diff_report.is_none() {
        match load_diff_file(&dir.join(FILE_REPORT_JSON)) {
            Ok(report) => {
                ws.diff_report = Some(report);
                loaded_any = true;
            }
            Err(err) => ws.errors.push(format!("report.json: {err}")),
        }
    }

    auto_discover_siblings(dir, ws);
    if ws.interface_report.is_some() || !ws.event_pages.is_empty() || ws.resource_report.is_some() {
        loaded_any = true;
    }

    if !loaded_any && ws.errors.is_empty() {
        ws.errors.push(format!(
            "No release packet (manifest.bin) or recognized evidence JSONs found in '{}'",
            dir.display()
        ));
    }
}

fn load_packet_directory(dir: &Path, ws: &mut LoadedWorkspace) {
    ws.packet_dir = Some(dir.display().to_string());
    ws.artifacts = scan_packet_artifacts(dir);

    match verify_packet_offline(dir) {
        Ok(report) => ws.verification = Some(report),
        Err(err) => ws.errors.push(format!("Cannot verify packet: {err}")),
    }

    match ReleasePacket::read_from_dir(dir) {
        Ok(packet) => ws.packet = Some(packet),
        Err(err) => {
            // Packet may be incomplete/tampered; try reading individual JSON artifacts safely
            // so the user can inspect what failed without hiding the error.
            if ws.verification.is_none() {
                ws.errors.push(format!("Cannot open packet: {err}"));
            }
            try_load_partial_packet_files(dir, ws);
        }
    }

    let submission_path = dir.join(FILE_SUBMISSION);
    if is_regular_non_symlink(&submission_path) {
        match read_bounded_file(&submission_path, MAX_SUBMISSION_BYTES) {
            Ok(bytes) => ws.submission_journal = Some(parse_submission_journal(&bytes)),
            Err(err) => ws.errors.push(format!("submission.txt: {err}")),
        }
    }
}

fn try_load_partial_packet_files(dir: &Path, ws: &mut LoadedWorkspace) {
    let report_path = dir.join(FILE_REPORT_JSON);
    if is_regular_non_symlink(&report_path)
        && let Ok(report) = load_diff_file(&report_path)
    {
        ws.diff_report = Some(report);
    }

    let policy_path = dir.join(FILE_POLICY_PUBLIC);
    if is_regular_non_symlink(&policy_path)
        && let Ok(bytes) = read_bounded_file(&policy_path, MAX_JSON_METADATA_BYTES)
        && let Ok(policy) = PolicyPublic::from_json_bytes(&bytes)
    {
        ws.standalone_policy = Some(policy);
    }

    let receipt_path = dir.join(FILE_RECEIPT);
    if is_regular_non_symlink(&receipt_path)
        && let Ok(bytes) = read_bounded_file(&receipt_path, MAX_JSON_METADATA_BYTES)
        && let Ok(receipt) = ReceiptRecord::from_json_bytes(&bytes)
    {
        ws.standalone_receipt = Some(receipt);
    }
}

fn auto_discover_siblings(dir: &Path, ws: &mut LoadedWorkspace) {
    if ws.inputs.interface_report.trim().is_empty() && ws.interface_report.is_none() {
        let candidate = dir.join("interface-report.json");
        if is_regular_non_symlink(&candidate) {
            match load_interface_file(&candidate) {
                Ok(report) => ws.interface_report = Some(report),
                Err(err) => ws.errors.push(format!("interface-report.json: {err}")),
            }
        }
    }

    if ws.inputs.mldsa_resources.trim().is_empty() && ws.resource_report.is_none() {
        let candidate = dir.join("mldsa-resources.json");
        if is_regular_non_symlink(&candidate) {
            match load_resources_file(&candidate) {
                Ok(report) => ws.resource_report = Some(report),
                Err(err) => ws.errors.push(format!("mldsa-resources.json: {err}")),
            }
        }
    }

    if ws.inputs.event_page.trim().is_empty() && ws.event_pages.is_empty() {
        for filename in ["event-page.json", "events.json"] {
            let candidate = dir.join(filename);
            if is_regular_non_symlink(&candidate) {
                match load_events_file(&candidate) {
                    Ok(page) => ws.event_pages.push(page),
                    Err(err) => ws.errors.push(format!("{filename}: {err}")),
                }
            }
        }
    }
}

fn load_single_file(path: &Path, ws: &mut LoadedWorkspace) {
    let bytes = match read_bounded_file(path, MAX_REPORT_BYTES) {
        Ok(b) => b,
        Err(err) => {
            ws.errors
                .push(format!("Cannot read '{}': {err}", path.display()));
            return;
        }
    };

    if let Ok(diff) = DiffReport::from_json_bytes(&bytes) {
        ws.diff_report = Some(diff);
        return;
    }
    if let Ok(iface) = InterfaceReport::from_json_bytes(&bytes) {
        ws.interface_report = Some(iface);
        return;
    }
    if let Ok(events) = EventPageData::from_json_bytes(&bytes) {
        ws.event_pages.push(events);
        return;
    }
    if let Ok(resources) = MldsaResourceReport::from_json_bytes(&bytes) {
        ws.resource_report = Some(resources);
        return;
    }
    if bytes.len() <= MAX_JSON_METADATA_BYTES {
        if let Ok(policy) = PolicyPublic::from_json_bytes(&bytes) {
            ws.standalone_policy = Some(policy);
            return;
        }
        if let Ok(receipt) = ReceiptRecord::from_json_bytes(&bytes) {
            ws.standalone_receipt = Some(receipt);
            return;
        }
    }

    ws.errors.push(format!(
        "Unrecognized or invalid evidence file '{}'. Expected a packet directory, report.json, interface-report.json, event-page.json, policy-public.json, receipt.json, or mldsa-resources.json.",
        path.display()
    ));
}

fn load_diff_file(path: &Path) -> Result<DiffReport, String> {
    let bytes = read_bounded_file(path, MAX_REPORT_BYTES).map_err(|e| e.to_string())?;
    DiffReport::from_json_bytes(&bytes).map_err(|e| e.to_string())
}

fn load_interface_file(path: &Path) -> Result<InterfaceReport, String> {
    let bytes = read_bounded_file(path, MAX_REPORT_BYTES).map_err(|e| e.to_string())?;
    InterfaceReport::from_json_bytes(&bytes).map_err(|e| e.to_string())
}

fn load_events_file(path: &Path) -> Result<EventPageData, String> {
    let bytes = read_bounded_file(path, MAX_REPORT_BYTES).map_err(|e| e.to_string())?;
    EventPageData::from_json_bytes(&bytes)
}

fn load_resources_file(path: &Path) -> Result<MldsaResourceReport, String> {
    let bytes = read_bounded_file(path, MAX_JSON_METADATA_BYTES).map_err(|e| e.to_string())?;
    MldsaResourceReport::from_json_bytes(&bytes)
}

fn presence_of(path: &Path) -> ArtifactPresence {
    if is_regular_non_symlink(path) {
        ArtifactPresence::Present
    } else {
        ArtifactPresence::Absent
    }
}

fn scan_packet_artifacts(dir: &Path) -> PacketArtifactInventory {
    PacketArtifactInventory {
        manifest_bin: presence_of(&dir.join(FILE_MANIFEST_BIN)),
        manifest_json: presence_of(&dir.join(FILE_MANIFEST_JSON)),
        candidate_wasm: presence_of(&dir.join(FILE_CANDIDATE_WASM)),
        report_json: presence_of(&dir.join(FILE_REPORT_JSON)),
        build_info_json: presence_of(&dir.join(FILE_BUILD_INFO)),
        classical_sig_bin: presence_of(&dir.join(FILE_CLASSICAL_SIG)),
        pq_sig_bin: presence_of(&dir.join(FILE_PQ_SIG)),
        policy_public_json: presence_of(&dir.join(FILE_POLICY_PUBLIC)),
        policy_authorization_json: presence_of(&dir.join(FILE_POLICY_AUTHORIZATION)),
        receipt_json: presence_of(&dir.join(FILE_RECEIPT)),
        submission_txt: presence_of(&dir.join(FILE_SUBMISSION)),
    }
}

fn is_regular_non_symlink(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => !meta.file_type().is_symlink() && meta.file_type().is_file(),
        Err(err) if err.kind() == ErrorKind::NotFound => false,
        Err(_) => false,
    }
}

fn find_sub_packet_dirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        let p = entry.path();
        if let Ok(meta) = fs::symlink_metadata(&p)
            && !meta.file_type().is_symlink()
            && meta.file_type().is_dir()
            && is_regular_non_symlink(&p.join(FILE_MANIFEST_BIN))
        {
            dirs.push(p);
        }
    }
    dirs
}

fn inspect_history_packet(dir: &Path, ws: &mut LoadedWorkspace) -> Option<ReleaseHistoryEntry> {
    let name = dir.file_name().map_or_else(
        || dir.display().to_string(),
        |s| s.to_string_lossy().into_owned(),
    );
    match verify_packet_offline(dir) {
        Ok(report) => {
            let receipt = is_regular_non_symlink(&dir.join(FILE_RECEIPT))
                .then(|| read_bounded_file(&dir.join(FILE_RECEIPT), MAX_JSON_METADATA_BYTES).ok())
                .flatten()
                .and_then(|b| ReceiptRecord::from_json_bytes(&b).ok());
            Some(ReleaseHistoryEntry {
                label: name,
                release_seq: report.manifest.as_ref().map(|m| m.release_seq),
                target_version: report.manifest.as_ref().map(|m| m.target_version),
                policy_epoch: report.manifest.as_ref().map(|m| m.policy_epoch),
                status: StudioStatus::from_release_status(report.overall_status),
                wasm_hash_hex: report
                    .manifest
                    .as_ref()
                    .map(|m| hex::encode(m.new_wasm_hash)),
                tx_hash: receipt.as_ref().map(|r| r.tx_hash.clone()),
                ledger: receipt.as_ref().map(|r| r.ledger),
            })
        }
        Err(err) => {
            ws.errors.push(format!("Packet '{name}': {err}"));
            None
        }
    }
}

/// Parses `submission.txt` strictly without elevating unconfirmed hashes to success.
pub(crate) fn parse_submission_journal(bytes: &[u8]) -> SubmissionJournal {
    let malformed = || SubmissionJournal::Malformed {
        raw_preview: malformed_preview(bytes),
    };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return malformed();
    };
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default().trim();
    let second = lines.next().map(str::trim);
    let has_third = lines.next().is_some();

    let is_hash = hex::decode(first).is_ok_and(|decoded| decoded.len() == 32);
    if !is_hash || has_third {
        return malformed();
    }

    match second {
        None => SubmissionJournal::Pending {
            tx_hash: first.to_ascii_lowercase(),
        },
        Some("FAILED") => SubmissionJournal::Failed {
            tx_hash: first.to_ascii_lowercase(),
        },
        Some(_) => malformed(),
    }
}

/// Produces a bounded, printable preview of malformed local journal bytes.
fn malformed_preview(bytes: &[u8]) -> String {
    let mut preview = String::new();
    for &byte in bytes.iter().take(48) {
        if byte.is_ascii_graphic() || byte == b' ' {
            preview.push(char::from(byte));
        } else {
            preview.push('\u{fffd}');
        }
    }
    if bytes.len() > 48 {
        preview.push('…');
    }
    if preview.is_empty() {
        "(empty)".to_owned()
    } else {
        preview
    }
}

fn add_contextual_warnings(ws: &mut LoadedWorkspace) {
    if ws.interface_report.is_some() && ws.active_interface_report().is_none() {
        ws.warnings.push("Interface report does not match the active WASM pair. It is listed separately in Contract comparison.".to_owned());
    }
    if ws
        .event_pages
        .iter()
        .any(|page| !ws.event_page_in_scope(page))
    {
        ws.warnings.push("An indexed event page could not be matched to the active target and network. It is listed separately in Testnet history.".to_owned());
    }
    if ws.verification.is_none() && ws.diff_report.is_some() {
        ws.warnings.push(
            "Unsigned differential comparison loaded. Without a signed release packet, this report cannot authorize a contract upgrade."
                .to_owned(),
        );
    }
    if let Some(report) = &ws.verification
        && !report.is_verified
    {
        ws.warnings.push(
            "Offline Studio verification uses local artifacts only and does not query live Stellar RPC policy, expiry, or finality."
                .to_owned(),
        );
    }
    if let Some(SubmissionJournal::Malformed { .. }) = &ws.submission_journal {
        ws.warnings.push(
            "submission.txt is malformed or ambiguous; reconcile transaction status on-chain before retrying."
                .to_owned(),
        );
    }
}

fn build_release_history(ws: &mut LoadedWorkspace) {
    if ws.release_history.is_empty()
        && let Some(report) = &ws.verification
    {
        let receipt = ws.active_receipt();
        let tx_hash = receipt
            .map(|r| r.tx_hash.clone())
            .or_else(|| match &ws.submission_journal {
                Some(
                    SubmissionJournal::Pending { tx_hash } | SubmissionJournal::Failed { tx_hash },
                ) => Some(tx_hash.clone()),
                Some(SubmissionJournal::Malformed { .. }) | None => None,
            });
        ws.release_history.push(ReleaseHistoryEntry {
            label: ws
                .packet_dir
                .as_deref()
                .and_then(|p| Path::new(p).file_name())
                .map_or_else(
                    || "Current packet".to_owned(),
                    |s| s.to_string_lossy().into_owned(),
                ),
            release_seq: report.manifest.as_ref().map(|m| m.release_seq),
            target_version: report.manifest.as_ref().map(|m| m.target_version),
            policy_epoch: report.manifest.as_ref().map(|m| m.policy_epoch),
            status: ws.overall_status(),
            wasm_hash_hex: report
                .manifest
                .as_ref()
                .map(|m| hex::encode(m.new_wasm_hash)),
            tx_hash,
            ledger: receipt.map(|r| r.ledger),
        });
    } else if ws.release_history.is_empty()
        && let Some(receipt) = ws.active_receipt()
    {
        ws.release_history.push(ReleaseHistoryEntry {
            label: "Loaded receipt".to_owned(),
            release_seq: Some(receipt.release_seq),
            target_version: Some(receipt.target_version),
            policy_epoch: Some(receipt.policy_epoch),
            status: StudioStatus::ImportedReceipt,
            wasm_hash_hex: Some(hex::encode(receipt.new_wasm_hash)),
            tx_hash: Some(receipt.tx_hash.clone()),
            ledger: Some(receipt.ledger),
        });
    }

    // Deduplicate and append observed event-page transactions that are not already in history.
    let mut known_txs: BTreeSet<String> = ws
        .release_history
        .iter()
        .filter_map(|e| e.tx_hash.as_ref().map(|t| t.to_ascii_lowercase()))
        .collect();

    let mut indexed = Vec::new();
    for page in ws
        .event_pages
        .iter()
        .filter(|page| ws.event_page_in_scope(page))
    {
        for ev in &page.events {
            let normalized = ev.tx_hash.to_ascii_lowercase();
            if known_txs.insert(normalized) {
                indexed.push(ReleaseHistoryEntry {
                    label: format!("Event {}", ev.id),
                    release_seq: None,
                    target_version: None,
                    policy_epoch: None,
                    status: StudioStatus::IndexedEvent,
                    wasm_hash_hex: None,
                    tx_hash: Some(ev.tx_hash.clone()),
                    ledger: Some(ev.ledger),
                });
            }
        }
    }
    ws.release_history.extend(indexed);
}
