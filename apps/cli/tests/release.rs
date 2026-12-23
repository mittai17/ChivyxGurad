//! Local integration test: script only read-only transport; exercise compiled WASMs and real signatures.

#![cfg(unix)]

use chivyxgurad_crypto::sha256;
use serde_json::{Value, json};
use std::{env, fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

fn build(dir: &Path, features: &[&str]) {
    let output = Command::new("stellar")
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .args([
            "contract",
            "build",
            "--locked",
            "--package",
            "chivyxgurad-demo-target",
            "--out-dir",
        ])
        .arg(dir)
        .args(features)
        .output()
        .expect("build test contract");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn write_transport(dir: &Path) {
    let script = dir.join("stellar");
    fs::write(
        &script,
        r#"#!/bin/sh
set -eu
case "$1 $2" in
  "contract info") echo "$BASELINE_HASH";;
  "contract invoke") test "$8" = no && cat policy.json;;
  "ledger latest") echo '{"sequence":120}';;
  "contract fetch")
    if test "$4" = "$BASELINE_HASH"; then cp chivyxgurad_demo_target.wasm "$6";
    elif test "$4" = "$CANDIDATE_HASH"; then cp candidate/chivyxgurad_demo_target.wasm "$6";
    else exit 1; fi;;
  *) exit 1;;
esac
"#,
    )
    .expect("transport");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).expect("executable");
}

fn policy_json(id: &str, ed: &Value, pq: &Value, hash: &str) -> Value {
    json!({
        "gate_contract_id":id,"target_contract_id":id,
        "classical_pubkey":ed["public_key"],"classical_key_id":ed["key_id"],"classical_role":1,
        "pq_pubkey":pq["public_key"],"pq_key_id":pq["key_id"],"pq_role":2,
        "policy_epoch":4,"last_release_seq":6,"current_wasm_hash":hash,"current_version":1,"frozen":false
    })
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end CLI integration test with scripted read-only transport"
)]
fn prepare_replay_sign_and_verify_with_read_only_transport() {
    let tmp = tempfile::tempdir().expect("private test directory");
    let dir = tmp.path();
    build(&dir.join("candidate"), &["--features", "corrected-v2"]);
    build(dir, &[]);
    let baseline = fs::read(dir.join("chivyxgurad_demo_target.wasm")).expect("baseline");
    let candidate =
        fs::read(dir.join("candidate/chivyxgurad_demo_target.wasm")).expect("candidate wasm");
    let hash = hex::encode(sha256(&baseline).0);
    let candidate_hash = hex::encode(sha256(&candidate).0);
    let build_info = json!({
        "schema_version":1,"git_commit":"local-test-fixture","rustc_version":"local-test-fixture",
        "stellar_cli_version":null,"cargo_lock_digest":"00".repeat(32),
        "artifact_sha256":candidate_hash,"target_triple":"wasm32v1-none","profile":"release"
    });
    fs::write(
        dir.join("candidate-build-info.json"),
        build_info.to_string(),
    )
    .expect("test build metadata");
    let target = stellar_strkey::Contract(sha256(b"local test scope").0);
    let id = format!("{target}");
    write_transport(dir);
    let run = |args: &[&str], code: i32| {
        let output = Command::new(env!("CARGO_BIN_EXE_chivyxgurad"))
            .current_dir(dir)
            .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
            .env("BASELINE_HASH", &hash)
            .env("CANDIDATE_HASH", &candidate_hash)
            .arg("--json")
            .args(args)
            .output()
            .expect("run CLI");
        assert_eq!(output.status.code(), Some(code), "{args:?}: {output:?}");
        serde_json::from_slice::<Value>(&output.stdout).expect("JSON")
    };
    let generate = |alg: &str| {
        run(
            &["keys", "generate", "--out", "keys", "--algorithm", alg],
            0,
        )
    };
    let ed = generate("ed25519");
    let pq = generate("ml-dsa-65");
    let policy = policy_json(&hex::encode(target.0), &ed, &pq, &hash);
    fs::write(dir.join("policy.json"), policy.to_string()).expect("local policy");
    let scoped = |args: &[&str], code| {
        run(
            &[
                args,
                &[
                    "--target",
                    &id,
                    "--network",
                    "testnet",
                    "--source",
                    "local-test",
                ],
            ]
            .concat(),
            code,
        )
    };
    let prepare = |expiry: &str, code| {
        scoped(
            &[
                "release",
                "prepare",
                "--candidate",
                "candidate/chivyxgurad_demo_target.wasm",
                "--build-info",
                "candidate-build-info.json",
                "--expires-at-ledger",
                expiry,
            ],
            code,
        )
    };
    prepare("119", 2);
    assert!(
        !dir.join("release-packet").exists(),
        "expired proposal left evidence"
    );
    let draft = prepare("150", 0);
    let bound_metadata =
        fs::read(dir.join("release-packet/build-info.json")).expect("bound metadata");
    assert_eq!(
        chivyxgurad_evidence::ReleasePacket::read_from_dir(dir.join("release-packet"))
            .expect("read draft")
            .manifest
            .build_commitment,
        sha256(&bound_metadata)
    );
    let digest = draft["manifest_sha256"].as_str().expect("digest");
    let sign = |key: &str, code| {
        scoped(
            &[
                "release",
                "sign",
                "--packet",
                "release-packet",
                "--key",
                key,
                "--manifest-sha256",
                digest,
            ],
            code,
        )
    };
    assert_eq!(sign("keys/classical.key", 0)["status"], "AwaitingApprovals");
    assert_eq!(sign("keys/pq.key", 0)["status"], "Ready");
    let verify = |code| run(&["verify", "--packet", "release-packet"], code);
    let report = verify(0);
    assert_eq!(report["is_verified"], false);
    assert_eq!(report["manifest"]["release_seq"], 7);
    let inventory = run(&["inventory", "--packet", "release-packet"], 0);
    assert_eq!(inventory["entries"][0]["readiness"], "verified");
    assert_eq!(inventory["entries"][1]["readiness"], "verified");
    assert_eq!(inventory["ledger_verified"], false);
    for out in ["export-a.json", "export-b.json"] {
        let result = run(
            &[
                "release",
                "export",
                "--packet",
                "release-packet",
                "--out",
                out,
            ],
            0,
        );
        assert_eq!(result["ledger_verified"], false);
    }
    assert_eq!(
        fs::read(dir.join("export-a.json")).expect("first export"),
        fs::read(dir.join("export-b.json")).expect("second export")
    );
    run(
        &[
            "release",
            "import",
            "--file",
            "export-a.json",
            "--out",
            "imported",
        ],
        0,
    );
    assert_eq!(
        run(&["verify", "--packet", "imported"], 0)["status"],
        "Ready"
    );
    run(
        &[
            "release",
            "export",
            "--packet",
            "imported",
            "--out",
            "export-roundtrip.json",
        ],
        0,
    );
    assert_eq!(
        fs::read(dir.join("export-a.json")).expect("original export"),
        fs::read(dir.join("export-roundtrip.json")).expect("round-trip export")
    );
    let mut envelope: Value =
        serde_json::from_slice(&fs::read(dir.join("export-a.json")).expect("read portable packet"))
            .expect("parse portable packet");
    envelope["files"]["../outside"] = json!("00");
    fs::write(
        dir.join("unexpected.json"),
        serde_json::to_vec(&envelope).expect("encode"),
    )
    .expect("write tampered portable packet");
    run(
        &[
            "release",
            "import",
            "--file",
            "unexpected.json",
            "--out",
            "rejected",
        ],
        2,
    );
    assert!(
        !dir.join("rejected").exists(),
        "invalid export created output"
    );
    let journal = dir.join("release-packet/submission.txt");
    let export_attempt = || {
        run(
            &[
                "release",
                "export",
                "--packet",
                "release-packet",
                "--out",
                "unresolved.json",
            ],
            2,
        );
        assert!(
            !dir.join("unresolved.json").exists(),
            "unresolved submission was exported"
        );
    };
    fs::write(&journal, "ab".repeat(32)).expect("pending journal");
    assert_eq!(verify(5)["status"], "Submitted");
    export_attempt();
    fs::write(&journal, format!("{}\nFAILED\n", "ab".repeat(32))).expect("failure journal");
    assert_eq!(verify(3)["status"], "Rejected");
    export_attempt();
    fs::remove_file(journal).expect("remove journal");
    let installed = scoped(&["release", "upload", "--packet", "release-packet"], 0);
    assert_eq!(installed["status"], "Installed");
    assert_eq!(installed["already_installed"], true);
    assert_eq!(installed["sha256"], candidate_hash);
    let interface = run(
        &[
            "interface",
            "--from",
            "chivyxgurad_demo_target.wasm",
            "--to",
            "candidate/chivyxgurad_demo_target.wasm",
            "--out",
            "interface-report.json",
        ],
        0,
    );
    assert_eq!(interface["compatibility"], "COMPATIBLE");
    assert_eq!(interface["removed_exports"], json!([]));
    let parsed = chivyxgurad_evidence::InterfaceReport::from_json_bytes(
        &fs::read(dir.join("interface-report.json")).expect("read interface report"),
    )
    .expect("parse interface report");
    assert_eq!(
        parsed.compatibility,
        chivyxgurad_evidence::InterfaceCompatibility::Compatible
    );
    assert_eq!(
        run(
            &[
                "interface",
                "--from",
                "chivyxgurad_demo_target.wasm",
                "--to",
                "candidate/chivyxgurad_demo_target.wasm",
                "--out",
                "interface-report.json",
            ],
            2,
        )["error"],
        json!("choose a new interface report path")
    );
    fs::write(dir.join("release-packet/candidate.wasm"), b"changed").expect("tamper");
    assert_eq!(verify(3)["status"], "Rejected");
}
