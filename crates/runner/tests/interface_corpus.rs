//! Regression corpus for metadata interpreted by the read-only WASM inspector.

use chivyxgurad_runner::{RunnerError, inspect_wasm};

fn wasm_with_env_sections(sections: &[serde_json::Value]) -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    let name = b"contractenvmetav0";
    for payload in sections {
        let payload: Vec<u8> = serde_json::from_value(payload.clone()).expect("XDR bytes");
        let len = u8::try_from(1 + name.len() + payload.len()).expect("compact section length");
        assert!(len < 128, "fixture must fit one-byte unsigned LEB128");
        wasm.extend_from_slice(&[0, len, u8::try_from(name.len()).expect("short name")]);
        wasm.extend_from_slice(name);
        wasm.extend_from_slice(&payload);
    }
    wasm
}

#[test]
fn interface_metadata_matches_checked_in_corpus() {
    let cases: Vec<serde_json::Value> = serde_json::from_str(include_str!(
        "../../../fixtures/regression/interface-metadata.json"
    ))
    .expect("valid metadata corpus");
    for case in cases {
        let name = case["name"].as_str().expect("case name");
        let wasm = wasm_with_env_sections(case["sections"].as_array().expect("custom sections"));
        let result = inspect_wasm(&wasm);
        if let Some(expected) = case.get("error").and_then(serde_json::Value::as_str) {
            assert!(
                matches!(result, Err(RunnerError::InvalidWasm { ref detail, .. }) if detail.contains(expected)),
                "{name}: expected {expected}, got {result:?}"
            );
        } else {
            let expected: [Option<u32>; 2] =
                serde_json::from_value(case["expected"].clone()).expect("protocol and pre-release");
            let summary = result.unwrap_or_else(|error| panic!("{name}: {error}"));
            assert_eq!(
                [summary.protocol_version, summary.pre_release],
                expected,
                "{name}"
            );
        }
    }
}
