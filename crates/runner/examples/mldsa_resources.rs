//! Compare local Soroban host metering for successful native ML-DSA verification.

use std::io::{self, Write};

use chivyxgurad_protocol::RELEASE_MANIFEST_V1_LEN;
use ml_dsa::{Keypair as _, MlDsa44, MlDsa65, MlDsa87, SigningKey, signature::Signer as _};
use serde_json::json;
use soroban_sdk::{
    Bytes, BytesN, Env,
    testutils::{EnvTestConfig, Ledger as _},
};

macro_rules! measure {
    ($param:ty, $verify:ident, $pk:literal, $sig:literal, $algorithm:literal) => {{
        let env = Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        });
        // Public deterministic fixture seed, not a deployable signing key.
        let key = SigningKey::<$param>::from_seed(&[0x65; 32].into());
        let message_bytes = [0x21; RELEASE_MANIFEST_V1_LEN];
        let public: [u8; $pk] = key.verifying_key().encode().into();
        let signature: [u8; $sig] = key.sign(&message_bytes).encode().into();
        let public_key = BytesN::from_array(&env, &public);
        let signature = BytesN::from_array(&env, &signature);
        let message = Bytes::from_slice(&env, &message_bytes);
        let context = Bytes::new(&env);
        let crypto = env.crypto();
        let mut budget = env.cost_estimate().budget();
        // Exclude fixture signing, allocation of call inputs, and Env setup from the measurement.
        budget.reset_default();
        crypto.$verify(&public_key, &message, &signature, &context);
        let cpu = budget.cpu_instruction_cost();
        let memory = budget.memory_bytes_cost();
        assert!(cpu > 0 && memory > 0, "missing host budget measurement");
        json!({
            "algorithm": $algorithm,
            "protocol": env.ledger().get().protocol_version,
            "public_key_bytes": $pk,
            "signature_bytes": $sig,
            "cpu_instructions": cpu,
            "memory_bytes": memory,
        })
    }};
}

fn main() -> io::Result<()> {
    let report = json!({
        "scope": "local Soroban SDK test host, default budget; one successful native verification per set",
        "sdk": "30.1.0",
        "message_bytes": RELEASE_MANIFEST_V1_LEN,
        "context_bytes": 0,
        "architecture": std::env::consts::ARCH,
        "os": std::env::consts::OS,
        "excludes": ["WASM execution", "transaction fees", "network limits", "key generation and signing"],
        "measurements": [
            measure!(MlDsa44, ml_dsa_44_verify, 1312, 2420, "ML-DSA-44"),
            measure!(MlDsa65, ml_dsa_65_verify, 1952, 3309, "ML-DSA-65"),
            measure!(MlDsa87, ml_dsa_87_verify, 2592, 4627, "ML-DSA-87"),
        ]
    });
    writeln!(io::stdout().lock(), "{report}")
}
