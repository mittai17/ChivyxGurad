//! Target network definitions, RPC endpoint configuration, and safe identity types.

use core::fmt;
use core::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::StellarError;

const MAINNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";
const TESTNET_RPC_URL: &str = "https://soroban-testnet.stellar.org/";
const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
const STANDALONE_RPC_URL: &str = "http://localhost:8000/rpc";
const STANDALONE_PASSPHRASE: &str = "Standalone Network ; February 2017";
const FUTURENET_RPC_URL: &str = "https://rpc-futurenet.stellar.org/";
const FUTURENET_PASSPHRASE: &str = "Test SDF Future Network ; October 2022";

/// Supported Stellar target networks (no silent fallback to Mainnet).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum StellarNetwork {
    /// Stellar public Testnet (`Test SDF Network ; September 2015`).
    Testnet,
    /// Local standalone development network (`Standalone Network ; February 2017`).
    Standalone,
    /// Stellar Futurenet (`Test SDF Future Network ; October 2022`).
    Futurenet,
}

impl StellarNetwork {
    /// Returns the default Soroban RPC URL for this network.
    pub const fn default_rpc_url(self) -> &'static str {
        match self {
            Self::Testnet => TESTNET_RPC_URL,
            Self::Standalone => STANDALONE_RPC_URL,
            Self::Futurenet => FUTURENET_RPC_URL,
        }
    }

    /// Returns the exact Stellar network passphrase for this network.
    pub const fn network_passphrase(self) -> &'static str {
        match self {
            Self::Testnet => TESTNET_PASSPHRASE,
            Self::Standalone => STANDALONE_PASSPHRASE,
            Self::Futurenet => FUTURENET_PASSPHRASE,
        }
    }

    /// Returns the `stellar` CLI network config name (`testnet`, `local`, or `futurenet`).
    pub const fn cli_network_name(self) -> &'static str {
        match self {
            Self::Testnet => "testnet",
            Self::Standalone => "local",
            Self::Futurenet => "futurenet",
        }
    }
}

impl fmt::Display for StellarNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Testnet => "testnet",
            Self::Standalone => "standalone",
            Self::Futurenet => "futurenet",
        })
    }
}

impl FromStr for StellarNetwork {
    type Err = StellarError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let normalized = raw.trim().to_ascii_lowercase();
        match normalized.as_str() {
            "testnet" => Ok(Self::Testnet),
            "standalone" | "local" => Ok(Self::Standalone),
            "futurenet" => Ok(Self::Futurenet),
            _ => Err(StellarError::UnsupportedNetwork(raw.trim().to_owned())),
        }
    }
}

/// Explicit RPC endpoint and passphrase bound to a supported [`StellarNetwork`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Selected non-mainnet target network.
    pub network: StellarNetwork,
    /// Explicit Soroban RPC endpoint URL.
    pub rpc_url: String,
    /// Explicit Stellar network passphrase matching `network`.
    pub network_passphrase: String,
}

impl NetworkConfig {
    /// Constructs a [`NetworkConfig`] using the default RPC URL and passphrase for `network`.
    pub fn new(network: StellarNetwork) -> Self {
        Self {
            network,
            rpc_url: network.default_rpc_url().to_owned(),
            network_passphrase: network.network_passphrase().to_owned(),
        }
    }

    /// Constructs a [`NetworkConfig`] with a custom RPC URL bound to `network`.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError::InvalidNetworkConfig`] if `rpc_url` is empty, lacks an
    /// `http://` or `https://` scheme, contains whitespace, or appears to target Mainnet.
    pub fn with_rpc_url(
        network: StellarNetwork,
        rpc_url: impl AsRef<str>,
    ) -> Result<Self, StellarError> {
        let url = rpc_url.as_ref().trim();
        if url.is_empty() || url.chars().any(char::is_whitespace) {
            return Err(StellarError::InvalidNetworkConfig(
                "rpc_url must be a non-empty URL without whitespace".to_owned(),
            ));
        }
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(StellarError::InvalidNetworkConfig(
                "rpc_url must begin with http:// or https://".to_owned(),
            ));
        }
        let lower = url.to_ascii_lowercase();
        if lower.contains("mainnet") || lower.contains("pubnet") {
            return Err(StellarError::UnsupportedNetwork(
                "mainnet RPC endpoints are not permitted".to_owned(),
            ));
        }
        let passphrase = network.network_passphrase();
        if passphrase == MAINNET_PASSPHRASE {
            return Err(StellarError::UnsupportedNetwork("mainnet".to_owned()));
        }
        Ok(Self {
            network,
            rpc_url: url.to_owned(),
            network_passphrase: passphrase.to_owned(),
        })
    }

    /// Validates that the stored passphrase matches `network` and is never Mainnet.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError::InvalidNetworkConfig`] or [`StellarError::UnsupportedNetwork`]
    /// if the configuration violates non-mainnet or passphrase binding invariants.
    pub fn validate(&self) -> Result<(), StellarError> {
        if self.network_passphrase == MAINNET_PASSPHRASE {
            return Err(StellarError::UnsupportedNetwork("mainnet".to_owned()));
        }
        if self.network_passphrase != self.network.network_passphrase() {
            return Err(StellarError::InvalidNetworkConfig(format!(
                "network passphrase does not match {}",
                self.network
            )));
        }
        let url = self.rpc_url.trim();
        if url.is_empty()
            || url.chars().any(char::is_whitespace)
            || (!url.starts_with("http://") && !url.starts_with("https://"))
        {
            return Err(StellarError::InvalidNetworkConfig(
                "invalid rpc_url".to_owned(),
            ));
        }
        Ok(())
    }
}

/// Validated `stellar` CLI source-account identity or public address.
///
/// Rejects Stellar secret seeds (`S...`), mnemonic seed phrases, whitespace,
/// and flag-like strings so private key material is never accepted, stored, or logged.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SourceAccount(String);

impl SourceAccount {
    /// Validates and constructs a [`SourceAccount`] from a CLI identity alias or `G...` address.
    ///
    /// # Errors
    ///
    /// Returns [`StellarError::RejectedSecretInput`] if the input looks like a Stellar secret
    /// seed (`S...`) or mnemonic seed phrase, or [`StellarError::InvalidSourceAccount`] if it is
    /// empty, starts with `-`, or contains invalid characters.
    pub fn try_new(identity: impl AsRef<str>) -> Result<Self, StellarError> {
        let trimmed = identity.as_ref().trim();
        if trimmed.is_empty() {
            return Err(StellarError::InvalidSourceAccount(
                "source account identity must not be empty".to_owned(),
            ));
        }
        if trimmed.starts_with('-') {
            return Err(StellarError::InvalidSourceAccount(
                "source account identity must not start with '-'".to_owned(),
            ));
        }
        if trimmed.chars().any(char::is_control) {
            return Err(StellarError::InvalidSourceAccount(
                "source account identity contains control characters".to_owned(),
            ));
        }
        if trimmed.chars().any(char::is_whitespace) {
            return Err(StellarError::RejectedSecretInput);
        }
        if is_stellar_secret_seed(trimmed) {
            return Err(StellarError::RejectedSecretInput);
        }
        Ok(Self(trimmed.to_owned()))
    }

    /// Returns the validated identity string for `--source-account`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SourceAccount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for SourceAccount {
    type Err = StellarError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::try_new(s)
    }
}

impl TryFrom<&str> for SourceAccount {
    type Error = StellarError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::try_new(value)
    }
}

/// Validates a contract identifier (`C...` StrKey or CLI alias) against empty/flag/secret inputs.
pub(crate) fn validate_contract_id(raw: &str) -> Result<&str, StellarError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(StellarError::InvalidInput(
            "contract ID must not be empty".to_owned(),
        ));
    }
    if trimmed.starts_with('-') {
        return Err(StellarError::InvalidInput(
            "contract ID must not start with '-'".to_owned(),
        ));
    }
    if trimmed
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(StellarError::InvalidInput(
            "contract ID must not contain whitespace or control characters".to_owned(),
        ));
    }
    if is_stellar_secret_seed(trimmed) {
        return Err(StellarError::RejectedSecretInput);
    }
    Ok(trimmed)
}

/// Validates and normalizes a 32-byte (64-char) transaction hash to lowercase hex.
pub(crate) fn normalize_tx_hash(raw: &str) -> Result<String, StellarError> {
    let trimmed = raw.trim();
    if trimmed.starts_with('-') {
        return Err(StellarError::InvalidInput(
            "transaction hash must not start with '-'".to_owned(),
        ));
    }
    let decoded = hex::decode(trimmed).map_err(|source| StellarError::Hex {
        context: "tx_hash".to_owned(),
        source,
    })?;
    if decoded.len() != 32 {
        return Err(StellarError::InvalidInput(format!(
            "transaction hash must be 32 bytes (64 hex chars), got {} bytes",
            decoded.len()
        )));
    }
    Ok(hex::encode(decoded))
}

/// Checks if a string matches Stellar StrKey `C...` contract ID format (56 base32 chars).
pub(crate) fn is_contract_strkey(value: &str) -> bool {
    value.len() == 56 && value.starts_with('C') && is_upper_base32(value)
}

fn is_stellar_secret_seed(value: &str) -> bool {
    value.len() == 56 && value.starts_with('S') && is_upper_base32(value)
}

fn is_upper_base32(value: &str) -> bool {
    value
        .bytes()
        .all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'))
}
