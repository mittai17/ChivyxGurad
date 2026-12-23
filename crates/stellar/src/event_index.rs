//! Bounded, resumable batches of finalized events from one RPC and contract.

use serde::{Deserialize, Serialize};

use crate::StellarNetwork;

/// Where to start reading a page of contract events.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum EventStart<'a> {
    /// Inclusive ledger for the first page.
    Ledger(u32),
    /// Opaque token from the previous page.
    Cursor(&'a str),
}

/// A single event whose transaction was confirmed successful by the configured RPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IndexedEvent {
    /// Unique Stellar RPC event identifier; use as the deduplication key within a network.
    pub id: String,
    /// Ledger containing the event and its successful transaction.
    pub ledger: u32,
    /// Contract emitting the event.
    pub contract_id: String,
    /// Finalized transaction hash.
    pub tx_hash: String,
    /// Event topics as base64 XDR `ScVal` values.
    pub topic: Vec<String>,
    /// Event value as a base64 XDR `ScVal`.
    pub value: String,
}

/// An event batch and its continuation point. This is RPC observation, not release verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventPage {
    /// RPC network selection.
    pub network: StellarNetwork,
    /// RPC server that supplied the cursor.
    pub rpc_url: String,
    /// Exactly one indexed contract.
    pub contract_id: String,
    /// Oldest retained ledger reported by the RPC.
    pub oldest_ledger: u32,
    /// Latest ingested ledger reported by the RPC.
    pub latest_ledger: u32,
    /// Token to resume from after this entire page has been stored.
    pub cursor: String,
    /// Ordered, deduplicated events finalized successfully in this page.
    pub events: Vec<IndexedEvent>,
}
