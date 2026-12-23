//! Bounded, dependency-free JSON parser and decoders for Studio evidence files.
//!
//! Parses `EventPage` JSONs (`index-events`), `MldsaResourceReport` JSONs (`mldsa_resources`),
//! and `PolicyPublic` / `ReceiptRecord` summaries without adding external crate dependencies.

use std::collections::BTreeMap;

/// Maximum nesting depth allowed when parsing JSON inputs.
const MAX_JSON_DEPTH: usize = 32;

/// Decoded JSON value produced by [`parse_json`].
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum JsonVal {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// JSON signed integer.
    Int(i64),
    /// JSON unsigned integer.
    Uint(u64),
    /// JSON floating-point number.
    Float(f64),
    /// JSON string.
    Str(String),
    /// JSON array.
    Arr(Vec<JsonVal>),
    /// JSON object with deterministic sorted keys.
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    pub(crate) fn as_obj(&self) -> Option<&BTreeMap<String, JsonVal>> {
        match self {
            Self::Obj(map) => Some(map),
            Self::Null
            | Self::Bool(_)
            | Self::Int(_)
            | Self::Uint(_)
            | Self::Float(_)
            | Self::Str(_)
            | Self::Arr(_) => None,
        }
    }

    pub(crate) fn as_arr(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Arr(items) => Some(items),
            Self::Null
            | Self::Bool(_)
            | Self::Int(_)
            | Self::Uint(_)
            | Self::Float(_)
            | Self::Str(_)
            | Self::Obj(_) => None,
        }
    }

    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            Self::Null
            | Self::Bool(_)
            | Self::Int(_)
            | Self::Uint(_)
            | Self::Float(_)
            | Self::Arr(_)
            | Self::Obj(_) => None,
        }
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        match *self {
            Self::Uint(n) => Some(n),
            Self::Int(n) => u64::try_from(n).ok(),
            Self::Null
            | Self::Bool(_)
            | Self::Float(_)
            | Self::Str(_)
            | Self::Arr(_)
            | Self::Obj(_) => None,
        }
    }

    pub(crate) fn as_u32(&self) -> Option<u32> {
        self.as_u64().and_then(|n| u32::try_from(n).ok())
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, String> {
        if depth > MAX_JSON_DEPTH {
            return Err("JSON nesting depth exceeds maximum".to_owned());
        }
        let Some(b) = self.peek() else {
            return Err("unexpected end of JSON input".to_owned());
        };
        match b {
            b'n' => self.parse_literal(b"null", JsonVal::Null),
            b't' => self.parse_literal(b"true", JsonVal::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonVal::Bool(false)),
            b'"' => self.parse_string().map(JsonVal::Str),
            b'[' => self.parse_array(depth + 1),
            b'{' => self.parse_object(depth + 1),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(format!("unexpected byte 0x{b:02x} at offset {}", self.pos)),
        }
    }

    fn parse_literal(&mut self, expected: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        let end = self.pos.saturating_add(expected.len());
        let Some(slice) = self.bytes.get(self.pos..end) else {
            return Err("unexpected end of JSON literal".to_owned());
        };
        if slice != expected {
            return Err(format!("invalid JSON literal at offset {}", self.pos));
        }
        self.pos = end;
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bytes.get(self.pos).copied() != Some(b'"') {
            return Err("expected opening quote".to_owned());
        }
        self.pos += 1;
        let mut out = String::new();
        loop {
            let Some(&b) = self.bytes.get(self.pos) else {
                return Err("unterminated JSON string".to_owned());
            };
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(&esc) = self.bytes.get(self.pos) else {
                        return Err("unterminated JSON escape".to_owned());
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            let ch = decode_unicode_escape(code, self)?;
                            out.push(ch);
                        }
                        _ => return Err(format!("invalid JSON escape \\0x{esc:02x}")),
                    }
                }
                0x00..=0x1f => return Err("unescaped control character in JSON string".to_owned()),
                _ if b < 0x80 => out.push(char::from(b)),
                _ => {
                    // Rewind one byte and decode full UTF-8 scalar.
                    self.pos -= 1;
                    let rest = std::str::from_utf8(&self.bytes[self.pos..])
                        .map_err(|_| "invalid UTF-8 in JSON string".to_owned())?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| "unexpected end of UTF-8 string".to_owned())?;
                    self.pos += ch.len_utf8();
                    out.push(ch);
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let end = self.pos.saturating_add(4);
        let Some(slice) = self.bytes.get(self.pos..end) else {
            return Err("truncated \\u escape".to_owned());
        };
        let s = std::str::from_utf8(slice).map_err(|_| "invalid UTF-8 in \\u escape".to_owned())?;
        let val = u16::from_str_radix(s, 16)
            .map_err(|_| "invalid hex digits in \\u escape".to_owned())?;
        self.pos = end;
        Ok(val)
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err(format!("expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            if self.peek() != Some(b'"') {
                return Err(format!("expected object key string at offset {}", self.pos));
            }
            let key = self.parse_string()?;
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' after key at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => return Err(format!("expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.bytes.get(self.pos).copied() == Some(b'-') {
            self.pos += 1;
        }
        let digit_start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == digit_start {
            return Err(format!("invalid JSON number at offset {start}"));
        }
        let mut is_float = false;
        if self.bytes.get(self.pos).copied() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while let Some(&b) = self.bytes.get(self.pos) {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == frac_start {
                return Err(format!("invalid fractional JSON number at offset {start}"));
            }
        }
        if matches!(self.bytes.get(self.pos).copied(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.bytes.get(self.pos).copied(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while let Some(&b) = self.bytes.get(self.pos) {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == exp_start {
                return Err(format!("invalid exponent in JSON number at offset {start}"));
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid UTF-8 in number".to_owned())?;
        if is_float {
            let f = raw
                .parse::<f64>()
                .map_err(|err| format!("invalid float '{raw}': {err}"))?;
            Ok(JsonVal::Float(f))
        } else if raw.starts_with('-') {
            let n = raw
                .parse::<i64>()
                .map_err(|err| format!("invalid signed int '{raw}': {err}"))?;
            Ok(JsonVal::Int(n))
        } else {
            let n = raw
                .parse::<u64>()
                .map_err(|err| format!("invalid unsigned int '{raw}': {err}"))?;
            Ok(JsonVal::Uint(n))
        }
    }
}

fn decode_unicode_escape(code: u16, parser: &mut Parser<'_>) -> Result<char, String> {
    if (0xD800..=0xDBFF).contains(&code) {
        let is_u_escape =
            parser.bytes.get(parser.pos..parser.pos.saturating_add(2)) == Some(b"\\u");
        if !is_u_escape {
            return Err("unpaired high surrogate in JSON string".to_owned());
        }
        parser.pos += 2;
        let low = parser.parse_hex4()?;
        if !(0xDC00..=0xDFFF).contains(&low) {
            return Err("invalid low surrogate in JSON string".to_owned());
        }
        let hi_part = u32::from(code - 0xD800) << 10;
        let lo_part = u32::from(low - 0xDC00);
        let cp = 0x10000 + hi_part + lo_part;
        char::from_u32(cp).ok_or_else(|| "invalid Unicode scalar from surrogate pair".to_owned())
    } else if (0xDC00..=0xDFFF).contains(&code) {
        Err("unexpected low surrogate in JSON string".to_owned())
    } else {
        char::from_u32(u32::from(code)).ok_or_else(|| "invalid Unicode scalar".to_owned())
    }
}

/// Parses a complete UTF-8 JSON document into a [`JsonVal`].
///
/// # Errors
///
/// Returns an error description if the bytes are malformed JSON, exceed [`MAX_JSON_DEPTH`],
/// or contain trailing non-whitespace tokens.
pub(crate) fn parse_json(bytes: &[u8]) -> Result<JsonVal, String> {
    let mut parser = Parser::new(bytes);
    let val = parser.parse_value(0)?;
    if parser.peek().is_some() {
        return Err("trailing characters after JSON value".to_owned());
    }
    Ok(val)
}

/// A single finalized contract event decoded from a `chivyxgurad-cli index-events` page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IndexedEventData {
    /// Unique Stellar RPC event identifier.
    pub(crate) id: String,
    /// Confirmed ledger sequence containing the event.
    pub(crate) ledger: u32,
    /// Emitting contract ID (`C...`).
    pub(crate) contract_id: String,
    /// Finalized transaction hash (64 hex chars).
    pub(crate) tx_hash: String,
    /// Base64-encoded XDR `ScVal` topic items.
    pub(crate) topic: Vec<String>,
    /// Base64-encoded XDR `ScVal` payload.
    pub(crate) value: String,
}

/// A bounded page of indexed contract events produced by `chivyxgurad-cli index-events`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EventPageData {
    /// Network label (`Testnet`, `Standalone`, `Futurenet`).
    pub(crate) network: String,
    /// Soroban RPC endpoint URL.
    pub(crate) rpc_url: String,
    /// Indexed contract StrKey.
    pub(crate) contract_id: String,
    /// Oldest retained ledger reported by the RPC.
    pub(crate) oldest_ledger: u32,
    /// Latest ledger reported by the RPC.
    pub(crate) latest_ledger: u32,
    /// Continuation cursor for subsequent pages.
    pub(crate) cursor: String,
    /// Ordered finalized events in this page.
    pub(crate) events: Vec<IndexedEventData>,
}

impl EventPageData {
    /// Parses an `EventPage` JSON document produced by `chivyxgurad-cli index-events`.
    ///
    /// # Errors
    ///
    /// Returns an error if the JSON is malformed or missing required `EventPage` fields.
    pub(crate) fn from_json_bytes(bytes: &[u8]) -> Result<Self, String> {
        let root = parse_json(bytes)?;
        let obj = root
            .as_obj()
            .ok_or_else(|| "EventPage must be a JSON object".to_owned())?;
        let network = req_str(obj, "network")?;
        if !matches!(network.as_str(), "Testnet" | "Standalone" | "Futurenet") {
            return Err(format!("unsupported EventPage network '{network}'"));
        }
        let rpc_url = req_str(obj, "rpc_url")?;
        let contract_id = req_str(obj, "contract_id")?;
        let oldest_ledger = req_u32(obj, "oldest_ledger")?;
        let latest_ledger = req_u32(obj, "latest_ledger")?;
        let cursor = req_str(obj, "cursor")?;
        let events_arr = obj
            .get("events")
            .and_then(JsonVal::as_arr)
            .ok_or_else(|| "missing 'events' array".to_owned())?;
        let mut events = Vec::with_capacity(events_arr.len());
        for entry in events_arr {
            let e_obj = entry
                .as_obj()
                .ok_or_else(|| "event entry must be an object".to_owned())?;
            let id = req_str(e_obj, "id")?;
            let ledger = req_u32(e_obj, "ledger")?;
            let e_contract_id = req_str(e_obj, "contractId")?;
            let tx_hash = req_str(e_obj, "txHash")?;
            let topic_arr = e_obj
                .get("topic")
                .and_then(JsonVal::as_arr)
                .ok_or_else(|| "missing 'topic' array".to_owned())?;
            let mut topic = Vec::with_capacity(topic_arr.len());
            for t in topic_arr {
                let s = t
                    .as_str()
                    .ok_or_else(|| "event topic item must be string".to_owned())?;
                topic.push(s.to_owned());
            }
            let value = req_str(e_obj, "value")?;
            events.push(IndexedEventData {
                id,
                ledger,
                contract_id: e_contract_id,
                tx_hash,
                topic,
                value,
            });
        }
        Ok(Self {
            network,
            rpc_url,
            contract_id,
            oldest_ledger,
            latest_ledger,
            cursor,
            events,
        })
    }
}

/// Measured Soroban host metering record for one native ML-DSA algorithm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MldsaMeasurement {
    /// Algorithm label (`ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`).
    pub(crate) algorithm: String,
    /// Soroban protocol version observed on the test host.
    pub(crate) protocol: u32,
    /// Encoded public key byte size.
    pub(crate) public_key_bytes: u64,
    /// Encoded signature byte size.
    pub(crate) signature_bytes: u64,
    /// Metered CPU instructions for one native verification call.
    pub(crate) cpu_instructions: u64,
    /// Metered memory bytes for one native verification call.
    pub(crate) memory_bytes: u64,
}

/// Local Soroban host resource report generated by `mldsa_resources` example.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MldsaResourceReport {
    /// Measurement scope note.
    pub(crate) scope: String,
    /// Soroban SDK version string.
    pub(crate) sdk: String,
    /// Message length in bytes.
    pub(crate) message_bytes: u64,
    /// Context length in bytes.
    pub(crate) context_bytes: u64,
    /// Host CPU architecture.
    pub(crate) architecture: String,
    /// Host OS.
    pub(crate) os: String,
    /// Explicitly excluded cost categories.
    pub(crate) excludes: Vec<String>,
    /// Per-algorithm native verification measurements.
    pub(crate) measurements: Vec<MldsaMeasurement>,
}

impl MldsaResourceReport {
    /// Parses a resource comparison JSON emitted by `cargo run -p chivyxgurad-runner --example mldsa_resources`.
    ///
    /// # Errors
    ///
    /// Returns an error if the JSON is malformed or missing required fields.
    pub(crate) fn from_json_bytes(bytes: &[u8]) -> Result<Self, String> {
        let root = parse_json(bytes)?;
        let obj = root
            .as_obj()
            .ok_or_else(|| "resource report must be a JSON object".to_owned())?;
        let scope = req_str(obj, "scope")?;
        let sdk = req_str(obj, "sdk")?;
        let message_bytes = req_u64(obj, "message_bytes")?;
        let context_bytes = req_u64(obj, "context_bytes")?;
        let architecture = req_str(obj, "architecture")?;
        let os = req_str(obj, "os")?;
        let excludes_arr = obj
            .get("excludes")
            .and_then(JsonVal::as_arr)
            .ok_or_else(|| "missing 'excludes' array".to_owned())?;
        let mut excludes = Vec::with_capacity(excludes_arr.len());
        for item in excludes_arr {
            let s = item
                .as_str()
                .ok_or_else(|| "excludes entry must be string".to_owned())?;
            excludes.push(s.to_owned());
        }
        let meas_arr = obj
            .get("measurements")
            .and_then(JsonVal::as_arr)
            .ok_or_else(|| "missing 'measurements' array".to_owned())?;
        if meas_arr.is_empty() {
            return Err("measurements array must not be empty".to_owned());
        }
        let mut measurements = Vec::with_capacity(meas_arr.len());
        for item in meas_arr {
            let m = item
                .as_obj()
                .ok_or_else(|| "measurement entry must be object".to_owned())?;
            measurements.push(MldsaMeasurement {
                algorithm: req_str(m, "algorithm")?,
                protocol: req_u32(m, "protocol")?,
                public_key_bytes: req_u64(m, "public_key_bytes")?,
                signature_bytes: req_u64(m, "signature_bytes")?,
                cpu_instructions: req_u64(m, "cpu_instructions")?,
                memory_bytes: req_u64(m, "memory_bytes")?,
            });
        }
        Ok(Self {
            scope,
            sdk,
            message_bytes,
            context_bytes,
            architecture,
            os,
            excludes,
            measurements,
        })
    }
}

fn req_str(obj: &BTreeMap<String, JsonVal>, key: &str) -> Result<String, String> {
    obj.get(key)
        .and_then(JsonVal::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("missing or non-string field '{key}'"))
}

fn req_u64(obj: &BTreeMap<String, JsonVal>, key: &str) -> Result<u64, String> {
    obj.get(key)
        .and_then(JsonVal::as_u64)
        .ok_or_else(|| format!("missing or non-u64 field '{key}'"))
}

fn req_u32(obj: &BTreeMap<String, JsonVal>, key: &str) -> Result<u32, String> {
    obj.get(key)
        .and_then(JsonVal::as_u32)
        .ok_or_else(|| format!("missing or non-u32 field '{key}'"))
}
