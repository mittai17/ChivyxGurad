//! Deterministic static WASM and Soroban contract spec/metadata inspection via `wasmparser`.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::Path;

use chivyxgurad_crypto::sha256;
use chivyxgurad_evidence::MAX_WASM_BYTES;
use chivyxgurad_evidence::packet::read_bounded_file;
use chivyxgurad_protocol::Digest32;
use soroban_sdk::xdr::{
    Limited, Limits, ReadXdr, ScEnvMetaEntry, ScMetaEntry, ScSpecEntry, ScSpecTypeDef,
};
use wasmparser::{ExternalKind, Parser, Payload, Validator};

use crate::RunnerError;

/// Maximum XDR recursion depth allowed when parsing Soroban custom sections.
const MAX_XDR_DEPTH: u32 = 64;

/// WebAssembly export item category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum WasmExportKind {
    /// Exported function.
    Func,
    /// Exported table.
    Table,
    /// Exported linear memory.
    Memory,
    /// Exported global variable.
    Global,
    /// Exported exception/event tag.
    Tag,
    /// Exported function with exact type annotation.
    FuncExact,
}

impl From<ExternalKind> for WasmExportKind {
    fn from(kind: ExternalKind) -> Self {
        match kind {
            ExternalKind::Func => Self::Func,
            ExternalKind::Table => Self::Table,
            ExternalKind::Memory => Self::Memory,
            ExternalKind::Global => Self::Global,
            ExternalKind::Tag => Self::Tag,
            ExternalKind::FuncExact => Self::FuncExact,
        }
    }
}

/// Host import declaration observed in a WASM module.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WasmImport {
    /// Import module namespace (for Soroban host functions, short letter module identifiers).
    pub module: String,
    /// Imported symbol name.
    pub name: String,
}

/// Parameter entry extracted from a Soroban `contractspecv0` function definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractParamSummary {
    /// Parameter name.
    pub name: String,
    /// Canonical debug representation of the parameter [`ScSpecTypeDef`].
    pub type_repr: String,
}

/// Function signature summary extracted from a Soroban `contractspecv0` custom section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractFunctionSummary {
    /// Function symbol name.
    pub name: String,
    /// Ordered function parameter signatures.
    pub inputs: Vec<ContractParamSummary>,
    /// Ordered return type representations (empty for void).
    pub outputs: Vec<String>,
}

/// Static metadata summary of a compiled Soroban WASM binary.
///
/// Built deterministically using `wasmparser` and bounded XDR decoding without
/// instantiating a VM or executing untrusted host calls.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmMetadataSummary {
    /// Exact byte length of the WASM binary (`<= 2 MiB`).
    pub size_bytes: usize,
    /// SHA-256 digest of the exact WASM bytes.
    pub sha256: Digest32,
    /// WebAssembly binary format version (1 for MVP WASM modules).
    pub wasm_version: u16,
    /// Soroban interface protocol version from `contractenvmetav0`, if present.
    pub protocol_version: Option<u32>,
    /// Soroban pre-release version from `contractenvmetav0`, if present.
    pub pre_release: Option<u32>,
    /// Sorted map of exported WASM symbols and their kinds.
    pub exports: BTreeMap<String, WasmExportKind>,
    /// Sorted list of imported host symbols.
    pub imports: Vec<WasmImport>,
    /// Sorted map of Soroban `contractspecv0` function signatures keyed by function name.
    pub spec_functions: BTreeMap<String, ContractFunctionSummary>,
    /// Sorted list of Soroban UDT/event names declared in `contractspecv0`.
    pub spec_udts: Vec<String>,
    /// Sorted key-value entries decoded from `contractmetav0`.
    pub contract_meta: BTreeMap<String, String>,
    /// Custom section names encountered in module order.
    pub custom_sections: Vec<String>,
}

/// Alignment status of Soroban protocol versions between baseline and candidate WASMs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProtocolAlignment {
    /// Both binaries target the exact same Soroban protocol version.
    Matched(u32),
    /// Binaries declare different Soroban protocol versions.
    Mismatched {
        /// Protocol version reported by baseline WASM.
        baseline: Option<u32>,
        /// Protocol version reported by candidate WASM.
        candidate: Option<u32>,
    },
    /// Neither binary declares a `contractenvmetav0` protocol version.
    Missing,
}

/// Deterministic structural and ABI comparison between two Soroban WASM binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmComparison {
    /// Inspected baseline (V1) WASM metadata summary.
    pub baseline: WasmMetadataSummary,
    /// Inspected candidate (V2) WASM metadata summary.
    pub candidate: WasmMetadataSummary,
    /// Signed size difference (`candidate.size_bytes - baseline.size_bytes`).
    pub size_delta_bytes: i64,
    /// Exports present in candidate that were absent in baseline.
    pub added_exports: Vec<String>,
    /// Exports present in baseline that are absent in candidate.
    pub removed_exports: Vec<String>,
    /// Soroban spec functions present in candidate that were absent in baseline.
    pub added_spec_functions: Vec<String>,
    /// Soroban spec functions present in baseline that are absent in candidate.
    pub removed_spec_functions: Vec<String>,
    /// Soroban spec functions present in both whose parameter or return types changed.
    pub changed_spec_functions: Vec<String>,
    /// Protocol alignment status between baseline and candidate.
    pub protocol_alignment: ProtocolAlignment,
}

impl WasmComparison {
    /// Computes a deterministic [`WasmComparison`] from two inspected [`WasmMetadataSummary`] values.
    #[must_use]
    pub fn from_summaries(baseline: WasmMetadataSummary, candidate: WasmMetadataSummary) -> Self {
        let base_len = i64::try_from(baseline.size_bytes).unwrap_or(i64::MAX);
        let cand_len = i64::try_from(candidate.size_bytes).unwrap_or(i64::MAX);
        let size_delta_bytes = cand_len.saturating_sub(base_len);

        let added_exports = candidate
            .exports
            .keys()
            .filter(|name| !baseline.exports.contains_key(*name))
            .cloned()
            .collect();
        let removed_exports = baseline
            .exports
            .keys()
            .filter(|name| !candidate.exports.contains_key(*name))
            .cloned()
            .collect();

        let added_spec_functions = candidate
            .spec_functions
            .keys()
            .filter(|name| !baseline.spec_functions.contains_key(*name))
            .cloned()
            .collect();
        let removed_spec_functions = baseline
            .spec_functions
            .keys()
            .filter(|name| !candidate.spec_functions.contains_key(*name))
            .cloned()
            .collect();
        let changed_spec_functions = baseline
            .spec_functions
            .iter()
            .filter_map(|(name, base_sig)| {
                candidate
                    .spec_functions
                    .get(name)
                    .filter(|cand_sig| *cand_sig != base_sig)
                    .map(|_| name.clone())
            })
            .collect();

        let protocol_alignment = match (baseline.protocol_version, candidate.protocol_version) {
            (Some(b), Some(c)) if b == c => ProtocolAlignment::Matched(b),
            (None, None) => ProtocolAlignment::Missing,
            (baseline_ver, candidate_ver) => ProtocolAlignment::Mismatched {
                baseline: baseline_ver,
                candidate: candidate_ver,
            },
        };

        Self {
            baseline,
            candidate,
            size_delta_bytes,
            added_exports,
            removed_exports,
            added_spec_functions,
            removed_spec_functions,
            changed_spec_functions,
            protocol_alignment,
        }
    }
}

/// Reads a regular non-symlink `.wasm` file enforcing the 2 MiB [`MAX_WASM_BYTES`] bound.
///
/// # Errors
///
/// Returns [`RunnerError::MissingArtifact`] if the path does not exist, [`RunnerError::WasmTooLarge`]
/// if the binary exceeds [`MAX_WASM_BYTES`], or [`RunnerError::Evidence`] / [`RunnerError::Io`] on
/// symlink or I/O errors.
pub fn read_wasm_bounded(path: impl AsRef<Path>) -> Result<Vec<u8>, RunnerError> {
    let path = path.as_ref();
    if !path.exists() {
        return Err(RunnerError::MissingArtifact {
            path: path.display().to_string(),
        });
    }
    read_bounded_file(path, MAX_WASM_BYTES).map_err(|err| match err {
        chivyxgurad_evidence::EvidenceError::FileTooLarge {
            path,
            max_bytes,
            actual_bytes,
        } => RunnerError::WasmTooLarge {
            path,
            max_bytes,
            actual_bytes,
        },
        other => RunnerError::Evidence(other),
    })
}

/// Validates and inspects a compiled Soroban WASM binary deterministically without executing it.
///
/// # Errors
///
/// Returns [`RunnerError::InvalidWasm`] if `wasm_bytes` is empty or fails structural WASM or
/// Soroban XDR custom section validation, or [`RunnerError::WasmTooLarge`] if it exceeds 2 MiB.
pub fn inspect_wasm(wasm_bytes: &[u8]) -> Result<WasmMetadataSummary, RunnerError> {
    if wasm_bytes.is_empty() {
        return Err(RunnerError::InvalidWasm {
            label: "wasm".to_owned(),
            detail: "WASM binary is empty".to_owned(),
        });
    }
    if wasm_bytes.len() > MAX_WASM_BYTES {
        return Err(RunnerError::WasmTooLarge {
            path: "<in-memory-wasm>".to_owned(),
            max_bytes: MAX_WASM_BYTES,
            actual_bytes: u64::try_from(wasm_bytes.len()).unwrap_or(u64::MAX),
        });
    }

    // Validate structural WebAssembly invariants first without instantiating a VM.
    Validator::new()
        .validate_all(wasm_bytes)
        .map_err(|err| RunnerError::InvalidWasm {
            label: "wasm".to_owned(),
            detail: format!("WASM validation failed: {err}"),
        })?;

    let mut wasm_version = 0_u16;
    let mut protocol_version = None;
    let mut pre_release = None;
    let mut exports = BTreeMap::new();
    let mut imports = Vec::new();
    let mut spec_functions = BTreeMap::new();
    let mut spec_udts = Vec::new();
    let mut contract_meta = BTreeMap::new();
    let mut custom_sections = Vec::new();

    for payload in Parser::new(0).parse_all(wasm_bytes) {
        let payload = payload.map_err(|err| RunnerError::InvalidWasm {
            label: "wasm".to_owned(),
            detail: format!("WASM parse error: {err}"),
        })?;

        match payload {
            Payload::Version { num, .. } => {
                wasm_version = num;
            }
            Payload::ExportSection(reader) => {
                for export in reader {
                    let export = export.map_err(|err| RunnerError::InvalidWasm {
                        label: "export_section".to_owned(),
                        detail: format!("invalid WASM export entry: {err}"),
                    })?;
                    exports.insert(export.name.to_owned(), WasmExportKind::from(export.kind));
                }
            }
            Payload::ImportSection(reader) => {
                for import in reader.into_imports() {
                    let import = import.map_err(|err| RunnerError::InvalidWasm {
                        label: "import_section".to_owned(),
                        detail: format!("invalid WASM import entry: {err}"),
                    })?;
                    imports.push(WasmImport {
                        module: import.module.to_owned(),
                        name: import.name.to_owned(),
                    });
                }
            }
            Payload::CustomSection(section) => {
                let name = section.name();
                custom_sections.push(name.to_owned());
                let data = section.data();
                match name {
                    "contractenvmetav0" => {
                        parse_env_meta(data, &mut protocol_version, &mut pre_release)?;
                    }
                    "contractmetav0" => {
                        parse_contract_meta(data, &mut contract_meta)?;
                    }
                    "contractspecv0" => {
                        parse_contract_spec(data, &mut spec_functions, &mut spec_udts)?;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    imports.sort();
    spec_udts.sort();

    Ok(WasmMetadataSummary {
        size_bytes: wasm_bytes.len(),
        sha256: sha256(wasm_bytes),
        wasm_version,
        protocol_version,
        pre_release,
        exports,
        imports,
        spec_functions,
        spec_udts,
        contract_meta,
        custom_sections,
    })
}

/// Inspects and structurally compares two Soroban WASM binaries deterministically.
///
/// # Errors
///
/// Returns [`RunnerError`] if either WASM binary fails size bounds, structural validation, or
/// Soroban custom-section decoding.
pub fn compare_wasms(
    baseline_wasm: &[u8],
    candidate_wasm: &[u8],
) -> Result<WasmComparison, RunnerError> {
    let baseline = inspect_wasm(baseline_wasm).map_err(|err| tag_wasm_err("baseline", err))?;
    let candidate = inspect_wasm(candidate_wasm).map_err(|err| tag_wasm_err("candidate", err))?;
    Ok(WasmComparison::from_summaries(baseline, candidate))
}

fn tag_wasm_err(role: &str, err: RunnerError) -> RunnerError {
    match err {
        RunnerError::InvalidWasm { detail, .. } => RunnerError::InvalidWasm {
            label: role.to_owned(),
            detail,
        },
        other => other,
    }
}

fn xdr_limits(len: usize) -> Limits {
    Limits {
        depth: MAX_XDR_DEPTH,
        len,
    }
}

fn parse_env_meta(
    data: &[u8],
    protocol_version: &mut Option<u32>,
    pre_release: &mut Option<u32>,
) -> Result<(), RunnerError> {
    let mut limited = Limited::new(Cursor::new(data), xdr_limits(data.len()));
    for entry in ScEnvMetaEntry::read_xdr_iter(&mut limited) {
        let entry = entry.map_err(|err| RunnerError::InvalidWasm {
            label: "contractenvmetav0".to_owned(),
            detail: format!("invalid Soroban env meta XDR: {err}"),
        })?;
        match entry {
            ScEnvMetaEntry::ScEnvMetaKindInterfaceVersion(ver) => {
                *protocol_version = Some(ver.protocol);
                *pre_release = Some(ver.pre_release);
            }
        }
    }
    Ok(())
}

fn parse_contract_meta(
    data: &[u8],
    contract_meta: &mut BTreeMap<String, String>,
) -> Result<(), RunnerError> {
    let mut limited = Limited::new(Cursor::new(data), xdr_limits(data.len()));
    for entry in ScMetaEntry::read_xdr_iter(&mut limited) {
        let entry = entry.map_err(|err| RunnerError::InvalidWasm {
            label: "contractmetav0".to_owned(),
            detail: format!("invalid Soroban contract meta XDR: {err}"),
        })?;
        match entry {
            ScMetaEntry::ScMetaV0(meta) => {
                contract_meta.insert(
                    meta.key.to_utf8_string_lossy(),
                    meta.val.to_utf8_string_lossy(),
                );
            }
        }
    }
    Ok(())
}

fn parse_contract_spec(
    data: &[u8],
    spec_functions: &mut BTreeMap<String, ContractFunctionSummary>,
    spec_udts: &mut Vec<String>,
) -> Result<(), RunnerError> {
    let mut limited = Limited::new(Cursor::new(data), xdr_limits(data.len()));
    for entry in ScSpecEntry::read_xdr_iter(&mut limited) {
        let entry = entry.map_err(|err| RunnerError::InvalidWasm {
            label: "contractspecv0".to_owned(),
            detail: format!("invalid Soroban contract spec XDR: {err}"),
        })?;
        match entry {
            ScSpecEntry::FunctionV0(func) => {
                let name = func.name.to_utf8_string_lossy();
                let inputs = func
                    .inputs
                    .iter()
                    .map(|input| ContractParamSummary {
                        name: input.name.to_utf8_string_lossy(),
                        type_repr: format_spec_type(&input.type_),
                    })
                    .collect();
                let outputs = func.outputs.iter().map(format_spec_type).collect();
                spec_functions.insert(
                    name.clone(),
                    ContractFunctionSummary {
                        name,
                        inputs,
                        outputs,
                    },
                );
            }
            ScSpecEntry::UdtStructV0(s) => {
                spec_udts.push(format!("struct:{}", s.name.to_utf8_string_lossy()));
            }
            ScSpecEntry::UdtUnionV0(u) => {
                spec_udts.push(format!("union:{}", u.name.to_utf8_string_lossy()));
            }
            ScSpecEntry::UdtEnumV0(e) => {
                spec_udts.push(format!("enum:{}", e.name.to_utf8_string_lossy()));
            }
            ScSpecEntry::UdtErrorEnumV0(e) => {
                spec_udts.push(format!("error:{}", e.name.to_utf8_string_lossy()));
            }
            ScSpecEntry::EventV0(ev) => {
                spec_udts.push(format!("event:{}", ev.name.to_utf8_string_lossy()));
            }
        }
    }
    Ok(())
}

fn format_spec_type(ty: &ScSpecTypeDef) -> String {
    format!("{ty:?}")
}
