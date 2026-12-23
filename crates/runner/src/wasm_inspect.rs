//! Deterministic static WASM and Soroban contract spec/metadata inspection via `wasmparser`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Cursor;
use std::path::Path;

use chivyxgurad_crypto::sha256;
use chivyxgurad_evidence::{
    INTERFACE_REPORT_SCHEMA_VERSION, InterfaceCompatibility, InterfaceReport, MAX_WASM_BYTES,
    interface::{ImportTypeChange, InterfaceImport},
    packet::read_bounded_file,
};
use chivyxgurad_protocol::Digest32;
use soroban_sdk::xdr::{
    Limited, Limits, ReadXdr, ScEnvMetaEntry, ScMetaEntry, ScSpecEntry, ScSpecTypeDef,
};
use wasmparser::{
    CompositeInnerType, ExternalKind, Parser, Payload, TypeRef, ValType, Validator, types::TypesRef,
};

use crate::RunnerError;

/// Maximum XDR recursion depth allowed when parsing Soroban custom sections.
const MAX_XDR_DEPTH: u32 = 64;
// Keep descriptions bounded when many imports share the same large function type.
const MAX_DESCRIBED_FUNCTION_VALUES: usize = 64;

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
    /// Resolved type description, absent for declarations beyond the comparison's scope.
    pub type_description: Option<String>,
}

#[derive(Default)]
struct ImportChanges {
    added: Vec<InterfaceImport>,
    removed: Vec<InterfaceImport>,
    changed: Vec<ImportTypeChange>,
    unverified: Vec<InterfaceImport>,
}

fn group_imports(imports: &[WasmImport]) -> BTreeMap<InterfaceImport, BTreeSet<Option<&str>>> {
    let mut grouped: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for import in imports {
        grouped
            .entry(InterfaceImport {
                module: import.module.clone(),
                name: import.name.clone(),
            })
            .or_default()
            .insert(import.type_description.as_deref());
    }
    grouped
}

fn has_indexed_reference(value: ValType) -> bool {
    value
        .as_reference_type()
        .is_some_and(|reference| reference.type_index().is_some())
}

fn describe_function_import(types: TypesRef<'_>, index: u32, kind: &str) -> Option<String> {
    if index >= types.core_type_count_in_module() {
        return None;
    }
    let ty = types.get(types.core_type_at_in_module(index))?;
    let composite = &ty.composite_type;
    let CompositeInnerType::Func(function) = &composite.inner else {
        return None;
    };
    if !ty.supertype_idxs.is_empty()
        || composite.descriptor_idx.is_some()
        || composite.describes_idx.is_some()
        || function
            .params()
            .len()
            .saturating_add(function.results().len())
            > MAX_DESCRIBED_FUNCTION_VALUES
        || function
            .params()
            .iter()
            .chain(function.results())
            .copied()
            .any(has_indexed_reference)
    {
        return None;
    }
    Some(format!("{kind}: {ty}"))
}

fn describe_import(types: TypesRef<'_>, kind: TypeRef) -> Option<String> {
    match kind {
        TypeRef::Func(index) => describe_function_import(types, index, "func"),
        TypeRef::FuncExact(index) => describe_function_import(types, index, "func-exact"),
        TypeRef::Tag(tag) => describe_function_import(types, tag.func_type_idx, "tag"),
        TypeRef::Memory(memory) => Some(format!("{memory:?}")),
        TypeRef::Table(table) if table.element_type.type_index().is_none() => {
            Some(format!("{table:?}"))
        }
        TypeRef::Global(global) if !has_indexed_reference(global.content_type) => {
            Some(format!("{global:?}"))
        }
        TypeRef::Table(_) | TypeRef::Global(_) => None,
    }
}

fn compare_imports(baseline: &[WasmImport], candidate: &[WasmImport]) -> ImportChanges {
    let baseline = group_imports(baseline);
    let candidate = group_imports(candidate);
    let mut changes = ImportChanges::default();
    for (name, types) in &candidate {
        let previous = baseline.get(name);
        if types.contains(&None) || previous.is_some_and(|old| old.contains(&None)) {
            changes.unverified.push(name.clone());
        }
        match previous {
            None => changes.added.push(name.clone()),
            Some(old) if old != types => changes.changed.push(ImportTypeChange {
                import: name.clone(),
                baseline_types: old.iter().flatten().map(|s| (*s).to_owned()).collect(),
                candidate_types: types.iter().flatten().map(|s| (*s).to_owned()).collect(),
            }),
            Some(_) => {}
        }
    }
    changes.removed = baseline
        .keys()
        .filter(|name| !candidate.contains_key(*name))
        .cloned()
        .collect();
    changes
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
    /// Decoded Soroban UDT/event declarations keyed by kind and name.
    pub spec_udts: BTreeMap<String, ScSpecEntry>,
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
    /// At least one binary does not declare a `contractenvmetav0` protocol version.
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
    /// Exports present in both whose export kind changed.
    pub changed_exports: Vec<String>,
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
        let changed_exports = baseline
            .exports
            .iter()
            .filter_map(|(name, baseline_kind)| {
                candidate
                    .exports
                    .get(name)
                    .filter(|candidate_kind| *candidate_kind != baseline_kind)
                    .map(|_| name.clone())
            })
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
            (None, _) | (_, None) => ProtocolAlignment::Missing,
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
            changed_exports,
            added_spec_functions,
            removed_spec_functions,
            changed_spec_functions,
            protocol_alignment,
        }
    }

    /// Builds a deterministic read-only [`InterfaceReport`] from this comparison.
    #[must_use]
    pub fn to_interface_report(&self) -> InterfaceReport {
        let baseline_protocol_version = self.baseline.protocol_version;
        let candidate_protocol_version = self.candidate.protocol_version;
        let imports = compare_imports(&self.baseline.imports, &self.candidate.imports);
        let pre_release_matches = self.baseline.pre_release.is_some()
            && self.baseline.pre_release == self.candidate.pre_release;
        let unverified_spec_types: Vec<_> = self
            .baseline
            .spec_udts
            .iter()
            .filter(|(name, spec)| self.candidate.spec_udts.get(*name) != Some(*spec))
            .map(|(name, _)| name.clone())
            .collect();
        let breaking_interface_change = !self.removed_exports.is_empty()
            || !self.changed_exports.is_empty()
            || !self.removed_spec_functions.is_empty()
            || !self.changed_spec_functions.is_empty();
        let compatibility = if breaking_interface_change {
            InterfaceCompatibility::Incompatible
        } else {
            match self.protocol_alignment {
                ProtocolAlignment::Matched(_)
                    if unverified_spec_types.is_empty()
                        && imports.added.is_empty()
                        && imports.changed.is_empty()
                        && imports.unverified.is_empty()
                        && pre_release_matches
                        && !self.baseline.spec_functions.is_empty()
                        && !self.candidate.spec_functions.is_empty() =>
                {
                    InterfaceCompatibility::Compatible
                }
                ProtocolAlignment::Mismatched { .. } => InterfaceCompatibility::Incompatible,
                _ => InterfaceCompatibility::Unverified,
            }
        };

        InterfaceReport {
            schema_version: INTERFACE_REPORT_SCHEMA_VERSION,
            baseline_sha256: self.baseline.sha256.0,
            candidate_sha256: self.candidate.sha256.0,
            baseline_size_bytes: u64::try_from(self.baseline.size_bytes).unwrap_or(u64::MAX),
            candidate_size_bytes: u64::try_from(self.candidate.size_bytes).unwrap_or(u64::MAX),
            size_delta_bytes: self.size_delta_bytes,
            baseline_protocol_version,
            candidate_protocol_version,
            baseline_pre_release: self.baseline.pre_release,
            candidate_pre_release: self.candidate.pre_release,
            added_imports: imports.added,
            removed_imports: imports.removed,
            changed_import_types: imports.changed,
            unverified_import_types: imports.unverified,
            added_exports: self.added_exports.clone(),
            removed_exports: self.removed_exports.clone(),
            changed_exports: self.changed_exports.clone(),
            added_spec_functions: self.added_spec_functions.clone(),
            removed_spec_functions: self.removed_spec_functions.clone(),
            changed_spec_functions: self.changed_spec_functions.clone(),
            unverified_spec_types,
            compatibility,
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

    let types = validate_core_wasm(wasm_bytes)?;
    let types = types.as_ref();

    let mut wasm_version = 0_u16;
    let mut protocol_version = None;
    let mut pre_release = None;
    let mut exports = BTreeMap::new();
    let mut imports = Vec::new();
    let mut spec_functions = BTreeMap::new();
    let mut spec_udts = BTreeMap::new();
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
                        type_description: describe_import(types, import.ty),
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

fn validate_core_wasm(bytes: &[u8]) -> Result<wasmparser::types::Types, RunnerError> {
    if !Parser::is_core_wasm(bytes) {
        return Err(RunnerError::InvalidWasm {
            label: "wasm".to_owned(),
            detail: "expected a core WebAssembly module".to_owned(),
        });
    }
    Validator::new()
        .validate_all(bytes)
        .map_err(|err| RunnerError::InvalidWasm {
            label: "wasm".to_owned(),
            detail: format!("WASM validation failed: {err}"),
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
                if protocol_version.is_some() {
                    return Err(RunnerError::InvalidWasm {
                        label: "contractenvmetav0".to_owned(),
                        detail: "duplicate Soroban interface version declaration".to_owned(),
                    });
                }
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
    spec_udts: &mut BTreeMap<String, ScSpecEntry>,
) -> Result<(), RunnerError> {
    let mut limited = Limited::new(Cursor::new(data), xdr_limits(data.len()));
    for entry in ScSpecEntry::read_xdr_iter(&mut limited) {
        let entry = entry.map_err(|err| RunnerError::InvalidWasm {
            label: "contractspecv0".to_owned(),
            detail: format!("invalid Soroban contract spec XDR: {err}"),
        })?;
        let declaration = match &entry {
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
                let duplicate = spec_functions
                    .insert(
                        name.clone(),
                        ContractFunctionSummary {
                            name,
                            inputs,
                            outputs,
                        },
                    )
                    .is_some();
                if duplicate {
                    return Err(RunnerError::InvalidWasm {
                        label: "contractspecv0".into(),
                        detail: "duplicate function declaration".into(),
                    });
                }
                continue;
            }
            ScSpecEntry::UdtStructV0(s) => format!("struct:{}", s.name.to_utf8_string_lossy()),
            ScSpecEntry::UdtUnionV0(u) => format!("union:{}", u.name.to_utf8_string_lossy()),
            ScSpecEntry::UdtEnumV0(e) => format!("enum:{}", e.name.to_utf8_string_lossy()),
            ScSpecEntry::UdtErrorEnumV0(e) => format!("error:{}", e.name.to_utf8_string_lossy()),
            ScSpecEntry::EventV0(ev) => format!("event:{}", ev.name.to_utf8_string_lossy()),
        };
        if spec_udts.insert(declaration, entry).is_some() {
            return Err(RunnerError::InvalidWasm {
                label: "contractspecv0".into(),
                detail: "duplicate type or event declaration".into(),
            });
        }
    }
    Ok(())
}

fn format_spec_type(ty: &ScSpecTypeDef) -> String {
    format!("{ty:?}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chivyxgurad_protocol::Digest32;

    fn summary(
        protocol_version: Option<u32>,
        export_kind: WasmExportKind,
        output: &str,
    ) -> WasmMetadataSummary {
        let mut exports = BTreeMap::new();
        exports.insert("version".to_owned(), export_kind);
        let mut spec_functions = BTreeMap::new();
        spec_functions.insert(
            "version".to_owned(),
            ContractFunctionSummary {
                name: "version".to_owned(),
                inputs: Vec::new(),
                outputs: vec![output.to_owned()],
            },
        );
        WasmMetadataSummary {
            size_bytes: 100,
            sha256: Digest32([0x11; 32]),
            wasm_version: 1,
            protocol_version,
            pre_release: Some(0),
            exports,
            imports: Vec::new(),
            spec_functions,
            spec_udts: BTreeMap::new(),
            contract_meta: BTreeMap::new(),
            custom_sections: Vec::new(),
        }
    }

    #[test]
    fn unchanged_function_name_does_not_hide_changed_struct_fields() {
        use soroban_sdk::xdr::{ScSpecUdtStructFieldV0, ScSpecUdtStructV0, StringM, WriteXdr};

        let fixture = |kind| {
            ScSpecEntry::UdtStructV0(ScSpecUdtStructV0 {
                doc: StringM::default(),
                lib: StringM::default(),
                name: "PublicState".try_into().expect("name fits"),
                fields: vec![ScSpecUdtStructFieldV0 {
                    doc: StringM::default(),
                    name: "counter".try_into().expect("field name fits"),
                    type_: kind,
                }]
                .try_into()
                .expect("fields fit"),
            })
        };
        let summary_with_type = |kind| {
            let mut summary = summary(Some(30), WasmExportKind::Func, "PublicState");
            let bytes = fixture(kind).to_xdr(Limits::none()).expect("encode spec");
            parse_contract_spec(&bytes, &mut summary.spec_functions, &mut summary.spec_udts)
                .expect("decode spec");
            summary
        };
        let report = WasmComparison::from_summaries(
            summary_with_type(ScSpecTypeDef::U32),
            summary_with_type(ScSpecTypeDef::U64),
        )
        .to_interface_report();
        assert_eq!(report.compatibility, InterfaceCompatibility::Unverified);
        assert_eq!(report.unverified_spec_types, ["struct:PublicState"]);
        assert!(
            report.changed_spec_functions.is_empty(),
            "fixture must keep the function signature"
        );
    }

    #[test]
    fn compares_resolved_function_imports_not_module_local_indices() {
        fn parsed_imports(first: &[u8], second: &[u8], index: u8) -> Vec<WasmImport> {
            let mut module = b"\0asm\x01\0\0\0\x01\x08\x02".to_vec();
            module.extend_from_slice(first);
            module.extend_from_slice(second);
            module.extend(b"\x02\x0c\x01\x03env\x04read\x00");
            module.push(index);
            inspect_wasm(&module).expect("valid import fixture").imports
        }
        let i32_param = [0x60, 1, 0x7f, 0];
        let i64_param = [0x60, 1, 0x7e, 0];
        let no_params = [0x60, 0, 0];
        let mut baseline = summary(Some(30), WasmExportKind::Func, "u32");
        baseline.imports = parsed_imports(&i32_param, &no_params, 0);
        let mut candidate = baseline.clone();
        candidate.imports = parsed_imports(&no_params, &i32_param, 1);
        let report = WasmComparison::from_summaries(baseline.clone(), candidate.clone())
            .to_interface_report();
        assert_eq!(report.compatibility, InterfaceCompatibility::Compatible);
        assert!(
            report.changed_import_types.is_empty(),
            "index-only changes are not type changes"
        );

        candidate.imports = parsed_imports(&i64_param, &no_params, 0);
        let report = WasmComparison::from_summaries(baseline.clone(), candidate.clone())
            .to_interface_report();
        assert_eq!(report.compatibility, InterfaceCompatibility::Unverified);
        let change = &report.changed_import_types[0];
        assert_eq!(change.import.name, "read");
        assert_ne!(change.baseline_types, change.candidate_types);
        assert!(
            report.added_imports.is_empty(),
            "the import name did not change"
        );

        candidate.imports[0].type_description = None;
        let report = WasmComparison::from_summaries(baseline, candidate).to_interface_report();
        assert_eq!(report.compatibility, InterfaceCompatibility::Unverified);
        assert_eq!(report.unverified_import_types[0].name, "read");
    }

    #[test]
    fn new_imports_and_pre_release_drift_require_review() {
        let import = |module: &str, name: &str| WasmImport {
            module: module.into(),
            name: name.into(),
            type_description: Some("func: (func)".into()),
        };
        let mut baseline = summary(Some(30), WasmExportKind::Func, "u32");
        baseline.imports = vec![import("env", "shared"), import("env", "retired")];
        let mut candidate = baseline.clone();
        candidate.imports = vec![
            import("module", "new"),
            import("env", "shared"),
            import("env", "new"),
            import("module", "new"),
        ];
        let report =
            WasmComparison::from_summaries(baseline.clone(), candidate).to_interface_report();
        assert_eq!(report.compatibility, InterfaceCompatibility::Unverified);
        let added: Vec<_> = report
            .added_imports
            .iter()
            .map(|i| (i.module.as_str(), i.name.as_str()))
            .collect();
        assert_eq!(added, [("env", "new"), ("module", "new")]);
        assert_eq!(report.removed_imports[0].name, "retired");
        let bytes = report
            .to_canonical_json()
            .expect("serialize static evidence");
        assert_eq!(
            InterfaceReport::from_json_bytes(&bytes).expect("parse static evidence"),
            report
        );

        for changed_pre_release in [Some(1), None] {
            let mut candidate = baseline.clone();
            candidate.pre_release = changed_pre_release;
            let report =
                WasmComparison::from_summaries(baseline.clone(), candidate).to_interface_report();
            assert_eq!(report.baseline_pre_release, Some(0));
            assert_eq!(report.candidate_pre_release, changed_pre_release);
            assert_eq!(report.compatibility, InterfaceCompatibility::Unverified);
        }
        let mut candidate = baseline.clone();
        candidate.imports.clear();
        let report = WasmComparison::from_summaries(baseline, candidate).to_interface_report();
        assert_eq!(report.compatibility, InterfaceCompatibility::Compatible);
    }

    #[test]
    fn interface_report_classifies_compatible_incompatible_and_unverified() {
        let baseline = summary(Some(30), WasmExportKind::Func, "u32");
        let same = WasmComparison::from_summaries(
            baseline.clone(),
            summary(Some(30), WasmExportKind::Func, "u32"),
        );
        let compatible = same.to_interface_report();
        assert_eq!(compatible.compatibility, InterfaceCompatibility::Compatible);
        assert_eq!(compatible.changed_exports, Vec::<String>::new());

        let missing_protocol = WasmComparison::from_summaries(
            summary(None, WasmExportKind::Func, "u32"),
            summary(None, WasmExportKind::Func, "u32"),
        );
        assert_eq!(
            missing_protocol.to_interface_report().compatibility,
            InterfaceCompatibility::Unverified
        );
        let one_missing = WasmComparison::from_summaries(
            baseline.clone(),
            summary(None, WasmExportKind::Func, "u32"),
        );
        assert_eq!(
            one_missing.to_interface_report().compatibility,
            InterfaceCompatibility::Unverified
        );

        let mismatched_protocol = WasmComparison::from_summaries(
            baseline.clone(),
            summary(Some(31), WasmExportKind::Func, "u32"),
        );
        assert_eq!(
            mismatched_protocol.to_interface_report().compatibility,
            InterfaceCompatibility::Incompatible
        );

        let changed_kind = WasmComparison::from_summaries(
            baseline.clone(),
            summary(Some(30), WasmExportKind::Memory, "u32"),
        );
        let changed_kind_report = changed_kind.to_interface_report();
        assert_eq!(
            changed_kind_report.compatibility,
            InterfaceCompatibility::Incompatible
        );
        assert_eq!(changed_kind_report.changed_exports, vec!["version"]);

        let changed_signature = WasmComparison::from_summaries(
            baseline,
            summary(Some(30), WasmExportKind::Func, "u64"),
        );
        let changed_signature_report = changed_signature.to_interface_report();
        assert_eq!(
            changed_signature_report.compatibility,
            InterfaceCompatibility::Incompatible
        );
        assert_eq!(
            changed_signature_report.changed_spec_functions,
            vec!["version"]
        );
    }
}
