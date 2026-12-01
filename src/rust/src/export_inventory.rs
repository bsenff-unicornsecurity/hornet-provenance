//! Application policy for a signed export's declared ancestor inventory.

use std::collections::BTreeMap;
use std::fmt;

use crate::chain::{ChainReport, RecordEntry};
use crate::record::CPLRecord;
use crate::validator::{is_record_id, is_sha256_hash};
use crate::value::{Map, Value};

pub use crate::chain::verify_export_inventory;

/// The extension on a terminal receipt that declares its expected ancestors.
pub const EXPORT_INVENTORY: &str = "x-hcpl-export-inventory";

/// A record identifier and hash captured before emitting an export receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryEntry {
    /// The ancestor's CPL record identifier.
    pub record_id: String,
    /// The ancestor's SHA-256 record hash.
    pub record_hash: String,
}

impl InventoryEntry {
    /// The entry as a CPL extension value.
    pub fn to_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("record_id", Value::from(self.record_id.as_str()));
        map.insert("record_hash", Value::from(self.record_hash.as_str()));
        Value::Object(map)
    }
}

/// An attempt to give the export inventory the same record identifier twice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DuplicateInventoryRecord;

impl fmt::Display for DuplicateInventoryRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("duplicate record in export inventory")
    }
}

impl std::error::Error for DuplicateInventoryRecord {}

/// Capture the expected ancestor IDs and hashes, sorted by record identifier.
pub fn build_export_inventory(
    records: &[CPLRecord],
) -> Result<Vec<InventoryEntry>, DuplicateInventoryRecord> {
    let mut entries: Vec<_> = records
        .iter()
        .map(|record| InventoryEntry {
            record_id: record.record_id.clone(),
            record_hash: record.integrity.record_hash.clone(),
        })
        .collect();
    entries.sort_unstable_by(|a, b| a.record_id.cmp(&b.record_id));
    if entries
        .windows(2)
        .any(|pair| pair[0].record_id == pair[1].record_id)
    {
        return Err(DuplicateInventoryRecord);
    }
    Ok(entries)
}

/// The inventory policy evaluated after the underlying CPL chain passes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryResult {
    /// None on success, or `invalid_inventory` / `inventory_mismatch`.
    pub error_code: Option<&'static str>,
    /// Declared ancestors absent from the verified chain, sorted by ID.
    pub missing: Vec<String>,
    /// Verified ancestors absent from the declaration, sorted by ID.
    pub extra: Vec<String>,
    /// Ancestors whose hashes differ from the declaration, sorted by ID.
    pub hash_mismatch: Vec<String>,
}

impl InventoryResult {
    fn invalid() -> Self {
        Self {
            error_code: Some("invalid_inventory"),
            missing: Vec::new(),
            extra: Vec::new(),
            hash_mismatch: Vec::new(),
        }
    }

    /// The policy result as JSON, using the shared SDK field names.
    pub fn to_value(&self) -> Value {
        let ids =
            |entries: &[String]| Value::Array(entries.iter().cloned().map(Value::String).collect());
        let mut map = Map::new();
        map.insert(
            "errorCode",
            self.error_code.map_or(Value::Null, Value::from),
        );
        map.insert("missing", ids(&self.missing));
        map.insert("extra", ids(&self.extra));
        map.insert("hashMismatch", ids(&self.hash_mismatch));
        Value::Object(map)
    }
}

/// The combined result of ordinary CPL verification and the inventory check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportInventoryReport {
    /// True only when the chain and the inventory policy both passed.
    pub valid: bool,
    /// The normative CPL 4.6 report.
    pub chain: ChainReport,
    /// The inventory result, or None if the chain failed first.
    pub inventory: Option<InventoryResult>,
}

impl ExportInventoryReport {
    /// The combined report as JSON, including the unchanged CPL report.
    pub fn to_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("valid", Value::Bool(self.valid));
        map.insert("chain", self.chain.to_value());
        map.insert(
            "inventory",
            self.inventory
                .as_ref()
                .map_or(Value::Null, InventoryResult::to_value),
        );
        Value::Object(map)
    }
}

fn read_inventory<'a>(
    inventory: &'a Value,
    terminal_id: &str,
    max_entries: u64,
) -> Option<BTreeMap<&'a str, &'a str>> {
    let items = inventory.as_array()?;
    if items.len() as u64 > max_entries {
        return None;
    }
    let mut expected = BTreeMap::new();
    for item in items {
        let entry = item.as_object()?;
        let id = entry.get("record_id")?.as_str()?;
        let hash = entry.get("record_hash")?.as_str()?;
        if entry.len() != 2
            || !is_record_id(id)
            || id == terminal_id
            || !is_sha256_hash(hash)
            || expected.insert(id, hash).is_some()
        {
            return None;
        }
    }
    Some(expected)
}

pub(crate) fn evaluate_inventory(
    records: &[Value],
    verified: &[RecordEntry],
    max_entries: u64,
) -> InventoryResult {
    let Some((terminal, ancestors)) = verified.split_last() else {
        return InventoryResult::invalid();
    };
    let Some(terminal_id) = terminal
        .record_id
        .as_deref()
        .filter(|_| terminal.result.signed)
    else {
        return InventoryResult::invalid();
    };
    let Some(expected) = records
        .last()
        .and_then(|record| record.get("extensions"))
        .and_then(|extensions| extensions.get(EXPORT_INVENTORY))
        .and_then(|inventory| read_inventory(inventory, terminal_id, max_entries))
    else {
        return InventoryResult::invalid();
    };

    let Some(actual) = ancestors
        .iter()
        .map(|entry| {
            Some((
                entry.record_id.as_deref()?,
                entry.result.record_hash.as_deref()?,
            ))
        })
        .collect::<Option<BTreeMap<_, _>>>()
    else {
        return InventoryResult::invalid();
    };
    let mut missing = Vec::new();
    let mut extra = Vec::new();
    let mut hash_mismatch = Vec::new();
    for (&id, &hash) in &expected {
        match actual.get(id) {
            None => missing.push(id.to_owned()),
            Some(actual_hash) if *actual_hash != hash => hash_mismatch.push(id.to_owned()),
            Some(_) => {}
        }
    }
    extra.extend(
        actual
            .keys()
            .filter(|id| !expected.contains_key(**id))
            .map(|&id| id.to_owned()),
    );
    let error_code = (!missing.is_empty() || !extra.is_empty() || !hash_mismatch.is_empty())
        .then_some("inventory_mismatch");
    InventoryResult {
        error_code,
        missing,
        extra,
        hash_mismatch,
    }
}
