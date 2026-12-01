//! The streaming bundle collection `collect_to` (CPL 5.3, informative note
//! on paged collection).
//!
//! `collect_to` must write exactly the JCS bytes of the bundle `collect`
//! returns. The fixture is the `chain-valid-review-loop-relations` vector,
//! whose records are already in collect order, so the expected bytes are the
//! JCS bytes of that vector's bundle in every SDK.

mod common;

use std::cell::RefCell;

use common::{byte_string, vector};
use hornet_cpl::chain::{
    collect, collect_to, collect_to_by_id, CollectToError, MemoryRecordStore, RecordStore,
};
use hornet_cpl::emitter::{CPLEmitter, EmitRequest};
use hornet_cpl::pel::{self, canonicalize};
use hornet_cpl::{ErrorCode, Map, Value};

fn bundle() -> Value {
    let v = vector("chain", "positive", "chain-valid-review-loop-relations");
    pel::parse_strict(byte_string(v.get("bundle").unwrap()).unwrap()).unwrap()
}

fn records_of(bundle: &Value) -> Vec<Map> {
    bundle
        .get("records")
        .and_then(Value::as_array)
        .unwrap()
        .iter()
        .map(|r| r.as_object().unwrap().clone())
        .collect()
}

fn memory(records: &[Map]) -> MemoryRecordStore {
    let mut store = MemoryRecordStore::new();
    for record in records {
        store.put(&Value::Object(record.clone())).unwrap();
    }
    store
}

/// A store with `get_many` that records the size of every call.
struct PagedStore {
    inner: MemoryRecordStore,
    calls: RefCell<Vec<usize>>,
}

impl RecordStore for PagedStore {
    fn get(&self, record_id: &str) -> Option<Map> {
        self.calls.borrow_mut().push(1);
        self.inner.get(record_id)
    }

    fn get_many(&self, record_ids: &[String]) -> Vec<(String, Map)> {
        self.calls.borrow_mut().push(record_ids.len());
        record_ids
            .iter()
            .filter_map(|id| self.inner.get(id).map(|r| (id.clone(), r)))
            .collect()
    }
}

#[test]
fn collect_to_writes_the_bundle_collect_returns() {
    let bundle = bundle();
    let records = records_of(&bundle);
    let terminal = records.last().unwrap();
    let expected = canonicalize(&bundle).unwrap();
    for page_size in [1usize, 2, 3, 256] {
        let store = PagedStore {
            inner: memory(&records),
            calls: RefCell::new(Vec::new()),
        };
        let mut out = Vec::new();
        let count = collect_to(terminal, &store, "answer.txt", &mut out, None, page_size).unwrap();
        assert_eq!((count, records.len()), (8, 8));
        assert_eq!(out, expected, "page size {page_size}");
        assert!(*store.calls.borrow().iter().max().unwrap() <= page_size);
    }
    let collected = collect(terminal, &memory(&records), "answer.txt", None).unwrap();
    assert_eq!(canonicalize(&collected).unwrap(), expected);
}

#[test]
fn collect_to_with_keys_by_id_and_a_get_only_store() {
    let bundle = bundle();
    let records = records_of(&bundle);
    let id = records
        .last()
        .unwrap()
        .get("record_id")
        .and_then(Value::as_str)
        .unwrap()
        .to_owned();
    let mut entry = Map::new();
    entry.insert("key_id", Value::from("k"));
    entry.insert("algorithm", Value::from("ed25519"));
    entry.insert("public_key", Value::from("p"));
    let keys = Value::Array(vec![Value::Object(entry)]);
    let store = memory(&records);
    let mut out = Vec::new();
    collect_to_by_id(&id, &store, "a", &mut out, Some(&keys), 256).unwrap();
    let expected = hornet_cpl::chain::collect_by_id(&id, &store, "a", Some(&keys)).unwrap();
    assert_eq!(out, canonicalize(&expected).unwrap());
}

#[test]
fn collect_to_missing_ancestor_and_arguments() {
    let records = records_of(&bundle());
    let terminal = records.last().unwrap();
    let mut out = Vec::new();
    let err = collect_to(terminal, &memory(&records[3..]), "a", &mut out, None, 256).unwrap_err();
    assert!(matches!(&err, CollectToError::Collect(e) if e.code == ErrorCode::MissingAncestor));
    let store = memory(&records);
    for (name, page_size) in [("a", 0usize), ("", 256)] {
        let err = collect_to(terminal, &store, name, &mut out, None, page_size).unwrap_err();
        assert!(matches!(&err, CollectToError::Collect(e) if e.code == ErrorCode::InvalidArgument));
    }
}

/// Returns `first` for the first read and `second` for every later one.
struct Flaky {
    first: Map,
    second: Map,
    reads: RefCell<usize>,
}

impl RecordStore for Flaky {
    fn get(&self, _record_id: &str) -> Option<Map> {
        let mut reads = self.reads.borrow_mut();
        *reads += 1;
        Some(
            if *reads == 1 {
                &self.first
            } else {
                &self.second
            }
            .clone(),
        )
    }
}

#[test]
fn collect_to_detects_a_store_that_changed_between_passes() {
    let mut emitter = CPLEmitter::default();
    let root = emitter
        .emit(EmitRequest::new("tool", "t", "generate", "a"))
        .unwrap();
    let mut request = EmitRequest::new("tool", "t", "compose", "b");
    request.parent_records = std::slice::from_ref(&root);
    let tip = emitter.emit(request).unwrap();
    let mut request = EmitRequest::new("tool", "t", "generate", "c");
    request.record_id = Some(root.record_id.clone());
    let other = emitter.emit(request).unwrap();
    let map = |r: &hornet_cpl::CPLRecord| r.to_value().as_object().unwrap().clone();
    let store = Flaky {
        first: map(&root),
        second: map(&other),
        reads: RefCell::new(0),
    };
    let mut out = Vec::new();
    let err = collect_to(&map(&tip), &store, "a", &mut out, None, 256).unwrap_err();
    assert!(
        matches!(&err, CollectToError::StoreChanged { record_id } if *record_id == root.record_id),
        "{err}"
    );
}
