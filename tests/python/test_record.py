"""
Tests for the CPL v0.2 record model (CPLRecord, CPL.md section 3).

Covers record creation, the ``input_refs`` linkage model, serialization
round-trips, integrity checks, error codes (CPL 6.3) and preservation of
unknown members (PEL 2.3).
"""

import copy
import dataclasses
import json
import re
from typing import Any

import pytest

from hornet_cpl import (
    CPLRecord,
    EMPTY_HASH,
    Context,
    ExecutionEnvironment,
    InputRef,
    Operation,
    Origin,
    ProducerType,
    ProviderRef,
    RefType,
    Signature,
    Transformation,
)
from hornet_cpl import pel
from hornet_cpl.types import CPLRecordError

CONTENT = "The capital of France is Paris."

# cpl: + lowercase version-4 UUID (CPL 3.1)
CPL_ID_PATTERN = re.compile(
    r"^cpl:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)
HASH_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")
TS_PATTERN = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$")


def _minimal_transformation() -> Transformation:
    return Transformation(operation=Operation.GENERATE, parameters_hash=EMPTY_HASH)


def _test_origin() -> Origin:
    return Origin(
        producer_type=ProducerType.LOCAL_LLM,
        producer_id="test-producer",
        producer_version="1",
        execution_environment=ExecutionEnvironment.LOCAL,
    )


def _code(record_error: CPLRecordError) -> tuple[str, str]:
    return (record_error.code, record_error.path)


class TestRecordCreation:
    """CPLRecord.create()."""

    def test_create_minimal(self, sample_origin: Origin) -> None:
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content=CONTENT,
        )
        assert record.cpl_version == "0.2"
        assert record.record_id.startswith("cpl:")
        assert TS_PATTERN.fullmatch(record.timestamp_utc)
        assert record.origin == sample_origin
        assert record.transformation == _minimal_transformation()
        assert record.integrity.content_hash == pel.content_hash(CONTENT)
        assert record.integrity.record_hash == record.compute_record_hash()
        assert record.input_refs == ()
        assert record.context is None
        assert record.extensions is None
        assert record.unknown_fields == {}

    def test_create_full(
        self,
        sample_origin: Origin,
        sample_transformation: Transformation,
        sample_context: Context,
        sample_input_refs: tuple[InputRef, ...],
    ) -> None:
        parent = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content="Planning content",
        )
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=sample_transformation,
            content=CONTENT,
            input_refs=sample_input_refs,
            context=sample_context,
            parent_records=(parent,),
        )
        assert record.origin == sample_origin
        assert record.context == sample_context
        # Parent references come first, then the given input references.
        assert len(record.input_refs) == 3
        assert record.input_refs[0] == InputRef.for_record(parent)
        assert record.input_refs[1] == sample_input_refs[0]
        assert record.verify_record_hash()

    def test_create_rejects_duplicate_refs(self, sample_origin: Origin) -> None:
        ref = InputRef.for_content(RefType.USER_INPUT, "same", "data")
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.create(
                origin=sample_origin,
                transformation=_minimal_transformation(),
                content=CONTENT,
                input_refs=(ref, ref),
            )
        assert exc.value.code == "duplicate_input_ref"

    def test_create_rejects_bad_record_id(self, sample_origin: Origin) -> None:
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.create(
                origin=sample_origin,
                transformation=_minimal_transformation(),
                content=CONTENT,
                record_id="cpl:abc",
            )
        assert exc.value.code == "invalid_field"
        assert exc.value.path == "/record_id"

    def test_create_rejects_bad_timestamp(self, sample_origin: Origin) -> None:
        for bad in ("2026-01-19T10:30:00Z", "2026-02-30T10:30:00.000Z", 20260119):
            with pytest.raises(CPLRecordError) as exc:
                CPLRecord.create(
                    origin=sample_origin,
                    transformation=_minimal_transformation(),
                    content=CONTENT,
                    timestamp_utc=bad,  # type: ignore[arg-type]
                )
            assert exc.value.code == "invalid_timestamp"

    def test_create_accepts_valid_fixed_inputs(self, sample_origin: Origin) -> None:
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content=CONTENT,
            record_id="cpl:550e8400-e29b-41d4-a716-446655440000",
            timestamp_utc="2026-01-19T10:30:00.000Z",
            extensions={"x-acme-note": {"n": 1}},
        )
        assert record.record_id == "cpl:550e8400-e29b-41d4-a716-446655440000"
        assert record.timestamp_utc == "2026-01-19T10:30:00.000Z"
        assert record.extensions == {"x-acme-note": {"n": 1}}

    def test_create_rejects_bad_extensions(self, sample_origin: Origin) -> None:
        # The empty object at /extensions, a malformed member name at its own
        # pointer /extensions/<key> (CPL 6.2), as validate_record reports it.
        for bad, path in (
            ({}, "/extensions"),
            ({"acme": 1}, "/extensions/acme"),
            ({"x-acme": 1}, "/extensions/x-acme"),
        ):
            with pytest.raises(CPLRecordError) as exc:
                CPLRecord.create(
                    origin=sample_origin,
                    transformation=_minimal_transformation(),
                    content=CONTENT,
                    extensions=bad,
                )
            assert exc.value.code == "invalid_field"
            assert exc.value.path == path

    def test_record_id_uniqueness(self, sample_origin: Origin) -> None:
        ids = {
            CPLRecord.create(
                origin=sample_origin,
                transformation=_minimal_transformation(),
                content=f"Content {i}",
            ).record_id
            for i in range(10)
        }
        assert len(ids) == 10
        assert all(CPL_ID_PATTERN.fullmatch(i) for i in ids)


class TestContentHash:
    """content_hash comes from pel.content_hash (PEL 3.2)."""

    def test_content_hash_matches_pel(self, sample_origin: Origin) -> None:
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content="Test content for hashing",
        )
        assert record.integrity.content_hash == pel.content_hash("Test content for hashing")

    def test_empty_content_is_empty_hash(self, sample_origin: Origin) -> None:
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content="",
        )
        assert record.integrity.content_hash == EMPTY_HASH

    def test_bytes_content(self, sample_origin: Origin) -> None:
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content=b"\x00\x01raw",
        )
        assert record.integrity.content_hash == pel.content_hash(b"\x00\x01raw")


class TestLinkage:
    """Chaining is expressed through input_refs (CPL 3.3, 3.7)."""

    def test_parent_chain(self, sample_chain: list[CPLRecord]) -> None:
        record1, record2, record3 = sample_chain
        assert record1.input_refs == ()
        assert record2.input_refs == (InputRef.for_record(record1),)
        assert record3.input_refs == (InputRef.for_record(record2),)

    def test_multiple_parents(self, sample_origin: Origin) -> None:
        parent1 = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content="Parent 1",
        )
        parent2 = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content="Parent 2",
        )
        child = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content="Child",
            parent_records=(parent1, parent2),
        )
        assert child.input_refs == (
            InputRef.for_record(parent1),
            InputRef.for_record(parent2),
        )

    def test_parent_ref_uses_record_hash(self, sample_origin: Origin) -> None:
        parent = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content="Parent",
        )
        child = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content="Child",
            parent_records=(parent,),
        )
        ref = child.input_refs[0]
        assert ref.ref_type is RefType.CPL_RECORD
        assert ref.ref_id == parent.record_id
        assert ref.hash == parent.integrity.record_hash


class TestSerialization:
    """to_dict / to_json / from_dict round-trips."""

    def test_serialization_roundtrip(self, sample_record: CPLRecord) -> None:
        restored = CPLRecord.from_dict(sample_record.to_dict())
        assert restored == sample_record
        assert restored.cpl_version == "0.2"
        assert restored.record_id == sample_record.record_id
        assert restored.timestamp_utc == sample_record.timestamp_utc
        assert restored.origin.producer_type == sample_record.origin.producer_type
        assert restored.transformation.operation == sample_record.transformation.operation
        assert restored.transformation.parameters_hash == (
            sample_record.transformation.parameters_hash
        )
        assert restored.transformation.system_prompt_hash == (
            sample_record.transformation.system_prompt_hash
        )
        assert restored.integrity.content_hash == sample_record.integrity.content_hash
        assert len(restored.input_refs) == len(sample_record.input_refs)

    def test_json_roundtrip(self, sample_record: CPLRecord) -> None:
        restored = CPLRecord.from_json(sample_record.to_json())
        assert restored == sample_record
        assert restored.record_id == sample_record.record_id
        assert restored.integrity.content_hash == sample_record.integrity.content_hash

    def test_canonical_json_matches_pel(self, sample_record: CPLRecord) -> None:
        assert sample_record.to_json().encode("utf-8") == pel.canonicalize(sample_record.to_dict())

    def test_to_dict_structure(self, sample_record: CPLRecord) -> None:
        data = sample_record.to_dict()
        for key in (
            "cpl_version",
            "record_id",
            "timestamp_utc",
            "origin",
            "input_refs",
            "transformation",
            "integrity",
            "context",
        ):
            assert key in data
        for key in (
            "producer_type",
            "producer_id",
            "producer_version",
            "execution_environment",
        ):
            assert key in data["origin"]
        assert "content_hash" in data["integrity"]
        assert "record_hash" in data["integrity"]

    def test_optional_members_absent_when_not_present(self, sample_origin: Origin) -> None:
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content=CONTENT,
        )
        data = record.to_dict()
        assert "context" not in data
        assert "extensions" not in data
        assert "parameters" not in data["transformation"]
        assert "system_prompt_hash" not in data["transformation"]
        assert "input_hash" not in data["transformation"]
        assert "hash_alg" not in data["transformation"]
        assert "description" not in data["transformation"]
        assert "signature" not in data["integrity"]

    def test_to_json_indent(self, sample_record: CPLRecord) -> None:
        pretty = sample_record.to_json(indent=2)
        assert json.loads(pretty) == sample_record.to_dict()
        assert "\n" in pretty

    def test_to_dict_returns_fresh_containers(self, sample_record: CPLRecord) -> None:
        data = sample_record.to_dict()
        data["transformation"]["parameters"]["x"] = 1
        data["input_refs"].append({"ref_type": "user_input", "ref_id": "z", "hash": EMPTY_HASH})
        data["context"]["models_used"].append("mutated")
        data["extensions"] = {"x-acme-mutated": 1}
        assert sample_record.to_dict() == json.loads(sample_record.to_json())

    def test_unknown_members_roundtrip(self, sample_record: CPLRecord) -> None:
        data = copy.deepcopy(sample_record.to_dict())
        data["x_top"] = {"a": [1, 2.5, None, True]}
        data["origin"]["zz"] = 1
        data["input_refs"][0]["note"] = "n"
        data["transformation"]["foo"] = [True]
        data["context"]["bar"] = {}
        data["context"]["datasets"] = []
        data["integrity"]["baz"] = "q"
        restored = CPLRecord.from_dict(data)
        assert restored.to_dict() == data
        assert restored.unknown_fields == {"x_top": {"a": [1, 2.5, None, True]}}

    def test_extensions_roundtrip(self, sample_origin: Origin) -> None:
        extensions = {
            "x-hcpl-retroactive": {"source": "git+board", "recorded_at": "2026-01-20T09:00:00.000Z"}
        }
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content=CONTENT,
            extensions=extensions,
        )
        data = record.to_dict()
        assert data["extensions"] == extensions
        assert CPLRecord.from_dict(data).extensions == extensions

    def test_empty_context_roundtrip(self, sample_origin: Origin) -> None:
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content=CONTENT,
        )
        # An absent context is omitted from the serialization.
        assert "context" not in record.to_dict()
        data = copy.deepcopy(record.to_dict())
        data["context"] = {}
        restored = CPLRecord.from_dict(data)
        assert restored.to_dict() == data
        assert restored.context is not None


class TestSignatureSerialization:
    """Signature members (including legacy blocks) round-trip."""

    def test_signature_round_trips_all_members(self, sample_record: CPLRecord) -> None:
        signature = Signature(
            algorithm="ed25519",
            key_id="ed25519:" + "A" * 43,
            signer_id="example-signer",
            signed_at="2026-01-19T10:30:00.250Z",
            value="c29tZS1zaWc",
            timestamp_token="A" * 64,
        )
        signed = sample_record.with_signature(signature)
        assert signed.integrity.signature is signature
        data = signed.to_dict()
        assert data["integrity"]["signature"] == {
            "algorithm": "ed25519",
            "key_id": "ed25519:" + "A" * 43,
            "signer_id": "example-signer",
            "signed_at": "2026-01-19T10:30:00.250Z",
            "value": "c29tZS1zaWc",
            "timestamp_token": "A" * 64,
        }
        restored = CPLRecord.from_dict(data)
        assert restored.integrity.signature == signature

    def test_legacy_signature_block_attaches_via_dict(self, sample_record: CPLRecord) -> None:
        legacy = {
            "algorithm": "ed25519",
            "signer_id": "s",
            "key_id": "ed25519:x",
            "x-extra": [],
            "value": "v",
            "signed_at": "2026-01-01T00:00:00Z",
        }
        signed = sample_record.with_signature(legacy)
        data = signed.to_dict()
        assert data["integrity"]["signature"] == legacy
        # The record hash is unchanged by attaching a signature.
        assert signed.integrity.record_hash == sample_record.integrity.record_hash

    def test_with_signature_signature_object_preserved(self, sample_record: CPLRecord) -> None:
        signature = Signature(
            algorithm="ed25519",
            key_id="ed25519:" + "A" * 43,
            signer_id="s",
            signed_at="2026-01-19T10:30:00.250Z",
            value="v",
        )
        signed = sample_record.with_signature(signature)
        assert signed.integrity.signature == signature
        assert signed.record_id == sample_record.record_id


class TestGetCoordinate:
    """get_coordinate() -> (cpl_version, record_id, record_hash)."""

    def test_get_coordinate(self, sample_record: CPLRecord) -> None:
        coord = sample_record.get_coordinate()
        assert coord == (
            "0.2",
            sample_record.record_id,
            sample_record.integrity.record_hash,
        )

    def test_coordinate_id_format(self, sample_record: CPLRecord) -> None:
        assert CPL_ID_PATTERN.fullmatch(sample_record.get_coordinate()[1])

    def test_coordinate_hash_format(self, sample_record: CPLRecord) -> None:
        assert HASH_PATTERN.fullmatch(sample_record.get_coordinate()[2])


class TestVerifyIntegrity:
    """verify_integrity() checks content against content_hash."""

    def test_valid(self, sample_origin: Origin) -> None:
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content="Original content",
        )
        assert record.verify_integrity("Original content") is True
        assert record.verify_integrity(b"Original content") is True

    def test_tampered(self, sample_origin: Origin) -> None:
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content="Original content",
        )
        assert record.verify_integrity("Modified content") is False

    def test_whitespace_sensitive(self, sample_origin: Origin) -> None:
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content="Content with spaces",
        )
        assert record.verify_integrity("Content  with spaces") is False
        assert record.verify_integrity(" Content with spaces") is False

    def test_unicode(self, sample_origin: Origin) -> None:
        content = "Unicode content: \u4e2d\u6587"
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content=content,
        )
        assert record.verify_integrity(content) is True
        assert record.verify_integrity("Unicode content: different") is False

    def test_verify_record_hash(self, sample_record: CPLRecord) -> None:
        assert sample_record.verify_record_hash() is True
        data = sample_record.to_dict()
        data["origin"]["producer_id"] = "someone-else"
        tampered = CPLRecord.from_dict(data)
        assert tampered.verify_record_hash() is False


class TestFromDictErrors:
    """Structural errors use the CPL 6.3 codes (CPL 6.1)."""

    @pytest.fixture
    def record_a(self) -> dict[str, Any]:
        """A full valid record dict."""
        record = CPLRecord.create(
            origin=_test_origin(),
            transformation=_minimal_transformation(),
            content=CONTENT,
        )
        return record.to_dict()

    def test_not_a_dict(self) -> None:
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.from_dict([1, 2, 3])  # type: ignore[arg-type]
        assert _code(exc.value) == ("invalid_field", "")

    def test_unsupported_version(self, record_a: dict[str, Any]) -> None:
        data = dict(record_a, cpl_version="0.1")
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.from_dict(data)
        assert _code(exc.value) == ("unsupported_version", "/cpl_version")

    def test_missing_members(self, record_a: dict[str, Any]) -> None:
        for key in (
            "record_id",
            "timestamp_utc",
            "origin",
            "input_refs",
            "transformation",
            "integrity",
        ):
            data = dict(record_a)
            del data[key]
            with pytest.raises(CPLRecordError) as exc:
                CPLRecord.from_dict(data)
            assert _code(exc.value) == ("missing_field", f"/{key}")

    def test_missing_nested_members(self, record_a: dict[str, Any]) -> None:
        for path, key in (
            (("origin",), "producer_id"),
            (("integrity",), "record_hash"),
            (("integrity",), "content_hash"),
            (("transformation",), "parameters_hash"),
        ):
            data = copy.deepcopy(record_a)
            target = data
            for part in path:
                target = target[part]
            del target[key]
            with pytest.raises(CPLRecordError) as exc:
                CPLRecord.from_dict(data)
            assert _code(exc.value) == ("missing_field", "/" + "/".join(path) + "/" + key)

    def test_bad_producer_type(self, record_a: dict[str, Any]) -> None:
        for bad in ("robot", "x-acme", "X-a-b", "Local_llm", "x-acme-", 5, None):
            data = copy.deepcopy(record_a)
            data["origin"]["producer_type"] = bad
            with pytest.raises(CPLRecordError) as exc:
                CPLRecord.from_dict(data)
            assert _code(exc.value) == ("invalid_field", "/origin/producer_type")

    def test_bad_execution_environment_extension(self, record_a: dict[str, Any]) -> None:
        data = copy.deepcopy(record_a)
        data["origin"]["execution_environment"] = "x-acme-edge"
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.from_dict(data)
        assert _code(exc.value) == ("invalid_field", "/origin/execution_environment")

    def test_bad_ref_type(self, sample_origin: Origin) -> None:
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content=CONTENT,
            input_refs=(InputRef.for_content(RefType.USER_INPUT, "u-1", "d"),),
        )
        data = record.to_dict()
        data["input_refs"][0]["ref_type"] = "blob"
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.from_dict(data)
        assert _code(exc.value) == ("invalid_field", "/input_refs/0/ref_type")

    def test_bad_hashes(self, record_a: dict[str, Any]) -> None:
        for path, key in (
            (("integrity",), "content_hash"),
            (("transformation",), "parameters_hash"),
        ):
            data = copy.deepcopy(record_a)
            target = data
            for part in path:
                target = target[part]
            target[key] = "sha256:" + "A" * 64
            with pytest.raises(CPLRecordError) as exc:
                CPLRecord.from_dict(data)
            assert _code(exc.value) == ("invalid_field", "/" + "/".join(path) + "/" + key)

    def test_bad_timestamps(self, record_a: dict[str, Any]) -> None:
        bad = [
            "2026-01-19T10:30:00Z",
            "2026-01-19T10:30:00.000+00:00",
            "2026-01-19 10:30:00.000Z",
            "2026-01-19T10:30:00.0000Z",
            "2026-02-30T10:30:00.000Z",
            "2026-01-19T10:30:60.000Z",
            "2026-01-19t10:30:00.000z",
            "2026-01-19T24:00:00.000Z",
            "2026-13-01T00:00:00.000Z",
        ]
        for ts in bad:
            data = copy.deepcopy(record_a)
            data["timestamp_utc"] = ts
            with pytest.raises(CPLRecordError) as exc:
                CPLRecord.from_dict(data)
            assert _code(exc.value) == ("invalid_timestamp", "/timestamp_utc")

    def test_leap_second_rejected(self, record_a: dict[str, Any]) -> None:
        data = copy.deepcopy(record_a)
        data["timestamp_utc"] = "2026-01-19T10:30:59.000Z"
        assert CPLRecord.from_dict(data).timestamp_utc == data["timestamp_utc"]
        data = copy.deepcopy(record_a)
        data["timestamp_utc"] = "2026-01-19T10:30:60.000Z"
        with pytest.raises(CPLRecordError):
            CPLRecord.from_dict(data)

    def test_duplicate_input_refs(self, sample_origin: Origin) -> None:
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content=CONTENT,
            input_refs=(InputRef.for_content(RefType.USER_INPUT, "u-1", "d"),),
        )
        data = record.to_dict()
        data["input_refs"] = [data["input_refs"][0], dict(data["input_refs"][0])]
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.from_dict(data)
        assert exc.value.code == "duplicate_input_ref"

    def test_empty_extensions(self, record_a: dict[str, Any]) -> None:
        data = copy.deepcopy(record_a)
        data["extensions"] = {}
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.from_dict(data)
        assert _code(exc.value) == ("invalid_field", "/extensions")

    @pytest.mark.parametrize(
        ("extensions", "path"),
        [
            ({"acme": 1}, "/extensions/acme"),
            ({"x-acme": 1}, "/extensions/x-acme"),
            ({"x-acme-ok": 1, "BAD": 2}, "/extensions/BAD"),
            # the first malformed name in document order (UTF-16 code units)
            ({"zeta": 1, "Zeta": 2, "alpha": 3}, "/extensions/Zeta"),
            # RFC 6901 escaping of the member name
            ({"a/b~c": 1}, "/extensions/a~1b~0c"),
        ],
    )
    def test_malformed_extension_key_path_matches_validator(
        self, record_a: dict[str, Any], extensions: dict[str, Any], path: str
    ) -> None:
        # record.from_dict reports the member's own pointer, exactly as
        # validator.validate_record does (CPL 6.2), not the parent /extensions.
        from hornet_cpl.validator import validate_record

        data = copy.deepcopy(record_a)
        data["extensions"] = extensions
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.from_dict(data)
        assert _code(exc.value) == ("invalid_field", path)
        report = validate_record(data).to_dict()
        assert (report["error_code"], report["error_path"]) == ("invalid_field", path)


class TestFromJsonErrors:
    """Strict JSON parsing (PEL 2.2)."""

    @pytest.fixture
    def record_a(self) -> str:
        record = CPLRecord.create(
            origin=_test_origin(),
            transformation=_minimal_transformation(),
            content=CONTENT,
        )
        return record.to_json()

    def test_invalid_json(self, record_a: str) -> None:
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.from_json(record_a[:-1])  # drop the final '}'
        assert exc.value.code == "invalid_json"

    def test_duplicate_key(self, record_a: str) -> None:
        text = record_a.replace("{", '{"cpl_version": "0.2",', 1)
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.from_json(text)
        assert exc.value.code == "duplicate_key"

    def test_number_not_finite(self, record_a: str) -> None:
        text = record_a[:-1] + ',"n":NaN}'
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.from_json(text)
        assert exc.value.code == "number_not_finite"

    def test_bytes_input(self, record_a: str) -> None:
        record = CPLRecord.from_json(record_a.encode("utf-8"))
        assert record.cpl_version == "0.2"

    def test_invalid_utf8(self) -> None:
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.from_json(b"\xff\xfe{")
        assert exc.value.code == "invalid_json"


class TestSpecAlignment:
    """Spec alignment fixes (CPL 3.2, 6.3, PEL 2.2/2.5, 3.4)."""

    @pytest.fixture
    def record_a(self) -> dict[str, Any]:
        """A full valid record dict."""
        record = CPLRecord.create(
            origin=_test_origin(),
            transformation=_minimal_transformation(),
            content=CONTENT,
        )
        return record.to_dict()

    def test_from_dict_origin_missing_members(self, record_a: dict[str, Any]) -> None:
        """CPL 3.2: missing origin members are missing_field at their path."""
        for key in ("producer_type", "execution_environment"):
            data = copy.deepcopy(record_a)
            del data["origin"][key]
            with pytest.raises(CPLRecordError) as exc:
                CPLRecord.from_dict(data)
            assert _code(exc.value) == ("missing_field", f"/origin/{key}")

    def test_from_dict_origin_present_invalid_members(self, record_a: dict[str, Any]) -> None:
        """CPL 3.2: a present but invalid origin member stays invalid_field."""
        for key, bad in (
            ("producer_type", "robot"),
            ("producer_type", None),
            ("execution_environment", "x-acme-env"),
            ("execution_environment", None),
        ):
            data = copy.deepcopy(record_a)
            data["origin"][key] = bad
            with pytest.raises(CPLRecordError) as exc:
                CPLRecord.from_dict(data)
            assert _code(exc.value) == ("invalid_field", f"/origin/{key}")

    def test_from_json_pel_codes_in_rank_order(self, record_a: dict[str, Any]) -> None:
        """PEL 2.5: every parse code is reported in rank order with path ""."""
        text = CPLRecord.from_dict(record_a).to_json()
        esc = chr(92)
        cases = [
            (text[:-1] + ',"n":1e400}', "number_not_finite"),
            (text[:-1] + ',"n":-Infinity}', "number_not_finite"),
            ('{"a":NaN,"a":1}', "duplicate_key"),
            ('{"a":{"b":1,"b":2},x}', "invalid_json"),
            (text.replace("test-producer", esc + "ud800"), "lone_surrogate"),
            ("[" * 257 + "]" * 257, "limit_exceeded"),
            ("[" * 257 + "NaN" + "]" * 257, "limit_exceeded"),
            (chr(0xFEFF) + text, "invalid_json"),
            ("[" * 100000, "invalid_json"),
            ("[" * 100000 + "]" * 100000, "limit_exceeded"),
            ("", "invalid_json"),
        ]
        for raw, code in cases:
            for payload in (raw, raw.encode("utf-8")):
                with pytest.raises(CPLRecordError) as exc:
                    CPLRecord.from_json(payload)
                assert (exc.value.code, exc.value.path) == (code, "")

    def test_from_json_integer_out_of_range(self, record_a: dict[str, Any]) -> None:
        """PEL 2.5: an integer literal of 2**53 is integer_out_of_range."""
        text = CPLRecord.from_dict(record_a).to_json()
        big = text.replace('"0.2"', "9007199254740992")
        for payload in (big, big.encode("utf-8")):
            with pytest.raises(CPLRecordError) as exc:
                CPLRecord.from_json(payload)
            assert (exc.value.code, exc.value.path) == ("integer_out_of_range", "")
        # A str that cannot be UTF-8 encoded is invalid_json.
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.from_json(text.replace("test-producer", "\ud800"))
        assert (exc.value.code, exc.value.path) == ("invalid_json", "")
        # Bytes that are not valid UTF-8 are invalid_json.
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.from_json(b"\xff\xfe{")
        assert (exc.value.code, exc.value.path) == ("invalid_json", "")

    def test_with_signature_keeps_dict_exactly(self, record_a: dict[str, Any]) -> None:
        """PEL 2.3: an attached signature dict round-trips member for member."""
        record = CPLRecord.from_dict(record_a)
        legacy = {
            "algorithm": "ed25519",
            "signer_id": "s",
            "x-extra": [],
            "value": "abc",
            "signed_at": "2026-01-19T10:30:00.000Z",
        }
        with_nulls = dict(legacy, key_id=None, timestamp_token=None)
        assert record.with_signature(legacy).to_dict()["integrity"]["signature"] == legacy
        assert record.with_signature(with_nulls).to_dict()["integrity"]["signature"] == (with_nulls)
        assert record.with_signature({}).to_dict()["integrity"]["signature"] == {}
        assert record.with_signature(legacy).integrity.record_hash == record.integrity.record_hash
        assert "signature" not in record.to_dict()["integrity"]
        # A Signature object attached via with_signature is unchanged too.
        signature = Signature(
            algorithm="ed25519",
            key_id="ed25519:" + "A" * 43,
            signer_id="s",
            signed_at="2026-01-19T10:30:00.000Z",
            value="c2ln",
        )
        signed = record.with_signature(signature)
        assert signed.integrity.signature == signature
        # The object's explicit None member serializes as JSON null.
        assert signed.to_dict()["integrity"]["signature"]["timestamp_token"] is None

    def test_create_hashes_exactly_what_it_stores(self, sample_origin: Origin) -> None:
        """PEL 3.4: record_hash covers to_dict() including unknown members."""
        origin = Origin(
            "tool",
            "t",
            "1",
            ExecutionEnvironment.LOCAL,
            unknown_fields={"x_note": [1, {"y": None}]},
        )
        transformation = Transformation(Operation.PLAN, EMPTY_HASH, unknown_fields={"zz": 1})
        context = Context(
            models_used=("m",),
            provider_refs=(ProviderRef("p", "r", unknown_fields={"q": 2}),),
            unknown_fields={"k": {}},
        )
        ref = InputRef("document", "d", pel.content_hash("x"), unknown_fields={"n": None})
        record = CPLRecord.create(
            origin=origin,
            transformation=transformation,
            content="c",
            input_refs=(ref,),
            context=context,
            extensions={"x-acme-a": 1},
        )
        data = record.to_dict()
        assert data["origin"]["x_note"] == [1, {"y": None}]
        assert data["transformation"]["zz"] == 1
        assert data["input_refs"][0]["n"] is None
        assert record.verify_record_hash()
        assert data["integrity"]["record_hash"] == pel.record_hash(data)

    def test_duplicate_input_ref_paths(self, sample_origin: Origin) -> None:
        """CPL 6.3: the path is /input_refs/<j>, the first repeat index."""
        record = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content=CONTENT,
            input_refs=(InputRef.for_content(RefType.USER_INPUT, "a", "data-a"),),
        )
        base = record.to_dict()
        ref_a = base["input_refs"][0]
        ref_b = dict(ref_a, ref_id="b", hash=pel.content_hash("data-b"))
        for entries, path in (
            ([ref_a, ref_b, ref_b, ref_a], "/input_refs/2"),
            ([ref_a, ref_a], "/input_refs/1"),
        ):
            data = copy.deepcopy(base)
            data["input_refs"] = [dict(entry) for entry in entries]
            with pytest.raises(CPLRecordError) as exc:
                CPLRecord.from_dict(data)
            assert (exc.value.code, exc.value.path) == ("duplicate_input_ref", path)

        a = InputRef.for_content(RefType.USER_INPUT, "a", "data-a")
        b = InputRef.for_content(RefType.USER_INPUT, "b", "data-b")
        c = InputRef.for_content(RefType.DOCUMENT, "c", "data-c")
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.create(
                origin=sample_origin,
                transformation=_minimal_transformation(),
                content=CONTENT,
                input_refs=(a, b, c, a),
            )
        assert (exc.value.code, exc.value.path) == ("duplicate_input_ref", "/input_refs/3")
        # A parent record listed again in input_refs is a repeat at its
        # position in the final list (parent references come first).
        parent = CPLRecord.create(
            origin=sample_origin,
            transformation=_minimal_transformation(),
            content="Parent",
        )
        with pytest.raises(CPLRecordError) as exc:
            CPLRecord.create(
                origin=sample_origin,
                transformation=_minimal_transformation(),
                content=CONTENT,
                parent_records=(parent,),
                input_refs=(InputRef.for_record(parent),),
            )
        assert (exc.value.code, exc.value.path) == ("duplicate_input_ref", "/input_refs/1")


class TestFrozen:
    """The record model is immutable."""

    @pytest.mark.parametrize(
        "attribute",
        ["cpl_version", "record_id", "timestamp_utc", "origin", "transformation"],
    )
    def test_cplrecord_is_frozen(self, sample_record: CPLRecord, attribute: str) -> None:
        with pytest.raises(AttributeError):
            setattr(sample_record, attribute, None)

    def test_blocks_are_frozen(self, sample_record: CPLRecord) -> None:
        for block in (
            sample_record.origin,
            sample_record.transformation,
            sample_record.integrity,
            sample_record.input_refs[0],
            sample_record.context,
        ):
            assert block is not None
            attribute = dataclasses.fields(type(block))[0].name
            with pytest.raises(AttributeError):
                setattr(block, attribute, None)
