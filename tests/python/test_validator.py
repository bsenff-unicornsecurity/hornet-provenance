"""Tests for the CPL v0.2 record validator (hornet_cpl.validator).

Exercises PEL sections 2.2, 2.5, 3.4, 5.2 and 5.3 and CPL sections 3.1 to
3.9 against the literal values printed in docs/specs/CPL.md and
docs/specs/PEL.md (read at run time from the repository). Includes a seeded
stdlib fuzz over 3000 documents.
"""

import copy
import json
import random
import re
from datetime import datetime, timezone
from functools import reduce
from pathlib import Path
from typing import Any

import pytest

from hornet_cpl import pel, signing, trust, validator

REPO_ROOT = Path(__file__).resolve().parents[2]
_FENCE = "```"

CPL_TEXT = (REPO_ROOT / "docs" / "specs" / "CPL.md").read_text(encoding="utf-8")
PEL_TEXT = (REPO_ROOT / "docs" / "specs" / "PEL.md").read_text(encoding="utf-8")


def _section(text: str, start: str, stop: str) -> str:
    """Return the spec section between two ``###`` headers."""
    return text.split("### " + start)[1].split("### " + stop)[0]


def _json_blocks(text: str, start: str, stop: str) -> list[str]:
    """Return the fenced json blocks of one spec section, in order."""
    return re.findall(_FENCE + "json\n(.*?)" + _FENCE, _section(text, start, stop), re.S)


EXAMPLES = [json.loads(block) for block in _json_blocks(CPL_TEXT, "3.8", "3.9")]
KEY_FILE = _json_blocks(PEL_TEXT, "5.1", "5.2")[0]
KEY_STORE = trust.load_key_file(KEY_FILE)
KEY_BYTES = KEY_FILE.encode()
KEY_ID = json.loads(KEY_FILE)[0]["key_id"]
CONTENT = "Release 0.2 binds every input by hash."
ZERO_HASH = "sha256:" + "0" * 64
HMAC_ZERO = "hmac-sha256:" + "0" * 64

BASE = copy.deepcopy(EXAMPLES[0])
UNSIGNED = copy.deepcopy(BASE)
del UNSIGNED["integrity"]["signature"]


def _get(record: Any, path: list[Any]) -> Any:
    """Walk *path* into *record* and return the node."""
    node = record
    for key in path:
        node = node[key]
    return node


def _set(record: Any, path: list[Any], value: Any, base: Any = None) -> Any:
    """Set *path* in a deep copy and return the copy.

    Missing intermediate objects are created; when *base* is given it is
    copied instead of *record* (which then only documents the starting
    point), so edits can be stacked.
    """
    record = copy.deepcopy(base if base is not None else record)
    node = record
    for key in path[:-1]:
        if isinstance(node, list):
            node = node[key]
        else:
            if key not in node or not isinstance(node[key], (dict, list)):
                node[key] = {}
            node = node[key]
    node[path[-1]] = value
    return record


def _drop(record: Any, path: list[Any]) -> Any:
    """Delete *path* from a deep copy of *record* and return the copy."""
    record = copy.deepcopy(record)
    node = record
    for key in path[:-1]:
        node = node[key]
    del node[path[-1]]
    return record


def _repair(record: Any, keep_signature: bool = False) -> Any:
    """Recompute parameters_hash and record_hash of a deep copy."""
    record = copy.deepcopy(record)
    transformation = record.get("transformation")
    if isinstance(transformation, dict) and isinstance(transformation.get("parameters"), dict):
        transformation["parameters_hash"] = pel.parameters_hash(transformation["parameters"])
    integrity = record.get("integrity")
    if isinstance(integrity, dict):
        if not keep_signature:
            integrity.pop("signature", None)
        integrity["record_hash"] = pel.record_hash(record)
    return record


def _codes(value: Any) -> set[str]:
    """Return the codes of the findings of a record-model check."""
    return {finding.code for finding in validator.check_record_model(value)}


def _report(record: Any, trust: Any = KEY_BYTES) -> dict[str, Any]:
    """Return the to_dict result of validating *record* against trust."""
    return validator.validate_record(record, trust).to_dict()


def _error_code(record: Any, trust: Any = KEY_BYTES) -> str | None:
    code: str | None = _report(record, trust)["error_code"]
    return code


def _expected(record: Any, path: list[Any]) -> Any:
    return _get(record, path)


class TestPublicApi:
    def test_public_api_surface(self) -> None:
        assert set(validator.__all__) == {
            "CODE_ORDER",
            "CPLValidator",
            "PARSE_CODES",
            "REGISTERED_EXTENSIONS",
            "ValidationReport",
            "check_record_model",
            "check_value",
            "document_order_key",
            "load_trust",
            "parse_strict",
            "pointer",
            "validate_record",
            "validate_record_bytes",
        }
        assert validator.PARSE_CODES == (
            "invalid_json",
            "limit_exceeded",
            "duplicate_key",
            "number_not_finite",
            "integer_out_of_range",
            "lone_surrogate",
        )
        assert validator.CODE_ORDER == (
            "unsupported_version",
            "missing_field",
            "unknown_field",
            "invalid_field",
            "invalid_timestamp",
            "duplicate_input_ref",
        )
        assert set(validator.REGISTERED_EXTENSIONS) == {
            "x-hcpl-retroactive",
            "x-hcpl-transition",
            "x-hcpl-relations",
            "x-hcpl-iteration",
            "x-hcpl-profile",
            "x-hcpl-release-source",
        }

    def test_report_to_dict_members_in_order(self) -> None:
        report = validator.validate_record_bytes(b"[", b"[")
        assert report.to_dict() == {
            "valid": False,
            "error_code": "invalid_key_file",
            "error_path": None,
            "record_hash": None,
            "signed": False,
            "key_id": None,
            "warnings": [],
        }
        assert list(report.to_dict()) == [
            "valid",
            "error_code",
            "error_path",
            "record_hash",
            "signed",
            "key_id",
            "warnings",
        ]

    def test_pointer_and_document_order_key(self) -> None:
        assert validator.pointer(["a", "b/c"]) == "/a/b~1c"
        assert validator.pointer(["x", "a~b"]) == "/x/a~0b"
        assert validator.pointer([]) == ""
        assert validator.document_order_key(["10", "2"]) < validator.document_order_key(["11", "2"])
        assert validator.document_order_key(["b"]) < validator.document_order_key(["c"])

    def test_validate_entry_points_never_raise(self) -> None:
        for data in (b"", b"{", b"[", "n", None, 5, object(), [object(), {1: 2}]):
            result = validator.validate_record(data, b"[").to_dict()
            assert result["valid"] is False
            assert validator.validate_record_bytes(data, b"[")

    def test_cpl_validator_dispatch(self) -> None:
        record_bytes = json.dumps(UNSIGNED).encode()
        cpl = validator.CPLValidator(trust=KEY_BYTES)
        assert cpl.trust == KEY_BYTES
        assert cpl.require_signature is False
        result = cpl.validate(record_bytes).to_dict()
        assert result["valid"] is True
        assert result["signed"] is False
        strict = validator.CPLValidator(trust=KEY_BYTES, require_signature=True)
        assert strict.require_signature is True
        assert strict.validate(json.dumps(EXAMPLES[0]).encode()).to_dict()["valid"] is True
        assert strict.validate(record_bytes).to_dict()["error_code"] == "signature_missing"
        assert validator.CPLValidator().validate(record_bytes).to_dict()["valid"] is True


class TestKeyFileStrictness:
    def test_only_json_whitespace_surrounds_the_key_file(self) -> None:
        assert len(trust.load_key_file(" \t\r\n" + KEY_FILE + "\n")) == 1
        for text_str in (KEY_FILE + " ", " " + KEY_FILE, "\x0c" + KEY_FILE):
            with pytest.raises(signing.InvalidKeyFileError):
                trust.load_key_file(text_str)

    def test_null_signer_id_is_rejected(self) -> None:
        entry = json.loads(KEY_FILE)[0]
        entry["signer_id"] = None
        with pytest.raises(signing.InvalidKeyFileError):
            trust.load_key_file(json.dumps([entry]))
        del entry["signer_id"]
        assert trust.load_key_file(json.dumps([entry])).get(KEY_ID) is not None


class TestParseStrict:
    def test_accepts_spec_examples_and_whitespace(self) -> None:
        assert validator.parse_strict(_json_blocks(CPL_TEXT, "3.8", "3.9")[0]) == EXAMPLES[0]
        assert validator.parse_strict(json.dumps(EXAMPLES[1])) == EXAMPLES[1]
        assert validator.parse_strict(b" [1.0,-0,1e21] ") == [1.0, 0, 1e21]
        assert validator.parse_strict("[]") == []

    def test_rejects_invalid_json(self) -> None:
        bad = (
            b"",
            b" ",
            b"x",
            b"{]}",
            b"[01]",
            b"[-NaN]",
            b'{"a":1,}',
            b'{"a":1 2}',
            b"\xff",
            b"\xef\xbb\xbf[]",
        )
        for text in bad:
            with pytest.raises(signing.PELError) as raised:
                validator.parse_strict(text)
            assert raised.value.code == "invalid_json"
            assert raised.value.path == ""
        # PEL 2.2 rule 1: only space, tab, LF and CR may surround the text.
        for text_str in ("\x0c1", "1  ", "[1] ", "\x0c[1]", " 1", "[1]\x0b"):
            with pytest.raises(signing.PELError) as raised:
                validator.parse_strict(text_str)
            assert raised.value.code == "invalid_json"
        assert validator.parse_strict(" \t\r\n[1] \t\r\n") == [1]
        # A raw control character in a string is rule 1 and outranks the depth limit.
        with pytest.raises(signing.PELError) as raised:
            validator.parse_strict("[" * 257 + '"\x01"' + "]" * 257)
        assert raised.value.code == "invalid_json"
        with pytest.raises(signing.PELError):
            validator.parse_strict(b"[]x")
        with pytest.raises(signing.PELError):
            validator.parse_strict(object())  # type: ignore[arg-type]

    def test_non_finite_tokens_are_a_parse_code(self) -> None:
        for text in (b"[NaN]", b"[Infinity]", b"[-Infinity]", b"[1e400]"):
            with pytest.raises(signing.PELError) as raised:
                validator.parse_strict(text)
            assert raised.value.code == "number_not_finite"
            assert raised.value.path == ""
        assert validator.check_value([float("nan")]) == "number_not_finite"
        assert validator.check_value({"x": 1e400}) == "number_not_finite"

    def test_parse_code_precedence(self) -> None:
        cases = [
            (b"", "invalid_json"),
            (b"[01]", "invalid_json"),
            (b"[-NaN]", "invalid_json"),
            (b"[" * 100000, "invalid_json"),
            (b"[" * 257 + b"]" * 257, "limit_exceeded"),
            (b"[" * 100000 + b"]" * 100000, "limit_exceeded"),
            (b"[" * 257 + b"NaN" + b"]" * 257, "limit_exceeded"),
            (b'{"a":NaN,"a":1}'.replace(b"NaN", b"NaN"), "duplicate_key"),
            (b"[NaN,9007199254740992]", "number_not_finite"),
            (b"[1e400]", "number_not_finite"),
            (b'{"a":-Infinity}', "number_not_finite"),
            (
                b"[9007199254740992," + json.dumps(chr(0xD800)).encode() + b"]",
                "integer_out_of_range",
            ),
            (b"[-9007199254740992]", "integer_out_of_range"),
            (b"[" + json.dumps(chr(0xDC00)).encode() + b"]", "lone_surrogate"),
            (json.dumps({chr(0xD83D): 1}).encode(), "lone_surrogate"),
        ]
        for text, code in cases:
            with pytest.raises(signing.PELError) as raised:
                validator.parse_strict(text)
            assert raised.value.code == code, (text, code)
            assert raised.value.path == ""

    def test_value_level_rules_rank_order(self) -> None:
        cyclic: list[Any] = []
        cyclic.append(cyclic)
        deep_list: list[Any] = reduce(lambda acc, _tick: [acc], range(255), [])  # 256 levels
        cases = [
            ({"a": (1, 2)}, "invalid_json"),
            ({1: 2}, "invalid_json"),
            ({"a": b"x"}, "invalid_json"),
            ([float("nan")], "number_not_finite"),
            ({"x": float("inf")}, "number_not_finite"),
            ({"x": 2**53}, "integer_out_of_range"),
            ({"x": chr(0xD800)}, "lone_surrogate"),
            (cyclic, "limit_exceeded"),
            ([deep_list], "limit_exceeded"),
            (_set(UNSIGNED, ["extensions"], {"x-acme-d": deep_list}), "limit_exceeded"),
            (_set(BASE, ["transformation", "zz"], set()), "invalid_json"),
        ]
        for value, code in cases:
            assert validator.check_value(value) == code
            assert _error_code(value) == code
        # A top-level list within the depth limit fails the record model.
        assert validator.check_value(deep_list) is None
        assert _error_code(deep_list) == "invalid_field"


class TestRecordModel:
    def test_examples_a_and_b_are_valid_and_signed(self) -> None:
        for record in EXAMPLES:
            result = validator.validate_record(record, KEY_BYTES).to_dict()
            assert result == {
                "valid": True,
                "error_code": None,
                "error_path": None,
                "record_hash": record["integrity"]["record_hash"],
                "signed": True,
                "key_id": KEY_ID,
                "warnings": [],
            }
        assert pel.content_hash(CONTENT) == BASE["integrity"]["content_hash"]

    def test_unsigned_record_is_valid_and_unsigned(self) -> None:
        result = _report(UNSIGNED)
        assert result["valid"] is True
        assert result["signed"] is False
        assert result["key_id"] is None
        assert result["record_hash"] == UNSIGNED["integrity"]["record_hash"]

    def test_version_and_unknown_top_level_members(self) -> None:
        assert _error_code(_repair(_set(_drop(BASE, ["cpl_version"]), ["cpl_version"], "0.1"))) == (
            "unsupported_version"
        )
        assert _error_code(_repair(_drop(BASE, ["cpl_version"]))) == "unsupported_version"
        assert _error_code(_repair(_set(_drop(BASE, ["origin"]), ["zz"], 1))) == "missing_field"
        assert _error_code(_repair(_set(BASE, ["zz"], 1))) == "unknown_field"
        assert _error_code(_repair(_set(BASE, ["a/b~c"], 1))) == "unknown_field"
        assert (
            _error_code(
                _set(
                    BASE,
                    ["zz"],
                    1,
                )
            )
            == "unknown_field"
        )
        assert _get(_report(_repair(_set(BASE, ["zz"], 1))), ["error_path"]) == "/zz"

    def test_required_members_and_closed_blocks(self) -> None:
        assert _error_code(_repair(_drop(BASE, ["record_id"]))) == "missing_field"
        assert _error_code(_repair(_drop(BASE, ["origin", "producer_type"]))) == "missing_field"
        assert _error_code(_repair(_drop(BASE, ["origin", "execution_environment"]))) == (
            "missing_field"
        )
        assert _error_code(_repair(_drop(BASE, ["input_refs"]))) == "missing_field"
        assert _error_code(_repair(_set(BASE, ["origin"], []))) == "invalid_field"
        assert _error_code(_repair(_set(BASE, ["context"], None))) == "invalid_field"
        assert _error_code(_repair(_set(BASE, ["input_refs"], {}))) == "invalid_field"
        assert _error_code(_repair(_set(BASE, ["extensions"], {}))) == "invalid_field"
        assert _error_code(_repair(_set(BASE, ["transformation", "operation"], "x"))) == (
            "invalid_field"
        )
        assert _error_code(_repair(_drop(BASE, ["transformation", "operation"]))) == (
            "missing_field"
        )
        assert (
            _error_code(_repair(_set(BASE, ["transformation", "operation"], "x-acme-op"))) is None
        )
        assert _error_code(_repair(_set(BASE, ["context", "models_used"], ["a", 1]))) == (
            "invalid_field"
        )
        assert (
            _error_code(_repair(_set(BASE, ["context", "provider_refs"], [{"provider": "a"}])))
            == "missing_field"
        )
        assert (
            _error_code(
                _repair(
                    _set(
                        BASE,
                        ["context", "provider_refs"],
                        [{"provider": "a", "request_id": "r", "x": 1}],
                    )
                )
            )
            == "unknown_field"
        )

    def test_timestamps_and_record_id(self) -> None:
        for stamp in (
            "2026-02-30T10:30:00.000Z",
            "2026-01-19T10:30:60.000Z",
            "2026-13-01T00:00:00.000Z",
        ):
            assert _error_code(_repair(_set(BASE, ["timestamp_utc"], stamp))) == (
                "invalid_timestamp"
            )
        assert _error_code(_repair(_set(BASE, ["timestamp_utc"], 5))) == "invalid_field"
        assert _error_code(_repair(_set(BASE, ["record_id"], "cpl:NOPE"))) == "invalid_field"
        assert _error_code(_repair(_set(BASE, ["record_id"], "x"))) == "invalid_field"

    def test_input_ref_rules(self) -> None:
        refs = BASE["input_refs"]
        assert _error_code(_repair(_set(BASE, ["input_refs"], [refs[0]] * 3))) == (
            "duplicate_input_ref"
        )
        assert _error_code(_repair(_set(BASE, ["input_refs", 0, "ref_id"], ""))) == "invalid_field"
        assert _error_code(
            _repair(_set(BASE, ["input_refs", 0, "hash"], refs[0]["hash"].upper()))
        ) == ("invalid_field")
        assert _error_code(_repair(_set(BASE, ["input_refs", 0, "note"], "n"))) == "unknown_field"
        assert _error_code(_repair(_set(BASE, ["input_refs"], ["x"]))) == "invalid_field"
        assert _error_code(_repair(_set(BASE, ["input_refs", 0, "ref_type"], "x-acme-ref"))) is None

    def test_parameters_rules(self) -> None:
        params = ["transformation", "parameters"]
        assert _error_code(_repair(_set(BASE, params + ["temperature"], 2.5))) == "invalid_field"
        assert _error_code(_repair(_set(BASE, params + ["temperature"], True))) == "invalid_field"
        assert _error_code(_repair(_set(BASE, params + ["top_k"], 1.5))) == "invalid_field"
        assert _error_code(_repair(_set(BASE, params + ["top_k"], 3.0))) is None
        # 2**53 as a float canonicalizes to an out-of-range integer literal, so it
        # fails step 1 (PEL 2.2 rule 4) before the record model is checked.
        assert _error_code(_set(BASE, params + ["seed"], 9007199254740992.0)) == (
            "integer_out_of_range"
        )
        assert _error_code(_repair(_set(BASE, params + ["seed"], -9007199254740991))) is None
        assert _error_code(_repair(_set(BASE, params + ["frequency_penalty"], 0.5))) == (
            "unknown_field"
        )
        assert _error_code(_repair(_set(BASE, params + ["provider_specific"], []))) == (
            "invalid_field"
        )

    def test_transformation_hash_modes(self) -> None:
        t = ["transformation"]
        assert _error_code(_repair(_set(BASE, t + ["hash_alg"], "hmac-sha256"))) == "invalid_field"
        assert _error_code(_repair(_set(BASE, t + ["hash_key_id"], "k1"))) == "invalid_field"
        assert _error_code(_repair(_set(BASE, t + ["hash_alg"], "SHA256"))) == "invalid_field"
        assert _error_code(_repair(_set(BASE, t + ["hash_alg"], "sha256"))) is None
        hmac_pair = _set(
            BASE,
            t + ["system_prompt_hash"],
            HMAC_ZERO,
            _set(
                BASE,
                t + ["input_hash"],
                HMAC_ZERO,
                _set(
                    BASE,
                    t + ["hash_key_id"],
                    "k.1:a-b",
                    _set(BASE, t + ["hash_alg"], "hmac-sha256"),
                ),
            ),
        )
        assert _codes(_repair(hmac_pair)) == set()
        assert _error_code(_repair(_set(BASE, t + ["system_prompt_hash"], HMAC_ZERO))) == (
            "invalid_field"
        )
        assert _error_code(
            _repair(
                _set(
                    BASE,
                    t + ["hash_key_id"],
                    "bad key",
                )
            )
        ) == ("invalid_field")

    def test_extensions_rules(self) -> None:
        assert _error_code(_repair(_set(BASE, ["extensions"], {"bad": 1}))) == "invalid_field"
        assert _error_code(_repair(_set(BASE, ["extensions"], {"x-acme-a": 1}))) is None
        retro = ["extensions", "x-hcpl-retroactive"]
        assert _error_code(_repair(_set(BASE, retro, {"source": "s"}))) == "missing_field"
        assert (
            _error_code(_repair(_set(BASE, retro, {"source": "s", "recorded_at": "2026-01-20"})))
            == "invalid_timestamp"
        )
        assert (
            _error_code(
                _repair(
                    _set(
                        BASE,
                        retro,
                        {"source": "", "recorded_at": "2026-01-20T09:00:00.000Z", "z": 1},
                    )
                )
            )
            == "unknown_field"
        )
        assert _error_code(_repair(_set(BASE, retro, ["s"]))) == "invalid_field"

    def test_unknown_extension_warning_at_depth_256(self) -> None:
        deep: list[Any] = reduce(lambda acc, _tick: [acc], range(253), [])  # 254 levels
        record = _repair(_set(BASE, ["extensions"], {"x-acme-d": deep}))
        result = _report(record)
        assert result["valid"] is True
        assert result["warnings"] == [{"code": "unknown_extension", "path": "/extensions/x-acme-d"}]
        too_deep = _set(BASE, ["extensions"], {"x-acme-d": [deep]})
        assert _error_code(too_deep) == "limit_exceeded"


class TestPelVerification:
    def test_hash_mismatch_precedence(self) -> None:
        assert _error_code(_set(BASE, ["integrity", "record_hash"], ZERO_HASH)) == (
            "record_hash_mismatch"
        )
        assert _get(
            _report(_set(BASE, ["integrity", "record_hash"], ZERO_HASH)), ["error_path"]
        ) == ("/integrity/record_hash")
        bad_params = _set(BASE, ["transformation", "parameters_hash"], ZERO_HASH)
        assert _error_code(bad_params) == "parameters_hash_mismatch"
        assert _get(_report(bad_params), ["error_path"]) == "/transformation/parameters_hash"
        # Step 3 (parameters_hash) precedes step 4 (record_hash).
        both = _set(BASE, ["integrity", "record_hash"], ZERO_HASH)
        both = _set(both, ["transformation", "parameters_hash"], ZERO_HASH)
        assert _error_code(both) == "parameters_hash_mismatch"
        # Parameters removed with a consistent EMPTY_HASH: step 3 passes,
        # the stale record_hash then fails at step 4.
        no_params = _set(
            _drop(BASE, ["transformation", "parameters"]),
            ["transformation", "parameters_hash"],
            pel.EMPTY_HASH,
        )
        assert _error_code(no_params) == "record_hash_mismatch"
        # A stale record_hash fails at step 4 even when content is given,
        # before step 5 could compare the content hash.
        wrong_content = _set(BASE, ["integrity", "content_hash"], ZERO_HASH)
        assert _error_code(wrong_content) == "record_hash_mismatch"
        assert (
            validator.validate_record(wrong_content, KEY_BYTES, content=CONTENT.encode()).to_dict()[
                "error_code"
            ]
            == "record_hash_mismatch"
        )

    def test_content_hash_checked_only_when_content_given(self) -> None:
        # Consistent record (unsigned, hashes recomputed) with a wrong
        # content_hash: no error without content, mismatch with content.
        record = _repair(_set(UNSIGNED, ["integrity", "content_hash"], ZERO_HASH))
        assert _report(record)["error_code"] is None
        assert _report(record)["valid"] is True
        for content in (CONTENT.encode(), CONTENT, bytearray(CONTENT.encode())):
            assert (
                validator.validate_record(record, KEY_BYTES, content=content).to_dict()[
                    "error_code"
                ]
                == "content_hash_mismatch"
            )
        # Empty content hashes to EMPTY_HASH (PEL 3.2).
        empty_record = _repair(_set(UNSIGNED, ["integrity", "content_hash"], pel.EMPTY_HASH))
        assert (
            validator.validate_record(empty_record, KEY_BYTES, content=b"").to_dict()["error_code"]
            is None
        )
        assert (
            validator.validate_record(empty_record, KEY_BYTES, content=b" ").to_dict()["error_code"]
            == "content_hash_mismatch"
        )

    def test_signature_failures(self) -> None:
        sig = ["integrity", "signature"]
        good = BASE
        assert _error_code(_set(good, sig + ["algorithm"], "ecdsa-p256")) == "unsupported_algorithm"
        assert _error_code(
            _set(good, sig + ["value"], good["integrity"]["signature"]["value"] + "=")
        ) == ("malformed_signature")
        assert _error_code(_set(good, sig + ["value"], "")) == "malformed_signature"
        assert _error_code(_set(good, sig + ["key_id"], "ed25519:" + "A" * 43)) == "unknown_key"
        assert _error_code(_set(good, sig + ["signer_id"], "mallory")) == "signer_mismatch"
        value = good["integrity"]["signature"]["value"]
        flipped = value[:10] + ("A" if value[10] != "A" else "B") + value[11:]
        assert _error_code(_set(good, sig + ["value"], flipped)) == "signature_invalid"
        assert _error_code(_set(good, sig + ["signed_at"], "2026-01-19T10:30:00.251Z")) == (
            "signature_invalid"
        )

    def test_key_outside_validity_window(self) -> None:
        entry = json.loads(KEY_FILE)[0]
        store = trust.TrustStore()
        store.add(
            trust.PinnedKey(
                key_id=entry["key_id"],
                public_key=entry["public_key"],
                signer_id=entry["signer_id"],
                not_before=datetime(2030, 1, 1, tzinfo=timezone.utc),
                not_after=datetime(2030, 1, 2, tzinfo=timezone.utc),
            )
        )
        result = validator.validate_record(BASE, store).to_dict()
        assert result["valid"] is False
        assert result["error_code"] == "key_outside_validity"
        assert result["error_path"] == "/integrity/signature/signed_at"
        store2 = trust.TrustStore()
        store2.add(
            trust.PinnedKey(
                key_id=entry["key_id"],
                public_key=entry["public_key"],
                signer_id=entry["signer_id"],
                not_before=datetime(2020, 1, 1, tzinfo=timezone.utc),
                not_after=datetime(2020, 1, 2, tzinfo=timezone.utc),
            )
        )
        assert validator.validate_record(BASE, store2).to_dict()["error_code"] == (
            "key_outside_validity"
        )

    def test_trust_argument_forms(self) -> None:
        result = _report(BASE, trust=None)
        assert result["error_code"] == "unknown_key"
        assert result["error_path"] == "/integrity/signature/key_id"
        assert _report(BASE, trust=KEY_STORE)["error_code"] is None
        assert _report(BASE, trust=KEY_FILE)["error_code"] is None

        class Resolver:
            def resolve(self, key_id: str, at: Any = None) -> str | None:
                key: str | None = (
                    json.loads(KEY_FILE)[0]["public_key"] if key_id == KEY_ID else None
                )
                return key

        assert _report(BASE, trust=Resolver())["error_code"] is None
        for broken in (b"{", "[1]", 7):
            assert _report(BASE, trust=broken)["error_code"] == "invalid_key_file"
        assert (
            validator.validate_record_bytes(b"[", b"[").to_dict()["error_code"]
            == "invalid_key_file"
        )

    def test_signature_missing_only_when_required(self) -> None:
        assert _report(UNSIGNED, trust=None)["error_code"] is None
        assert (
            validator.validate_record(UNSIGNED, KEY_BYTES, require_signature=True).to_dict()[
                "error_code"
            ]
            == "signature_missing"
        )
        missing_path = validator.validate_record(
            UNSIGNED, KEY_BYTES, require_signature=True
        ).to_dict()["error_path"]
        assert missing_path == "/integrity/signature"


class TestSeededFuzz:
    """Seeded stdlib fuzz: no document may make the validator raise."""

    SEED = 20260923
    CASES = 3000

    def test_fuzz_never_raises_and_report_shape_holds(self) -> None:
        rng = random.Random(self.SEED)
        words = [
            b"{}",
            b"[]",
            b"null",
            b"true",
            b"1e400",
            b"NaN",
            b"Infinity",
            b"-Infinity",
            b'{"a":1}',
            b"[" + b"[" * 257 + b"]" * 257 + b"]",
            json.dumps(EXAMPLES[0]).encode(),
            json.dumps(UNSIGNED).encode(),
            KEY_BYTES,
            b"\xef\xbb\xbf",
            b"\x80\x81\x82",
        ]
        trust_choices = [KEY_BYTES, KEY_STORE, None, KEY_FILE, b"garbage", b"[]"]
        contents = [None, CONTENT, CONTENT.encode(), b"other"]
        report_keys = [
            "valid",
            "error_code",
            "error_path",
            "record_hash",
            "signed",
            "key_id",
            "warnings",
        ]

        def random_value(depth: int = 0) -> object:
            roll = rng.random()
            if depth > 6 or roll < 0.4:
                return rng.choice([None, True, 0, 1.5, -1, "text", 2**62, 1e300])
            if roll < 0.7:
                return {
                    rng.choice(["a", "b", "zz", "x-acme-a"]): random_value(depth + 1)
                    for _ in range(rng.randint(0, 3))
                }
            return [random_value(depth + 1) for _ in range(rng.randint(0, 3))]

        for index in range(self.CASES):
            trust_arg = rng.choice(trust_choices)
            content = rng.choice(contents)
            if index % 2 == 0:
                raw = b"".join(rng.choices(words, k=rng.randint(0, 3)))
                data = validator.validate_record_bytes(raw, trust_arg, content=content).to_dict()
            else:
                # JSON-compatible value: the bytes and value entry points
                # must agree exactly (PEL 5.3).
                value = random_value()
                raw = json.dumps(value).encode()
                data = validator.validate_record_bytes(raw, trust_arg, content=content).to_dict()
                twin = validator.validate_record(value, trust_arg, content=content).to_dict()
                assert twin == data
            assert list(data) == report_keys
            assert isinstance(data["valid"], bool)
            assert isinstance(data["signed"], bool)
            for warning in data["warnings"]:
                assert set(warning) == {"code", "path"}

    def test_fuzz_parse_strict_terminates(self) -> None:
        rng = random.Random(self.SEED + 1)
        opens = "[{"
        closes = "}]"
        for _ in range(2000):
            depth = rng.randint(0, 300)
            text = "".join(rng.choice(opens) for _ in range(depth))
            text += rng.choice(["1", "null", "NaN", "", '"x"', "{"])
            text += "".join(rng.choice(closes) for _ in range(depth))
            outcome = None
            try:
                validator.parse_strict(text.encode())
            except signing.PELError as raised:
                outcome = raised.code
            assert outcome is None or outcome in validator.PARSE_CODES


class TestNestingDepth:
    """CPL 4.4: only arrays and objects add depth; 256 is the ceiling."""

    def test_scalars_add_no_depth(self) -> None:
        assert validator.parse_strict("[" * 5 + "0" + "]" * 5, 5) == [[[[[0]]]]]
        assert validator.check_value([[[[[0]]]]], 5) is None
        with pytest.raises(signing.PELError) as raised:
            validator.parse_strict("[" * 6 + "0" + "]" * 6, 5)
        assert raised.value.code == "limit_exceeded"
        assert raised.value.path == ""
        assert validator.parse_strict('"x"', 1) == "x"
        assert validator.check_value("x", 1) is None

    def test_object_depth_counts_only_containers(self) -> None:
        assert validator.parse_strict('{"a":[1]}', 2) == {"a": [1]}
        assert validator.check_value({"a": [1]}, 2) is None
        with pytest.raises(signing.PELError) as raised:
            validator.parse_strict('{"a":[1]}', 1)
        assert raised.value.code == "limit_exceeded"
        assert validator.check_value({"a": [1]}, 1) == "limit_exceeded"

    def test_depth_256_accepted_257_rejected(self) -> None:
        accepted = "[" * 256 + "0" + "]" * 256
        assert validator.parse_strict(accepted) == json.loads(accepted)
        with pytest.raises(signing.PELError) as raised:
            validator.parse_strict("[" * 257 + "0" + "]" * 257)
        assert raised.value.code == "limit_exceeded"

    def test_max_depth_ceiling_is_a_plain_value_error(self) -> None:
        for bad in (257, 10**6, 0, True):
            with pytest.raises(ValueError) as raised:
                validator.parse_strict("[]", bad)
            assert not isinstance(raised.value, signing.PELError)
            with pytest.raises(ValueError) as raised:
                validator.check_value([], bad)
            assert not isinstance(raised.value, signing.PELError)
        assert validator.parse_strict("[]", 256) == []
        assert validator.check_value([], 256) is None


class TestInputRefMissingHash:
    """An input_refs entry without hash is missing_field, signed or not."""

    def test_missing_hash_is_missing_field_signed_and_unsigned(self) -> None:
        seed = signing.b64url_encode(
            bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        )
        entries = [
            {"ref_type": "user_input", "ref_id": "r"},
            {"ref_id": "r", "ref_type": "user_input"},
            {"ref_type": "user_input", "ref_id": "r", "zz": 1},
        ]
        for entry in entries:
            for signed in (False, True):
                record = copy.deepcopy(UNSIGNED)
                record["input_refs"] = [entry]
                record["integrity"]["record_hash"] = pel.record_hash(record)
                if signed:
                    record = signing.sign_record(
                        record, seed, "example-signer", "2026-01-19T10:30:00.250Z"
                    )
                result = validator.validate_record(record, KEY_BYTES).to_dict()
                assert result["valid"] is False
                assert result["error_code"] == "missing_field"
                assert result["error_path"] == "/input_refs/0/hash"


class TestFailClosedModelCheck:
    """A record-model check that raises must fail closed (PEL 5.2)."""

    def test_check_record_model_exception_fails_closed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def boom(_value: Any) -> None:
            raise RuntimeError("internal")

        monkeypatch.setattr(validator, "check_record_model", boom)
        for data in (BASE, json.dumps(BASE).encode()):
            report = validator.validate_record(data, KEY_BYTES).to_dict()
            assert report["valid"] is False
            assert report["error_code"] == "invalid_field"
            assert report["error_path"] == ""
