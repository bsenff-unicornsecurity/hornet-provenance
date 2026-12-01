"""Tests for the PEL hashing helpers, key identifier and nesting-depth guard.

Exercises PEL sections 3.1 to 3.6 and 4.2 against the literal values printed
in docs/specs/PEL.md and the example records of docs/specs/CPL.md section 3.8
(read at run time from the repository).
"""

import copy
import hashlib
import hmac
import json
import re
from functools import reduce
from pathlib import Path
from typing import Any

import pytest

from hornet_cpl.pel import (
    EMPTY_HASH,
    MAX_NESTING_DEPTH,
    canonicalize,
    content_hash,
    hash_bytes,
    key_id,
    parameters_hash,
    prompt_hash,
    record_hash,
)

REPO_ROOT = Path(__file__).resolve().parents[2]

EXAMPLE_A_HASH = "sha256:1fe2c6e7cccfd994168fc63c9caacb651c87e51af2634efc8a11a1288686598b"
EXAMPLE_B_HASH = "sha256:2cc6fcffb3e210324ecd972e31fa416c8c2ae8b98549cd43aaec2fcb83289832"

TEST1_PUBLIC_KEY = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
TEST1_KEY_ID = "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk"


def _cpl_examples() -> list[dict[str, Any]]:
    """Return the JSON examples of CPL.md section 3.8, in document order."""
    text = (REPO_ROOT / "docs" / "specs" / "CPL.md").read_text(encoding="utf-8")
    section = text.split("### 3.8")[1].split("### 3.9")[0]
    blocks = re.findall("```json\n(.*?)```", section, re.S)
    assert len(blocks) == 2
    return [json.loads(block) for block in blocks]


def _pel_record_hashes() -> list[str]:
    """Return the two record hashes printed in PEL.md section 3.4, in order."""
    text = (REPO_ROOT / "docs" / "specs" / "PEL.md").read_text(encoding="utf-8")
    section = text.split("### 3.4")[1].split("### 3.5")[0]
    return re.findall(r"sha256:[0-9a-f]{64}", section)


def _deep_list(levels: int) -> Any:
    """Build a nested list of the given depth holding the scalar 0."""
    initial: Any = 0
    return reduce(lambda acc, _tick: [acc], range(levels), initial)


def _deep_dict(levels: int) -> Any:
    """Build a nested dict of the given depth with one member per level."""
    initial: Any = 0
    return reduce(lambda acc, _tick: {"k": acc}, range(levels), initial)


class TestNestingDepth:
    def test_constants(self) -> None:
        assert MAX_NESTING_DEPTH == 256

    def test_max_depth_list_accepted(self) -> None:
        value = _deep_list(MAX_NESTING_DEPTH)
        assert canonicalize(value) == b"[" * MAX_NESTING_DEPTH + b"0" + b"]" * MAX_NESTING_DEPTH

    def test_max_depth_dict_accepted(self) -> None:
        text = canonicalize(_deep_dict(MAX_NESTING_DEPTH))
        assert text.count(b"{") == MAX_NESTING_DEPTH

    def test_depth_plus_one_list_rejected(self) -> None:
        with pytest.raises(ValueError, match="nesting depth"):
            canonicalize(_deep_list(MAX_NESTING_DEPTH + 1))

    def test_depth_plus_one_dict_rejected(self) -> None:
        with pytest.raises(ValueError, match="nesting depth"):
            canonicalize(_deep_dict(MAX_NESTING_DEPTH + 1))

    def test_100000_levels_raise_value_error(self) -> None:
        with pytest.raises(ValueError, match="nesting depth"):
            canonicalize(_deep_list(100000))
        with pytest.raises(ValueError, match="nesting depth"):
            canonicalize(_deep_dict(100000))

    def test_self_referencing_list_raises_value_error(self) -> None:
        value: list[Any] = []
        value.append(value)
        with pytest.raises(ValueError):
            canonicalize(value)

    def test_self_referencing_dict_raises_value_error(self) -> None:
        value: dict[str, Any] = {}
        value["self"] = value
        with pytest.raises(ValueError):
            canonicalize(value)

    def test_deep_value_reaches_hashing_helpers(self) -> None:
        deep = _deep_list(100000)
        with pytest.raises(ValueError, match="nesting depth"):
            record_hash({"extensions": {"x-a-c": deep}})
        with pytest.raises(ValueError, match="nesting depth"):
            parameters_hash({"provider_specific": _deep_dict(100000)})


class TestHashValues:
    def test_empty_hash(self) -> None:
        assert EMPTY_HASH == (
            "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
        assert EMPTY_HASH == hash_bytes(b"") == content_hash(b"") == content_hash("")
        assert EMPTY_HASH == parameters_hash(None)
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", EMPTY_HASH)

    def test_hash_bytes_format_and_value(self) -> None:
        digest = hashlib.sha256(b"abc").hexdigest()
        assert hash_bytes(b"abc") == "sha256:" + digest
        assert hash_bytes(bytearray(b"abc")) == hash_bytes(b"abc")

    def test_hash_bytes_type_error(self) -> None:
        with pytest.raises(TypeError):
            hash_bytes("abc")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            hash_bytes(1)  # type: ignore[arg-type]

    def test_content_hash_pel_3_2_worked_example(self) -> None:
        assert (
            content_hash("Release 0.2 binds every input by hash.")
            == "sha256:81257cfded38b375d5ed057ff0aacf47b2ff991751eae65b128d62cc6e381d55"
        )

    def test_content_hash_tool_result_bytes(self) -> None:
        assert content_hash(b'{"results":[]}') == (
            "sha256:5021e624e752b001ce3e3846e8f158ed4aeb93a4c9a72fdb35a0c5b14a0eea84"
        )

    def test_content_hash_is_byte_exact_line_endings(self) -> None:
        assert content_hash("a\r\n") != content_hash("a\n")

    def test_content_hash_no_unicode_normalization(self) -> None:
        # "e" + combining acute (NFD) versus precomposed U+00E9 (NFC).
        assert content_hash("e\u0301") != content_hash("\u00e9")
        # Canonicalization of strings must behave the same way.
        assert canonicalize({"s": "e\u0301"}) != canonicalize({"s": "\u00e9"})

    def test_content_hash_lone_surrogate_raises(self) -> None:
        with pytest.raises(ValueError):
            content_hash("\ud800")
        with pytest.raises(ValueError):
            prompt_hash("\ud800")

    def test_content_hash_type_error(self) -> None:
        with pytest.raises(TypeError):
            content_hash(1)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            content_hash(None)  # type: ignore[arg-type]


class TestParametersHash:
    def test_none_is_empty_hash(self) -> None:
        assert parameters_hash(None) == EMPTY_HASH

    def test_empty_object_hashes_the_empty_object(self) -> None:
        assert (
            parameters_hash({})
            == "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a"
        )
        assert parameters_hash({}) == hash_bytes(b"{}")

    def test_worked_example_temperature_one(self) -> None:
        # 1.0 and 1 are the same value; JCS is {"max_tokens":256,"temperature":1}.
        assert parameters_hash({"temperature": 1.0, "max_tokens": 256}) == (
            "sha256:296d422e1cf1acee027d1f0dc3c72e0eb85c822137673a6ef75e401653f7f814"
        )

    def test_worked_example_example_a_parameters(self) -> None:
        example = _cpl_examples()[0]
        assert parameters_hash(example["transformation"]["parameters"]) == (
            example["transformation"]["parameters_hash"]
        )
        assert parameters_hash(example["transformation"]["parameters"]) == (
            "sha256:4efc543d232404524c3a985c097b25b4601811b0f824244122e678f12c34580f"
        )

    def test_type_error(self) -> None:
        with pytest.raises(TypeError):
            parameters_hash([1])  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            parameters_hash("x")  # type: ignore[arg-type]


class TestRecordHash:
    def test_cpl_examples_match_pel_3_4(self) -> None:
        examples = _cpl_examples()
        literals = _pel_record_hashes()
        assert literals == [EXAMPLE_A_HASH, EXAMPLE_B_HASH]
        assert [record_hash(record) for record in examples] == literals
        assert [record_hash(record) for record in examples] == [
            record["integrity"]["record_hash"] for record in examples
        ]

    def test_signature_changes_do_not_change_record_hash(self) -> None:
        base = record_hash(_cpl_examples()[0])
        variant = copy.deepcopy(_cpl_examples()[0])
        variant["integrity"]["signature"]["value"] = "x" * 86
        variant["integrity"]["signature"]["signed_at"] = "2031-01-01T00:00:00.000Z"
        assert record_hash(variant) == base

    def test_record_hash_member_change_does_not_change_record_hash(self) -> None:
        base = record_hash(_cpl_examples()[0])
        variant = copy.deepcopy(_cpl_examples()[0])
        variant["integrity"]["record_hash"] = EXAMPLE_B_HASH
        assert record_hash(variant) == base

    def test_removing_signature_and_record_hash_keeps_record_hash(self) -> None:
        original = _cpl_examples()[0]
        base = record_hash(original)
        variant = copy.deepcopy(original)
        integrity = variant["integrity"]
        del integrity["signature"]
        del integrity["record_hash"]
        assert set(integrity) == {"content_hash"}
        assert integrity["content_hash"] == original["integrity"]["content_hash"]
        assert record_hash(variant) == base

    def test_removing_signature_leaves_empty_integrity_covered(self) -> None:
        full = _cpl_examples()[0]
        assert record_hash(full) == EXAMPLE_A_HASH
        stripped = copy.deepcopy(full)
        stripped["integrity"] = {"content_hash": full["integrity"]["content_hash"]}
        assert record_hash(stripped) == EXAMPLE_A_HASH

    def test_content_hash_change_changes_record_hash(self) -> None:
        full = _cpl_examples()[0]
        variant = copy.deepcopy(full)
        variant["integrity"]["content_hash"] = EMPTY_HASH
        assert record_hash(variant) != EXAMPLE_A_HASH

    def test_extension_change_changes_record_hash(self) -> None:
        base = record_hash(_cpl_examples()[1])
        variant = copy.deepcopy(_cpl_examples()[1])
        variant["extensions"]["x-a-c"] = {"different": True}
        assert record_hash(variant) != base
        removed = copy.deepcopy(_cpl_examples()[1])
        del removed["extensions"]
        assert record_hash(removed) != base

    def test_argument_not_mutated(self) -> None:
        full = _cpl_examples()[0]
        before = json.dumps(full, sort_keys=True)
        record_hash(full)
        assert json.dumps(full, sort_keys=True) == before
        assert "signature" in full["integrity"]
        assert "record_hash" in full["integrity"]
        assert full["integrity"]["signature"]["value"].startswith("zN1N1TfqX3LW")

    def test_type_errors(self) -> None:
        with pytest.raises(TypeError):
            record_hash(["not", "a", "dict"])  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            record_hash({"integrity": []})
        with pytest.raises(TypeError):
            record_hash({"integrity": "nope"})


class TestPromptHash:
    MESSAGE = "Summarize the release notes."
    KEY = bytes(range(32))

    def test_sha256_mode_matches_content_hash(self) -> None:
        assert prompt_hash(self.MESSAGE) == content_hash(self.MESSAGE)
        assert prompt_hash(self.MESSAGE) == (
            "sha256:75f0c25f4b15c766fb42220b45d3208ee62b0a3938c86daa05bdb3ab890d961a"
        )

    def test_hmac_mode_matches_hmac_new(self) -> None:
        expected = (
            "hmac-sha256:"
            + hmac.new(self.KEY, self.MESSAGE.encode("utf-8"), hashlib.sha256).hexdigest()
        )
        assert prompt_hash(self.MESSAGE, self.KEY) == expected

    def test_bytes_and_str_prompts_agree_with_key(self) -> None:
        assert prompt_hash(self.MESSAGE.encode("utf-8"), self.KEY) == prompt_hash(
            self.MESSAGE, self.KEY
        )

    def test_short_key_raises_value_error(self) -> None:
        with pytest.raises(ValueError):
            prompt_hash(self.MESSAGE, self.KEY[:31])

    def test_empty_prompt_is_empty_hash(self) -> None:
        assert prompt_hash("") == EMPTY_HASH

    def test_type_errors(self) -> None:
        with pytest.raises(TypeError):
            prompt_hash(1)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            prompt_hash(self.MESSAGE, "key" * 8)  # type: ignore[arg-type]


class TestKeyId:
    def test_rfc_8032_test_1(self) -> None:
        assert key_id(TEST1_PUBLIC_KEY) == TEST1_KEY_ID

    def test_length_is_51(self) -> None:
        value = key_id(bytes(32))
        assert value.startswith("ed25519:")
        assert len(value) == 51
        assert len(value) - len("ed25519:") == 43

    def test_wrong_length_raises_value_error(self) -> None:
        with pytest.raises(ValueError):
            key_id(bytes(31))
        with pytest.raises(ValueError):
            key_id(bytes(33))

    def test_non_bytes_raises_type_error(self) -> None:
        with pytest.raises(TypeError):
            key_id("x" * 32)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            key_id(1)  # type: ignore[arg-type]

    def test_distinct_keys_give_distinct_ids(self) -> None:
        assert key_id(bytes(32)) != key_id(bytes([1]) + bytes(31))
