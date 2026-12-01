"""
Conformance of the Python SDK to the CPL/PEL v0.2 vector corpus (test-vectors/v0.2).

Every vector listed in ``test-vectors/v0.2/MANIFEST.json`` is one test: the file's
sha256 must match the manifest, and the SDK must reproduce ``expected`` exactly
(the canonical bytes or parse code for ``pel/``, the PEL 5.3 result for
``record/``, the CPL 4.6 report for ``chain/``). A missing corpus is a failure,
never a skip.
"""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from hornet_cpl import chain, pel, validator
from hornet_cpl.signing import PELError

CORPUS = Path(__file__).resolve().parents[2] / "test-vectors" / "v0.2"
MANIFEST_PATH = CORPUS / "MANIFEST.json"

VECTOR_MEMBERS = {
    "pel": ["id", "description", "input", "expected"],
    "record": ["id", "description", "input", "keys", "content", "require_signature", "expected"],
    "chain": ["id", "description", "bundle", "keys", "artifact", "limits", "expected"],
}

#: Optional members, each written just before ``expected`` when present.
OPTIONAL_MEMBERS = {"pel": [], "record": [], "chain": ["accept_profiles"]}


def _members_ok(kind: str, members: list[str]) -> bool:
    """Return True when *members* are the members of a *kind* vector, in order."""
    base = VECTOR_MEMBERS[kind]
    extra = [name for name in members if name not in base]
    return (
        all(name in OPTIONAL_MEMBERS[kind] for name in extra)
        and members == base[:-1] + extra + base[-1:]
    )


def _load_manifest() -> dict[str, Any]:
    if not MANIFEST_PATH.is_file():
        raise AssertionError(f"conformance corpus missing: {MANIFEST_PATH} not found")
    manifest: dict[str, Any] = json.loads(MANIFEST_PATH.read_bytes())
    return manifest


MANIFEST = _load_manifest()
ENTRIES: list[dict[str, Any]] = MANIFEST["vectors"]


def _bytes(value: Any) -> bytes | None:
    """Decode a byte-string object ({"utf8": ...} or {"base64": ...}); None stays None."""
    if value is None:
        return None
    assert isinstance(value, dict) and len(value) == 1, value
    if "utf8" in value:
        text = value["utf8"]
        assert isinstance(text, str)
        return text.encode("utf-8")
    return base64.b64decode(value["base64"], validate=True)


def _pel_result(data: bytes | None) -> dict[str, Any]:
    assert data is not None
    try:
        canonical = pel.canonicalize(validator.parse_strict(data))
    except PELError as exc:
        return {"canonical_hex": None, "error_code": exc.code}
    return {"canonical_hex": canonical.hex(), "error_code": None}


def _result(kind: str, vector: dict[str, Any]) -> Any:
    if kind == "pel":
        return _pel_result(_bytes(vector["input"]))
    if kind == "record":
        return validator.validate_record_bytes(
            _bytes(vector["input"]),
            _bytes(vector["keys"]),
            content=_bytes(vector["content"]),
            require_signature=vector["require_signature"],
        ).to_dict()
    return chain.verify_bundle(
        _bytes(vector["bundle"]),
        _bytes(vector["keys"]),
        _bytes(vector["artifact"]),
        vector["limits"],
        vector.get("accept_profiles"),
    ).to_dict()


def test_manifest() -> None:
    """MANIFEST.json lists exactly the vector files on disk, with matching counts."""
    assert MANIFEST["cpl_version"] == "0.2"
    listed = sorted(entry["path"] for entry in ENTRIES)
    on_disk = sorted(
        path.relative_to(CORPUS).as_posix()
        for path in CORPUS.rglob("*.json")
        if path.name != "MANIFEST.json"
    )
    assert listed == on_disk
    counts: dict[str, int] = {}
    for entry in ENTRIES:
        key = f"{entry['kind']}/{entry['polarity']}"
        counts[key] = counts.get(key, 0) + 1
    assert counts == MANIFEST["counts"]
    assert len({entry["id"] for entry in ENTRIES}) == len(ENTRIES) > 0


@pytest.mark.parametrize("entry", ENTRIES, ids=[entry["id"] for entry in ENTRIES])
def test_vector(entry: dict[str, Any]) -> None:
    """One vector: file integrity, format, and the SDK result equal to expected."""
    raw = (CORPUS / entry["path"]).read_bytes()
    assert "sha256:" + hashlib.sha256(raw).hexdigest() == entry["sha256"], "sha256 mismatch"
    vector = json.loads(raw)
    kind, polarity = entry["kind"], entry["polarity"]
    assert entry["path"] == f"{kind}/{polarity}/{entry['id']}.json"
    assert _members_ok(kind, list(vector)) and vector["id"] == entry["id"]
    expected = vector["expected"]
    positive = expected["error_code"] is None
    assert positive == (polarity == "positive")
    got = _result(kind, vector)
    assert pel.canonicalize(got) == pel.canonicalize(expected), (entry["id"], got, expected)
