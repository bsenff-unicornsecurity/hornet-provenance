"""
Example 4: what validation catches.

A tool retrieves a page and a local LLM summarizes it; the summary record
is signed. This example then feeds the verifier a series of corrupted
inputs — the wrong artifact bytes, an edited operation, a removed
signature, a key file that does not trust the signer, an unreadable key
file, an unknown member, and corrupted bundles — and prints, for each,
the code and path of the first failure.

Every check prints ``<name>: valid`` when it passes and
``<name>: <error_code> <JCS error_path>`` when it fails (``null`` when the
failure has no path), so the Python and TypeScript editions of this
example print byte-identical lines.

The signing key is derived deterministically from a fixed label so the
output is reproducible; real deployments create keys with ``hornet-cpl
keygen`` and never ship a private seed.

Run from the repository root:

    python docs/examples/python/validation.py
"""

from __future__ import annotations

import base64
import copy
import hashlib

from hornet_cpl import CPLEmitter, Operation, ProducerType, Signer, pel
from hornet_cpl.chain import MemoryRecordStore, collect, verify_bundle
from hornet_cpl.validator import ValidationReport, validate_record_bytes

# Example-only signing key, derived deterministically from a fixed label.
_SEED_LABEL = b"hornet-cpl example signer"
_SIGNER_ID = "example-signer"

SOURCE = "The quick brown fox jumps over the lazy dog."
SUMMARY = "A one-line summary."
DIFFERENT = "A different summary."


def _seed() -> str:
    """The unpadded base64url Ed25519 seed for the example label."""
    return (
        base64.urlsafe_b64encode(hashlib.sha256(_SEED_LABEL).digest()).rstrip(b"=").decode("ascii")
    )


def _record_id(name: str) -> str:
    """A deterministic v4-UUID record id in the ``cpl:`` form."""
    digest = bytearray(hashlib.sha256(b"hornet-cpl example:" + name.encode("ascii")).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40
    digest[8] = (digest[8] & 0x3F) | 0x80
    text = digest.hex()
    return f"cpl:{text[0:8]}-{text[8:12]}-{text[12:16]}-{text[16:20]}-{text[20:32]}"


def _jcs(value: object) -> str:
    """The canonical (JCS) text of *value*."""
    return pel.canonicalize(value).decode("utf-8")


def _check_record(name: str, data: bytes, content: bytes, key_file: bytes) -> None:
    """Print the outcome of validating the record document *data*."""
    report: ValidationReport = validate_record_bytes(
        data, key_file, content=content, require_signature=True
    )
    if report.valid:
        print(f"{name}: valid")
    else:
        print(f"{name}: {report.error_code} {_jcs(report.error_path)}")


def _check_bundle(name: str, data: bytes, artifact: bytes, key_file: bytes) -> None:
    """Print the outcome of verifying the bundle *data* with *artifact*."""
    report = verify_bundle(data, key_file, artifact=artifact)
    if report.valid:
        print(f"{name}: valid")
    else:
        print(f"{name}: {report.error_code} {_jcs(report.error_path)}")


def main() -> None:
    signer = Signer(_seed(), _SIGNER_ID)
    key_file_value = [
        {
            "key_id": signer.key_id,
            "algorithm": "ed25519",
            "public_key": signer.public_key_b64url,
            "signer_id": signer.signer_id,
        }
    ]
    key_file = pel.canonicalize(key_file_value)

    emitter = CPLEmitter()
    source = emitter.emit(
        producer_type=ProducerType.TOOL,
        producer_id="search:wiki",
        producer_version="1.0.0",
        operation=Operation.RETRIEVE,
        content=SOURCE,
        description="Retrieve the page",
        record_id=_record_id("source"),
        timestamp_utc="2026-09-01T10:00:00.000Z",
    )
    source = source.with_signature(
        signer.signature_for(source.to_dict(), "2026-09-01T10:00:01.000Z")
    )

    summary = emitter.emit(
        producer_type=ProducerType.LOCAL_LLM,
        producer_id="ollama:qwen3:30b",
        producer_version="0.3.0",
        operation=Operation.SUMMARIZE,
        content=SUMMARY,
        description="Summarize the page",
        parent_records=[source],
        record_id=_record_id("summary"),
        timestamp_utc="2026-09-01T10:00:05.000Z",
    )
    summary = summary.with_signature(
        signer.signature_for(summary.to_dict(), "2026-09-01T10:00:06.000Z")
    )

    record = summary.to_dict()
    data = pel.canonicalize(record)
    summary_bytes = SUMMARY.encode("utf-8")
    different_bytes = DIFFERENT.encode("utf-8")

    # Record-level checks.
    _check_record("record as signed", data, summary_bytes, key_file)
    _check_record("other output bytes", data, different_bytes, key_file)

    edited = copy.deepcopy(record)
    edited["transformation"]["operation"] = "generate"
    _check_record(
        "operation edited after signing", pel.canonicalize(edited), summary_bytes, key_file
    )

    unsigned = copy.deepcopy(record)
    del unsigned["integrity"]["signature"]
    _check_record("signature removed", pel.canonicalize(unsigned), summary_bytes, key_file)

    _check_record("key not in the key file", data, summary_bytes, pel.canonicalize([]))
    _check_record("key file unreadable", data, summary_bytes, b"{")

    with_member = copy.deepcopy(record)
    with_member["notes"] = "an unknown member"
    _check_record("unknown member", pel.canonicalize(with_member), summary_bytes, key_file)

    # Bundle-level checks.
    store = MemoryRecordStore([source, summary])
    bundle = collect(summary, store, "answer.txt")
    bundle_data = pel.canonicalize(bundle)
    _check_bundle("bundle as collected", bundle_data, summary_bytes, key_file)
    _check_bundle("bundle, other artifact bytes", bundle_data, different_bytes, key_file)

    dropped = copy.deepcopy(bundle)
    del dropped["records"][0]
    _check_bundle("bundle, parent dropped", pel.canonicalize(dropped), summary_bytes, key_file)

    reordered = copy.deepcopy(bundle)
    reordered["records"] = list(reversed(reordered["records"]))
    _check_bundle("bundle, records reordered", pel.canonicalize(reordered), summary_bytes, key_file)

    old_version = copy.deepcopy(bundle)
    old_version["bundle_version"] = "0.1"
    _check_bundle(
        "bundle, old bundle_version", pel.canonicalize(old_version), summary_bytes, key_file
    )


if __name__ == "__main__":
    main()
