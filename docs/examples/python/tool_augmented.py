"""
Example 3: a tool-augmented answer with a retroactive record.

A search tool retrieves a page and a local LLM answers the question from
the retrieval result. The tool record is *retroactive*: it documents an
event that happened before its record was created, which it states in the
registered ``x-hcpl-retroactive`` extension.

Both records are stored in a temporary directory through
:class:`DirectoryRecordStore` (one file per record). The bundle of the
answer record is written to ``answer.provenance.json``, read back, and
verified with the artifact bytes.

The signing key is derived deterministically from a fixed label so the
output is reproducible; real deployments create keys with ``hornet-cpl
keygen`` and never ship a private seed.

Every value is printed in canonical (JCS) form, which is why the Python
and TypeScript editions of this example print byte-identical lines.

Run from the repository root:

    python docs/examples/python/tool_augmented.py
"""

from __future__ import annotations

import base64
import hashlib
import os
import shutil
import tempfile

from hornet_cpl import (
    CPLEmitter,
    InputRef,
    Operation,
    ProducerType,
    RefType,
    Signer,
    pel,
)
from hornet_cpl.chain import DirectoryRecordStore, collect, verify_bundle

# Example-only signing key, derived deterministically from a fixed label.
_SEED_LABEL = b"hornet-cpl example signer"
_SIGNER_ID = "example-signer"

QUERY = "What does the quick brown fox do?"
RETRIEVED = "In the classic pangram, the quick brown fox jumps over the lazy dog."
ANSWER = "The quick brown fox jumps over the lazy dog."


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
    key_file = _jcs(key_file_value)

    emitter = CPLEmitter()

    tool_record = emitter.emit(
        producer_type=ProducerType.TOOL,
        producer_id="search:wiki",
        producer_version="1.0.0",
        operation=Operation.RETRIEVE,
        content=RETRIEVED,
        input_refs=[InputRef.for_content(RefType.USER_INPUT, "request:42", QUERY)],
        extensions={
            "x-hcpl-retroactive": {
                "source": "wiki:the-quick-brown-fox",
                "recorded_at": "2026-09-01T09:59:00.000Z",
            }
        },
        description="Retrieve the page",
        record_id=_record_id("tool"),
        timestamp_utc="2026-09-01T10:00:00.000Z",
    )
    tool_record = tool_record.with_signature(
        signer.signature_for(tool_record.to_dict(), "2026-09-01T10:00:01.000Z")
    )

    answer = emitter.emit(
        producer_type=ProducerType.LOCAL_LLM,
        producer_id="ollama:qwen3:30b",
        producer_version="0.3.0",
        operation=Operation.GENERATE,
        content=ANSWER,
        parameters={"temperature": 0.7, "max_tokens": 100},
        input_prompt=QUERY,
        tools_invoked=["search:wiki"],
        description="Answer from the retrieval result",
        parent_records=[tool_record],
        record_id=_record_id("answer"),
        timestamp_utc="2026-09-01T10:00:05.000Z",
    )
    answer = answer.with_signature(
        signer.signature_for(answer.to_dict(), "2026-09-01T10:00:06.000Z")
    )

    temp_dir = tempfile.mkdtemp(prefix="hornet-cpl-example-")
    try:
        records_dir = os.path.join(temp_dir, "records")
        store = DirectoryRecordStore(records_dir)
        store.put(tool_record)
        store.put(answer)
        stored = sorted(os.listdir(records_dir))

        bundle = collect(answer, store, "answer.txt")
        bundle_path = os.path.join(temp_dir, "answer.provenance.json")
        with open(bundle_path, "wb") as handle:
            handle.write(pel.canonicalize(bundle) + b"\n")
        with open(bundle_path, "rb") as handle:
            file_bytes = handle.read()
        bundle_text = file_bytes.decode("utf-8").removesuffix("\n")

        report = verify_bundle(
            file_bytes, pel.canonicalize(key_file_value), artifact=ANSWER.encode("utf-8")
        )

        print(f"key_file: {key_file}")
        print(f"stored: {_jcs(stored)}")
        print(f"bundle: {bundle_text}")
        print(f"valid: {_jcs(report.valid)}")
        print(f"retroactive_records: {_jcs(list(report.retroactive_records))}")
        print(f"report: {_jcs(report.to_dict())}")
    finally:
        shutil.rmtree(temp_dir)


if __name__ == "__main__":
    main()
