"""
Example 2: a multi-model chain with a collected bundle.

Three producers work on one question: a local LLM drafts an answer, an
external LLM summarizes the draft, and an orchestrator composes the final
answer from both. Every record is signed, and the bundle of the terminal
record is collected with :func:`collect` and verified with
:func:`verify_bundle` (including the artifact bytes).

The signing key is derived deterministically from a fixed label so the
output is reproducible; real deployments create keys with ``hornet-cpl
keygen`` and never ship a private seed.

Every value is printed in canonical (JCS) form, which is why the Python
and TypeScript editions of this example print byte-identical lines.

Run from the repository root:

    python docs/examples/python/multi_model_chain.py
"""

from __future__ import annotations

import base64
import hashlib

from hornet_cpl import CPLEmitter, Operation, ProducerType, Signer, pel
from hornet_cpl.chain import MemoryRecordStore, collect, verify_bundle

# Example-only signing key, derived deterministically from a fixed label.
_SEED_LABEL = b"hornet-cpl example signer"
_SIGNER_ID = "example-signer"

DRAFT = "Draft: the quick brown fox jumps over the lazy dog. More to come."
SUMMARY = "The draft describes a quick brown fox jumping over a lazy dog."
FINAL = "Final: the quick brown fox jumps over the lazy dog."
ARTIFACT_NAME = "answer.txt"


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

    draft = emitter.emit(
        producer_type=ProducerType.LOCAL_LLM,
        producer_id="ollama:qwen3:30b",
        producer_version="0.3.0",
        operation=Operation.GENERATE,
        content=DRAFT,
        parameters={"temperature": 0.7, "max_tokens": 200},
        system_prompt="You are a helpful assistant.",
        input_prompt="Tell me about a quick brown fox.",
        description="Draft the answer",
        record_id=_record_id("draft"),
        timestamp_utc="2026-09-01T10:00:00.000Z",
    )
    draft = draft.with_signature(signer.signature_for(draft.to_dict(), "2026-09-01T10:00:01.000Z"))

    summary = emitter.emit(
        producer_type=ProducerType.EXTERNAL_LLM,
        producer_id="openai:gpt-4o",
        producer_version="2024-11-20",
        execution_environment="remote",
        operation=Operation.SUMMARIZE,
        content=SUMMARY,
        models_used=["gpt-4o"],
        description="Summarize the draft",
        parent_records=[draft],
        record_id=_record_id("summary"),
        timestamp_utc="2026-09-01T10:00:05.000Z",
    )
    summary = summary.with_signature(
        signer.signature_for(summary.to_dict(), "2026-09-01T10:00:06.000Z")
    )

    final = emitter.emit(
        producer_type=ProducerType.ORCHESTRATOR,
        producer_id="hornet-orchestrator",
        producer_version="1.0.0",
        operation=Operation.COMPOSE,
        content=FINAL,
        description="Compose the final answer",
        parent_records=[draft, summary],
        record_id=_record_id("final"),
        timestamp_utc="2026-09-01T10:00:10.000Z",
    )
    final = final.with_signature(signer.signature_for(final.to_dict(), "2026-09-01T10:00:11.000Z"))

    store = MemoryRecordStore([draft, summary, final])
    bundle = collect(final, store, ARTIFACT_NAME)
    report = verify_bundle(
        pel.canonicalize(bundle), pel.canonicalize(key_file_value), artifact=FINAL.encode("utf-8")
    )

    print(f"key_file: {key_file}")
    print(f"bundle: {_jcs(bundle)}")
    print(f"order: {_jcs([record['record_id'] for record in bundle['records']])}")
    print(f"valid: {_jcs(report.valid)}")
    print(f"artifact_checked: {_jcs(report.artifact_checked)}")
    print(f"report: {_jcs(report.to_dict())}")


if __name__ == "__main__":
    main()
