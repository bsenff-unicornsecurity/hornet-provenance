"""
Example 1: one signed local LLM generation.

This is the minimal loop of the HORNET CPL Framework: emit a provenance
record for a local LLM generation, sign it with an Ed25519 key, and
validate the signed record against the example key file.

The signing key is derived deterministically from a fixed label so the
output is reproducible; real deployments create keys with ``hornet-cpl
keygen`` and never ship a private seed. The prompt texts are hashed, so
they never appear in the record or in this example's output.

Every value is printed in canonical (JCS) form, which is why the Python
and TypeScript editions of this example print byte-identical lines.

Run from the repository root:

    python docs/examples/python/simple_generation.py
"""

from __future__ import annotations

import base64
import hashlib

from hornet_cpl import CPLEmitter, Operation, ProducerType, Signer, pel
from hornet_cpl.validator import validate_record_bytes

# Example-only signing key, derived deterministically from a fixed label.
_SEED_LABEL = b"hornet-cpl example signer"
_SIGNER_ID = "example-signer"
_TIMESTAMP_UTC = "2026-09-01T10:00:00.000Z"
_SIGNED_AT = "2026-09-01T10:00:01.000Z"

SYSTEM_PROMPT = "You are a helpful assistant."
INPUT_PROMPT = "Say hello."
OUTPUT = "Hello! I can help you with that."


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
    record = emitter.emit(
        producer_type=ProducerType.LOCAL_LLM,
        producer_id="ollama:qwen3:30b",
        producer_version="0.3.0",
        operation=Operation.GENERATE,
        content=OUTPUT,
        parameters={"temperature": 0.7, "max_tokens": 100},
        system_prompt=SYSTEM_PROMPT,
        input_prompt=INPUT_PROMPT,
        description="A one-line greeting",
        record_id=_record_id("simple-generation"),
        timestamp_utc=_TIMESTAMP_UTC,
    )
    signed = record.with_signature(signer.signature_for(record.to_dict(), _SIGNED_AT))

    data = pel.canonicalize(signed.to_dict())
    report = validate_record_bytes(
        data,
        pel.canonicalize(key_file_value),
        content=OUTPUT.encode("utf-8"),
        require_signature=True,
    )

    print(f"key_file: {key_file}")
    print(f"record: {_jcs(signed.to_dict())}")
    print(f"coordinate: {_jcs(list(signed.get_coordinate()))}")
    print(f"report: {_jcs(report.to_dict())}")


if __name__ == "__main__":
    main()
