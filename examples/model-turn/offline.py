"""Create an offline CPL bundle for a synthetic model and tool interaction."""

from __future__ import annotations

import argparse
from enum import Enum
from pathlib import Path
from secrets import token_bytes

from hornet_cpl import (
    CPLEmitter,
    CPLRecord,
    MemoryRecordStore,
    ProviderRef,
    Signer,
    collect,
    generate_keypair,
    key_id_for,
    pel,
    verify_bundle,
)

ATTEMPT_EXTENSION = "x-example-model-attempt"


class AttemptStatus(str, Enum):
    COMPLETED = "completed"
    TOOL_REQUESTED = "tool_requested"
    TIMEOUT = "timeout"
    PROVIDER_ERROR = "provider_error"


def build_demo() -> tuple[bytes, bytes, bytes]:
    """Return the exact terminal text, its provenance bundle, and the public keys."""
    emitter = CPLEmitter()
    private_key, public_key = generate_keypair()
    signer_id = "example-observer"
    signer = Signer(private_key, signer_id=signer_id)
    prompt_key = token_bytes(32)
    system_prompt = "Private synthetic system instructions."

    def observe_attempt(
        *,
        turn_id: str,
        ordinal: int,
        status: AttemptStatus,
        rendered_input: str,
        decoded_chunks: tuple[str, ...] | None,
        request_id: str | None = None,
        parent: CPLRecord | None = None,
    ) -> tuple[CPLRecord, bytes]:
        if decoded_chunks is None:
            content = pel.canonicalize({"status": status.value})
            content_kind = "status-jcs"
        else:
            content = "".join(decoded_chunks).encode("utf-8")
            content_kind = "decoded-text-utf8"
        record = emitter.emit(
            producer_type="external_llm",
            producer_id="example-model",
            operation="generate",
            content=content,
            system_prompt=system_prompt,
            input_prompt=rendered_input,
            prompt_hash_key=prompt_key,
            hash_key_id="example-prompt-key",
            provider_refs=[ProviderRef("example-provider", request_id)] if request_id else None,
            parent_records=[parent] if parent else None,
            extensions={
                ATTEMPT_EXTENSION: {
                    "turn_id": turn_id,
                    "ordinal": ordinal,
                    "status": status.value,
                    "content_kind": content_kind,
                },
            },
            signer=signer,
        )
        return record, content

    rendered_input = "Private synthetic request to check event 42."
    timed_out, _ = observe_attempt(
        turn_id="example-turn-1",
        ordinal=1,
        status=AttemptStatus.TIMEOUT,
        rendered_input=rendered_input,
        decoded_chunks=None,
    )
    observed, _ = observe_attempt(
        turn_id="example-turn-1",
        ordinal=2,
        status=AttemptStatus.TOOL_REQUESTED,
        rendered_input=rendered_input,
        decoded_chunks=("Check maintenance for Cafe", "\u0301.\n"),
        request_id="example-request-42",
        parent=timed_out,
    )
    request = emitter.emit(
        producer_type="tool",
        producer_id="example-tool-dispatch",
        operation="plan",
        content=pel.canonicalize({"tool": "maintenance", "event": "example-42"}),
        parent_records=[observed],
        signer=signer,
    )
    result_content = pel.canonicalize({"maintenance": "approved"})
    result = emitter.emit(
        producer_type="tool",
        producer_id="example-maintenance",
        operation="retrieve",
        content=result_content,
        parent_records=[request],
        signer=signer,
    )
    terminal, artifact = observe_attempt(
        turn_id="example-turn-2",
        ordinal=1,
        status=AttemptStatus.COMPLETED,
        rendered_input="Private synthetic continuation with tool result: "
        + result_content.decode("utf-8"),
        decoded_chunks=("Maintenance was ", "approved.\n"),
        parent=result,
    )

    store = MemoryRecordStore()
    for record in emitter.get_records():
        store.put(record)
    bundle = pel.canonicalize(collect(terminal, store, name="reply.txt"))
    keys = pel.canonicalize(
        [
            {
                "algorithm": "ed25519",
                "key_id": key_id_for(public_key),
                "public_key": public_key,
                "signer_id": signer_id,
            }
        ]
    )
    return artifact, bundle, keys


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new directory for the example")
    args = parser.parse_args()
    artifact, bundle, keys = build_demo()
    report = verify_bundle(bundle, keys, artifact=artifact)
    if not (report.valid and report.artifact_checked):
        raise RuntimeError(f"proof verification failed: {report.error_code}")

    args.out.mkdir()
    (args.out / "reply.txt").write_bytes(artifact)
    (args.out / "reply.txt.provenance.json").write_bytes(bundle)
    (args.out / "public-keys.json").write_bytes(keys)
    print(f"Verified {len(report.records)} signed model and tool receipts")


if __name__ == "__main__":
    main()
