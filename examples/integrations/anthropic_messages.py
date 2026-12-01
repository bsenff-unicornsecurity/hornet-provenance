#!/usr/bin/env python3
"""
Provenance for an Anthropic Messages API call (raw HTTP, zero dependencies).

The HTTP call uses ``urllib``. The code between the ``integration`` markers
is everything an application adds to an existing Messages API call to emit a
signed CPL record; the rest is the call itself and the demo harness.

The record names the model that actually answered (the response's
``model``), which can differ from the requested alias.

Run offline with a canned response::

    python examples/integrations/anthropic_messages.py --dry-run

Run against the API::

    export ANTHROPIC_API_KEY=...
    export ANTHROPIC_MODEL=claude-sonnet-5    # the default
    python examples/integrations/anthropic_messages.py
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any, Callable

SDK_DIR = Path(__file__).resolve().parents[2] / "src" / "python"
if (SDK_DIR / "hornet_cpl").is_dir() and str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

from hornet_cpl import CPLEmitter, CPLRecord, ProviderRef, Signer, generate_keypair  # noqa: E402
from hornet_cpl import pel  # noqa: E402
from hornet_cpl.validator import validate_record  # noqa: E402

API_URL = "https://api.anthropic.com/v1/messages"
DEFAULT_MODEL = "claude-sonnet-5"

CANNED_RESPONSE: dict[str, Any] = {
    "id": "msg_dryrun_0001",
    "type": "message",
    "role": "assistant",
    "model": DEFAULT_MODEL,
    "content": [{"type": "text", "text": "Paris is the capital of France."}],
    "stop_reason": "end_turn",
    "usage": {"input_tokens": 21, "output_tokens": 9},
}


def post_messages(body: dict[str, Any], api_key: str) -> dict[str, Any]:
    """POST to the Messages API and return the decoded JSON response (stdlib only)."""
    request = urllib.request.Request(
        API_URL,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        },
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=600) as response:  # noqa: S310
        return json.loads(response.read().decode("utf-8"))


# --- integration begin ---
def message_with_provenance(
    body: dict[str, Any],
    emitter: CPLEmitter,
    signer: Signer,
    send: Callable[[dict[str, Any]], dict[str, Any]],
    parents: tuple[CPLRecord, ...] = (),
) -> tuple[str, CPLRecord]:
    """Send a Messages API request and emit a signed CPL record for the answer."""
    response = send(body)
    if response.get("stop_reason") == "refusal":
        raise RuntimeError("the request was refused; nothing to attribute")
    text = "".join(block["text"] for block in response["content"] if block["type"] == "text")
    served_by = response["model"]
    record = emitter.emit(
        producer_type="external_llm",
        producer_id=f"anthropic/{served_by}",
        operation="generate",
        content=text,
        execution_environment="remote",
        parameters={"max_tokens": body["max_tokens"]},
        system_prompt=body.get("system"),  # hashed, never stored
        input_prompt=json.dumps(body["messages"]),  # hashed, never stored
        parent_records=parents,
        models_used=[served_by],
        provider_refs=[ProviderRef("anthropic", response["id"])],
        signer=signer,
    )
    return text, record


# --- integration end ---


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Anthropic Messages API call with a CPL record")
    parser.add_argument("--dry-run", action="store_true", help="use a canned response, no network")
    args = parser.parse_args(argv)

    api_key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not args.dry_run and not api_key:
        parser.error("set ANTHROPIC_API_KEY, or use --dry-run")
    body = {
        "model": os.environ.get("ANTHROPIC_MODEL", DEFAULT_MODEL),
        "max_tokens": 16000,
        "system": "Answer in one sentence.",
        "messages": [{"role": "user", "content": "What is the capital of France?"}],
    }

    def send(request_body: dict[str, Any]) -> dict[str, Any]:
        if args.dry_run:
            return CANNED_RESPONSE
        return post_messages(request_body, api_key)

    signer = Signer(generate_keypair()[0], "example-app")  # throwaway key
    text, record = message_with_provenance(body, CPLEmitter(), signer, send)

    key_file = pel.canonicalize(
        [
            {
                "key_id": signer.key_id,
                "algorithm": "ed25519",
                "public_key": signer.public_key_b64url,
                "signer_id": signer.signer_id,
            }
        ]
    )
    data = record.to_dict()
    result = validate_record(data, key_file, content=text, require_signature=True)
    prompts = [body["system"]] + [m["content"] for m in body["messages"]]
    leaked = [p for p in prompts if p in json.dumps(data)]
    print("answer:", text)
    print("record:", json.dumps(data, indent=2))
    print("verified:", result.valid, result.error_code or "")
    print("prompts stored in the record:", len(leaked))
    return 0 if result.valid and not leaked else 1


if __name__ == "__main__":
    sys.exit(main())
