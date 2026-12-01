#!/usr/bin/env python3
"""
Provenance for an OpenAI-compatible chat call (OpenAI, vLLM, Ollama, llama.cpp, ...).

Zero dependencies beyond the HORNET CPL SDK: the HTTP call uses ``urllib``.
The code between the ``integration`` markers is everything an application
adds to an existing chat-completions call to emit a signed CPL record; the
rest is the call itself and the demo harness.

Run offline with a canned response::

    python examples/integrations/openai_compatible.py --dry-run

Run against a real endpoint::

    export OPENAI_BASE_URL=http://localhost:11434/v1   # default https://api.openai.com/v1
    export OPENAI_MODEL=qwen3:8b
    export OPENAI_API_KEY=...                          # if the endpoint needs one
    python examples/integrations/openai_compatible.py
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

SDK_DIR = Path(__file__).resolve().parents[2] / "src" / "python"
if (SDK_DIR / "hornet_cpl").is_dir() and str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

from hornet_cpl import CPLEmitter, CPLRecord, ProviderRef, Signer, generate_keypair  # noqa: E402
from hornet_cpl import pel  # noqa: E402
from hornet_cpl.validator import validate_record  # noqa: E402

CANNED_RESPONSE: dict[str, Any] = {
    "id": "chatcmpl-dryrun-0001",
    "object": "chat.completion",
    "model": "qwen3:8b",
    "choices": [
        {
            "index": 0,
            "message": {"role": "assistant", "content": "Paris is the capital of France."},
            "finish_reason": "stop",
        }
    ],
    "usage": {"prompt_tokens": 24, "completion_tokens": 8, "total_tokens": 32},
}


def post_json(url: str, body: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
    """POST *body* as JSON and return the decoded JSON response (stdlib only)."""
    request = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310
        return json.loads(response.read().decode("utf-8"))


# --- integration begin ---
def chat_with_provenance(
    base_url: str,
    model: str,
    messages: list[dict[str, str]],
    emitter: CPLEmitter,
    signer: Signer,
    api_key: str | None = None,
    parents: tuple[CPLRecord, ...] = (),
    send: Callable[..., dict[str, Any]] = post_json,
    **params: Any,
) -> tuple[str, CPLRecord]:
    """Call ``/chat/completions`` and emit a signed CPL record for the answer."""
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    response = send(
        f"{base_url.rstrip('/')}/chat/completions",
        {"model": model, "messages": messages, **params},
        headers,
    )
    text = response["choices"][0]["message"]["content"] or ""
    host = urllib.parse.urlparse(base_url).hostname or ""
    local = host in ("localhost", "127.0.0.1", "::1")
    served_by = response.get("model") or model
    system = "\n".join(m["content"] for m in messages if m["role"] == "system")
    record = emitter.emit(
        producer_type="local_llm" if local else "external_llm",
        producer_id=served_by,
        operation="generate",
        content=text,
        execution_environment="local" if local else "remote",
        parameters={
            k: v for k, v in params.items() if k in ("temperature", "top_p", "max_tokens", "seed")
        },
        system_prompt=system or None,  # hashed, never stored
        input_prompt=json.dumps([m for m in messages if m["role"] != "system"]),  # hashed
        parent_records=parents,
        models_used=[served_by],
        provider_refs=(
            [ProviderRef(f"openai-compatible:{host}", response["id"])]
            if response.get("id")
            else None
        ),
        signer=signer,
    )
    return text, record


# --- integration end ---


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="OpenAI-compatible call with a CPL record")
    parser.add_argument("--dry-run", action="store_true", help="use a canned response, no network")
    args = parser.parse_args(argv)

    base_url = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")
    model = os.environ.get("OPENAI_MODEL", "")
    if not args.dry_run and not model:
        parser.error("set OPENAI_MODEL (and OPENAI_BASE_URL / OPENAI_API_KEY), or use --dry-run")
    if args.dry_run:
        base_url, model = "http://localhost:11434/v1", "qwen3:8b"

        def send(url: str, body: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
            return CANNED_RESPONSE

    else:
        send = post_json

    signer = Signer(generate_keypair()[0], "example-app")  # throwaway key
    messages = [
        {"role": "system", "content": "Answer in one sentence."},
        {"role": "user", "content": "What is the capital of France?"},
    ]
    text, record = chat_with_provenance(
        base_url,
        model,
        messages,
        CPLEmitter(),
        signer,
        api_key=os.environ.get("OPENAI_API_KEY"),
        send=send,
        temperature=0.2,
        max_tokens=100,
    )
    return report(text, record, signer, messages)


def report(text: str, record: CPLRecord, signer: Signer, messages: list[Any]) -> int:
    """Print the answer and the record, and verify the record against its content."""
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
    leaked = [m["content"] for m in messages if m["content"] in json.dumps(data)]
    print("answer:", text)
    print("record:", json.dumps(data, indent=2))
    print("verified:", result.valid, result.error_code or "")
    print("prompts stored in the record:", len(leaked))
    return 0 if result.valid and not leaked else 1


if __name__ == "__main__":
    sys.exit(main())
