#!/usr/bin/env python3
"""
Provenance for tool calls: a decorator that emits a signed CPL record per call.

The code between the ``integration`` markers is everything an application
adds to make every call of a tool (a function called by a model, an agent
or an MCP server) emit a CPL record. The tool's arguments are hashed, never
stored (they can carry personal data); the result is hashed as the content.
When the call was requested by a model step, that step's record is passed as
the parent, so the tool record chains to it.

The demo asks a model which tool to call, runs the tool, and emits two
chained records (the model's tool request, then the tool call).

Run offline with a canned model response::

    python examples/integrations/tool_call.py --dry-run

Run against an OpenAI-compatible endpoint that supports tool calling::

    export OPENAI_BASE_URL=http://localhost:11434/v1
    export OPENAI_MODEL=qwen3:8b
    python examples/integrations/tool_call.py
"""

from __future__ import annotations

import argparse
import functools
import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any, Callable

SDK_DIR = Path(__file__).resolve().parents[2] / "src" / "python"
if (SDK_DIR / "hornet_cpl").is_dir() and str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

from hornet_cpl import CPLEmitter, CPLRecord, Signer, generate_keypair  # noqa: E402
from hornet_cpl import pel  # noqa: E402
from hornet_cpl.chain import MemoryRecordStore, collect, verify_bundle  # noqa: E402


# --- integration begin ---
def provenance_tool(
    emitter: CPLEmitter, signer: Signer, operation: str = "retrieve", version: str = "1.0.0"
) -> Callable[[Callable[..., Any]], Callable[..., tuple[Any, CPLRecord]]]:
    """Wrap a tool so each call returns ``(result, record)``; pass ``parent=`` to chain."""

    def wrap(tool: Callable[..., Any]) -> Callable[..., tuple[Any, CPLRecord]]:
        @functools.wraps(tool)
        def call(*, parent: CPLRecord | None = None, **arguments: Any) -> tuple[Any, CPLRecord]:
            result = tool(**arguments)
            record = emitter.emit(
                producer_type="tool",
                producer_id=f"tool/{tool.__name__}",
                producer_version=version,
                operation=operation,
                content=json.dumps(result, sort_keys=True),
                input_prompt=json.dumps(arguments, sort_keys=True),  # hashed, never stored
                parent_records=[parent] if parent is not None else None,
                tools_invoked=[tool.__name__],
                signer=signer,
            )
            return result, record

        return call

    return wrap


# --- integration end ---

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "lookup_order_status",
            "description": "Look up the shipping status of an order by its id.",
            "parameters": {
                "type": "object",
                "properties": {"order_id": {"type": "string"}},
                "required": ["order_id"],
            },
        },
    }
]

CANNED_TOOL_REQUEST: dict[str, Any] = {
    "id": "chatcmpl-dryrun-tool-0001",
    "model": "qwen3:8b",
    "choices": [
        {
            "message": {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_0001",
                        "type": "function",
                        "function": {
                            "name": "lookup_order_status",
                            "arguments": '{"order_id": "A-1001"}',
                        },
                    }
                ],
            },
            "finish_reason": "tool_calls",
        }
    ],
}

ORDERS = {"A-1001": {"status": "shipped", "carrier": "DHL", "eta": "2026-09-25"}}


def ask_model(question: str, dry_run: bool) -> dict[str, Any]:
    """Ask the model which tool to call (canned in --dry-run)."""
    if dry_run:
        return CANNED_TOOL_REQUEST
    base_url = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    body = {
        "model": os.environ["OPENAI_MODEL"],
        "messages": [{"role": "user", "content": question}],
        "tools": TOOLS,
    }
    headers = {"Content-Type": "application/json"}
    if os.environ.get("OPENAI_API_KEY"):
        headers["Authorization"] = "Bearer " + os.environ["OPENAI_API_KEY"]
    request = urllib.request.Request(
        base_url + "/chat/completions", json.dumps(body).encode(), headers, method="POST"
    )
    with urllib.request.urlopen(request, timeout=120) as response:  # noqa: S310
        return json.loads(response.read().decode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tool call with CPL records")
    parser.add_argument("--dry-run", action="store_true", help="canned model response, no network")
    args = parser.parse_args(argv)
    if not args.dry_run and not os.environ.get("OPENAI_MODEL"):
        parser.error("set OPENAI_MODEL (and OPENAI_BASE_URL / OPENAI_API_KEY), or use --dry-run")

    signer = Signer(generate_keypair()[0], "example-agent")  # throwaway key
    emitter = CPLEmitter()

    @provenance_tool(emitter, signer)
    def lookup_order_status(order_id: str) -> dict[str, Any]:
        return ORDERS.get(order_id, {"status": "unknown"})

    # 1. The model step that requested the tool (its output is the tool call).
    question = "Where is my order A-1001?"
    response = ask_model(question, args.dry_run)
    tool_calls = response["choices"][0]["message"]["tool_calls"]
    model_record = emitter.emit(
        producer_type="local_llm" if args.dry_run else "external_llm",
        producer_id=response.get("model", "unknown"),
        operation="plan",
        content=json.dumps(tool_calls, sort_keys=True),
        input_prompt=question,
        models_used=[response.get("model", "unknown")],
        signer=signer,
    )

    # 2. The tool call itself, chained to the model step.
    call = tool_calls[0]["function"]
    result, tool_record = lookup_order_status(parent=model_record, **json.loads(call["arguments"]))

    store = MemoryRecordStore()
    for record in (model_record, tool_record):
        store.put(record)
    bundle = collect(tool_record, store, "tool-result.json")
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
    artifact = json.dumps(result, sort_keys=True).encode("utf-8")
    report = verify_bundle(bundle, key_file, artifact=artifact)
    text = json.dumps(bundle)
    leaked = [s for s in (question, call["arguments"], "A-1001") if s in text]
    print("tool result:", artifact.decode())
    print("tool record:", json.dumps(tool_record.to_dict(), indent=2))
    print("bundle (model step + tool call) verified:", report.valid, report.error_code or "")
    print("arguments or question stored in the records:", len(leaked))
    return 0 if report.valid and not leaked else 1


if __name__ == "__main__":
    sys.exit(main())
