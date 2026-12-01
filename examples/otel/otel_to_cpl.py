#!/usr/bin/env python3
"""
Provenance from an exported OpenTelemetry GenAI trace.

Takes an OTLP/JSON trace export of a run that was already instrumented with
the OpenTelemetry GenAI semantic conventions (LLM calls, tool calls, agent
spans) and converts the mapped GenAI spans into signed, chained CPL v0.2
records: one record per GenAI span, and a record takes the records of the
spans it started — its recorded children, linked through the nearest
recorded ancestor — as its inputs, so the top-level GenAI span is the
terminal record of the chain.

Privacy: content attributes (messages, prompts, tool arguments and results)
are hashed, never copied into the records or the bundles; the ``x-otel-span``
extension copies only the allowlisted ``SPAN_ATTRIBUTES``. The fixture trace
carries content attributes so the hashing path is exercised end to end.

Retroactive: the records are created after the fact from the trace, so every
one carries ``x-hcpl-retroactive`` with the source file and the creation
time; its ``timestamp_utc`` is the span's end time, the time the recorded
operation completed.

Run from the repository root::

    python examples/otel/otel_to_cpl.py
    python examples/otel/otel_to_cpl.py examples/otel/trace.json --out /tmp/otel-out

Tests only: ``--seed`` fixes the Ed25519 seed (64 lowercase hex digits) and
``--now`` fixes the conversion time (a CPL 3.1 timestamp such as
``2026-09-23T10:00:00.000Z``). By default a random throwaway key is used and
the conversion time is now. With a fixed seed and time the run is
deterministic: ``otel_to_cpl.mjs`` (the Node.js port, card HCPL-05-7d) with
the same ``--seed``/``--now`` prints the same lines and writes byte-identical
``keys.json`` and bundle files.

Exit code 0 only when every chain verifies, every tampered copy fails and
no content attribute value is present in the records.
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent

SDK_DIR = HERE.parents[1] / "src" / "python"
if (SDK_DIR / "hornet_cpl").is_dir() and str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

from hornet_cpl import (  # noqa: E402
    ChainReport,
    CPLEmitter,
    CPLRecord,
    MemoryRecordStore,
    ProviderRef,
    Signer,
    b64url_encode,
    collect,
    generate_keypair,
    pel,
    verify_bundle,
)

#: ``gen_ai.operation.name`` -> (record kind, ``transformation.operation``).
MAPPING: dict[str, tuple[str, str]] = {
    "chat": ("llm", "generate"),
    "text_completion": ("llm", "generate"),
    "generate_content": ("llm", "generate"),
    "execute_tool": ("tool", "retrieve"),
    "invoke_agent": ("agent", "compose"),
    "invoke_workflow": ("orchestrator", "compose"),
}

#: Attributes whose values are content: hashed by the emitter, never copied
#: into a record.
CONTENT_ATTRIBUTES: frozenset[str] = frozenset(
    {
        "gen_ai.input.messages",
        "gen_ai.output.messages",
        "gen_ai.system_instructions",
        "gen_ai.tool.definitions",
        "gen_ai.tool.call.arguments",
        "gen_ai.tool.call.result",
        "gen_ai.retrieval.query.text",
        "gen_ai.retrieval.documents",
        "gen_ai.prompt",
        "gen_ai.completion",
    }
)

#: The only span attributes copied into the ``x-otel-span`` extension.
SPAN_ATTRIBUTES: tuple[str, ...] = (
    "gen_ai.operation.name",
    "gen_ai.provider.name",
    "gen_ai.system",
    "gen_ai.request.model",
    "gen_ai.response.model",
    "gen_ai.response.id",
    "gen_ai.response.finish_reasons",
    "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens",
    "gen_ai.agent.name",
    "gen_ai.agent.id",
    "gen_ai.tool.name",
    "gen_ai.tool.type",
    "gen_ai.tool.call.id",
    "server.address",
)

#: ``gen_ai.request.<x>`` attribute -> ``transformation.parameters`` member.
PARAMETERS: dict[str, str] = {
    "gen_ai.request.temperature": "temperature",
    "gen_ai.request.top_p": "top_p",
    "gen_ai.request.top_k": "top_k",
    "gen_ai.request.max_tokens": "max_tokens",
    "gen_ai.request.seed": "seed",
    "gen_ai.request.stop_sequences": "stop_sequences",
}

LOOPBACK: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})

#: A CPL 3.1 timestamp (millisecond precision, UTC).
TIMESTAMP_RE: re.Pattern[str] = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$"
)


@dataclass(frozen=True)
class Span:
    """One span of an OTLP/JSON trace, with decoded attribute values."""

    trace_id: str
    span_id: str
    parent_span_id: str | None
    name: str
    start_ns: int
    end_ns: int
    attributes: dict[str, Any]


def attribute_value(value: Any) -> Any:
    """Decode an OTLP ``AnyValue`` to a JSON value.

    ``stringValue``/``boolValue`` pass through; ``intValue`` is parsed (OTLP/JSON
    writes integers as strings); ``doubleValue`` a float; ``arrayValue`` a
    list; ``kvlistValue`` a dict; ``bytesValue`` its base64url text; anything
    else ``None``.
    """
    if not isinstance(value, dict):
        return None
    if "stringValue" in value:
        return value["stringValue"]
    if "boolValue" in value:
        return value["boolValue"]
    if "intValue" in value:
        return int(value["intValue"])
    if "doubleValue" in value:
        return value["doubleValue"]
    if "arrayValue" in value:
        return [attribute_value(item) for item in value["arrayValue"].get("values", [])]
    if "kvlistValue" in value:
        return {
            entry["key"]: attribute_value(entry["value"])
            for entry in value["kvlistValue"].get("values", [])
        }
    if "bytesValue" in value:
        return value["bytesValue"]
    return None


def load_spans(path: Path) -> list[Span]:
    """Load all spans of an OTLP/JSON trace, sorted by (start time, span id).

    An empty or absent ``parentSpanId`` means the span has no parent.
    """
    document = json.loads(path.read_text("utf-8"))
    raw: list[dict[str, Any]] = []
    for resource in document.get("resourceSpans", []):
        for scope in resource.get("scopeSpans", []):
            raw.extend(scope.get("spans", []))
    spans: list[Span] = []
    for raw_span in raw:
        parent = raw_span.get("parentSpanId") or None
        attributes = {
            attribute["key"]: attribute_value(attribute["value"])
            for attribute in raw_span.get("attributes", [])
        }
        spans.append(
            Span(
                trace_id=str(raw_span.get("traceId", "")),
                span_id=str(raw_span.get("spanId", "")),
                parent_span_id=parent,
                name=str(raw_span.get("name", "")),
                start_ns=int(raw_span.get("startTimeUnixNano", "0")),
                end_ns=int(raw_span.get("endTimeUnixNano", "0")),
                attributes=attributes,
            )
        )
    return sorted(spans, key=lambda s: (s.start_ns, s.span_id))


def to_timestamp(unix_nano: int) -> str:
    """Render nanoseconds since the epoch as a CPL 3.1 timestamp (ms precision)."""
    millis = unix_nano // 1_000_000
    seconds, remainder = divmod(millis, 1000)
    stamp = datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    return f"{stamp}.{remainder:03d}Z"


def content_text(span: Span, key: str) -> str | None:
    """Return the value of *key* as text, canonicalizing non-string values."""
    if key not in span.attributes:
        return None
    value = span.attributes[key]
    if isinstance(value, str):
        return value
    return pel.canonicalize(value).decode("utf-8")


def record_id_for(key_id: str, span: Span) -> str:
    """The deterministic record id of *span*: a v4-UUID-shaped ``cpl:`` id.

    It is the SHA-256 of ``"<key id> <trace id> <span id>"`` rendered in the
    ``cpl:`` form (version and variant nibbles set, so every record of a run
    is reproducible and distinct across keys, traces and spans).
    """
    hex_digest = pel.content_hash(f"{key_id} {span.trace_id} {span.span_id}")[len("sha256:") :]
    variant = "89ab"[int(hex_digest[16], 16) % 4]
    return (
        f"cpl:{hex_digest[0:8]}-{hex_digest[8:12]}-4{hex_digest[13:16]}"
        f"-{variant}{hex_digest[17:20]}-{hex_digest[20:32]}"
    )


def _recorded_parent(span: Span, by_id: dict[str, Span], mapped: set[str]) -> str | None:
    """The span id of the nearest recorded ancestor, or ``None``.

    Walks ``parent_span_id`` through unmapped spans; a parent id that is not
    in the file ends the walk.
    """
    parent = span.parent_span_id
    while parent is not None:
        if parent in mapped:
            return parent
        ancestor = by_id.get(parent)
        if ancestor is None:
            return None
        parent = ancestor.parent_span_id
    return None


def convert(
    spans: list[Span], signer: Signer, source: str, now: str | None = None
) -> dict[str, CPLRecord]:
    """Convert the mapped spans of *spans* to CPL records, in emit order.

    Returns ``{span_id: record}``. A record takes the records of the spans it
    started — its recorded children, nearest recorded ancestor links — as its
    ``input_refs``, so the top-level GenAI span is the terminal record of the
    chain. Spans are emitted recursively, children first (children in start
    order), starting from the recorded roots. Every record carries a fixed
    ``record_id`` derived from the key, the trace and the span id, and is
    signed at the conversion time: *now* when given (tests only, so the run
    is deterministic), else the current time.
    """
    by_id = {s.span_id: s for s in spans}
    mapped = {
        s.span_id for s in spans if str(s.attributes.get("gen_ai.operation.name", "")) in MAPPING
    }
    roots = [
        s.span_id
        for s in spans
        if s.span_id in mapped and _recorded_parent(s, by_id, mapped) is None
    ]
    children: dict[str, list[str]] = {}
    for s in spans:
        if s.span_id not in mapped:
            continue
        parent = _recorded_parent(s, by_id, mapped)
        if parent is not None:
            children.setdefault(parent, []).append(s.span_id)
    for parent in children:
        children[parent].sort(key=lambda sid: by_id[sid].start_ns)

    emitter = CPLEmitter()
    recorded_at = now if now is not None else to_timestamp(time.time_ns())
    conversion_signer = ConversionSigner(signer, recorded_at)
    records: dict[str, CPLRecord] = {}

    def emit(span: Span) -> CPLRecord:
        attributes = span.attributes
        kind, operation = MAPPING[str(attributes.get("gen_ai.operation.name", ""))]
        remote = (
            isinstance(attributes.get("server.address"), str)
            and attributes["server.address"] not in LOOPBACK
        )
        provider = (
            attributes.get("gen_ai.provider.name") or attributes.get("gen_ai.system") or "unknown"
        )
        if not isinstance(provider, str) or not provider:
            provider = "unknown"
        model = attributes.get("gen_ai.response.model") or attributes.get("gen_ai.request.model")
        if not isinstance(model, str) or not model:
            model = None
        system_prompt = content_text(span, "gen_ai.system_instructions")
        input_prompt = content_text(span, "gen_ai.input.messages")
        content = content_text(span, "gen_ai.output.messages")

        parameters: dict[str, Any] | None = None
        for attr, member in PARAMETERS.items():
            if attr in span.attributes:
                parameters = parameters or {}
                parameters[member] = span.attributes[attr]

        producer_type: str
        producer_id: str
        producer_version: str
        models_used: list[str] | None = None
        provider_refs: list[ProviderRef] | None = None
        tools_invoked: list[str] | None = None
        if kind == "llm":
            producer_type = "external_llm" if remote else "local_llm"
            producer_id = (
                f"{provider}/{attributes.get('gen_ai.request.model') or model or 'unknown'}"
            )
            producer_version = str(model or "unknown")
            models_used = [str(model)] if model is not None else None
            response_id = attributes.get("gen_ai.response.id")
            if isinstance(response_id, str) and response_id:
                provider_refs = [ProviderRef(provider, response_id)]
        elif kind == "tool":
            producer_type = "tool"
            tool_name = attributes.get("gen_ai.tool.name")
            producer_id = (
                f"tool/{tool_name if isinstance(tool_name, str) and tool_name else 'unknown'}"
            )
            producer_version = "unknown"
            input_prompt = content_text(span, "gen_ai.tool.call.arguments")
            content = content_text(span, "gen_ai.tool.call.result")
            tools_invoked = [str(tool_name)] if isinstance(tool_name, str) and tool_name else None
        elif kind == "agent":
            producer_type = "agent"
            agent_name = attributes.get("gen_ai.agent.name") or attributes.get("gen_ai.agent.id")
            producer_id = (
                f"agent/{agent_name if isinstance(agent_name, str) and agent_name else 'unknown'}"
            )
            producer_version = str(attributes.get("gen_ai.agent.version") or "unknown")
            models_used = [str(model)] if model is not None else None
        else:
            producer_type = "orchestrator"
            workflow_name = attributes.get("gen_ai.workflow.name")
            producer_id = f"workflow/{workflow_name if isinstance(workflow_name, str) and workflow_name else 'unknown'}"
            producer_version = "unknown"

        extensions = {
            "x-hcpl-retroactive": {"source": source, "recorded_at": recorded_at},
            "x-otel-span": {
                "trace_id": span.trace_id,
                "span_id": span.span_id,
                "parent_span_id": span.parent_span_id,
                "name": span.name,
                "attributes": {k: attributes[k] for k in SPAN_ATTRIBUTES if k in attributes},
            },
        }
        # The record takes the records of the spans it started (already
        # emitted, in start order) as its inputs.
        child_records = [records[child_id] for child_id in children.get(span.span_id, [])]
        record = emitter.emit(
            producer_type=producer_type,
            producer_id=producer_id,
            producer_version=producer_version,
            operation=operation,
            content=content or "",
            execution_environment="remote" if remote else "local",
            timestamp_utc=to_timestamp(span.end_ns),
            parent_records=child_records or None,
            system_prompt=system_prompt,
            input_prompt=input_prompt,
            parameters=parameters,
            models_used=models_used,
            provider_refs=provider_refs,
            tools_invoked=tools_invoked,
            extensions=extensions,
            record_id=record_id_for(signer.key_id, span),
            signer=conversion_signer,
        )
        records[span.span_id] = record
        return record

    def walk(span: Span) -> None:
        for child_id in children.get(span.span_id, []):
            walk(by_id[child_id])
        emit(span)

    for root_id in roots:
        walk(by_id[root_id])
    return records


def _vocabulary(value: Any) -> str:
    """The vocabulary text of an enum member or of a plain extension string."""
    return str(getattr(value, "value", value))


def roots(records: dict[str, CPLRecord]) -> list[str]:
    """The span ids whose record is not an input of any other record, in order."""
    referenced = {
        ref.ref_id
        for record in records.values()
        for ref in record.input_refs
        if ref.ref_type == "cpl_record"
    }
    return [span_id for span_id, record in records.items() if record.record_id not in referenced]


def key_file(signer: Signer) -> bytes:
    """The key file bytes (PEL 5.1) for *signer*."""
    return pel.canonicalize(
        [
            {
                "key_id": signer.key_id,
                "algorithm": "ed25519",
                "public_key": signer.public_key_b64url,
                "signer_id": signer.signer_id,
            }
        ]
    )


class ConversionSigner:
    """Signs every record at the conversion time (the fixed ``signed_at``)."""

    def __init__(self, signer: Signer, signed_at: str) -> None:
        """Wrap *signer*; every signature carries *signed_at*."""
        self._signer = signer
        self._signed_at = signed_at

    def signature_for(self, record: dict[str, Any]) -> dict[str, str]:
        """The signature of *record*, with ``signed_at`` the conversion time."""
        return self._signer.signature_for(record, self._signed_at)


def leaked_values(spans: list[Span], text: str) -> list[str]:
    """``"<span_id> <key>"`` for each content value found in *text*, raw or JSON-escaped."""
    found: list[str] = []
    for span in spans:
        for key in sorted(span.attributes):
            if key not in CONTENT_ATTRIBUTES:
                continue
            value = span.attributes[key]
            if not isinstance(value, str):
                continue
            if value in text or json.dumps(value)[1:-1] in text:
                found.append(f"{span.span_id} {key}")
    return found


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Convert an OTLP/JSON GenAI trace to CPL records")
    parser.add_argument(
        "trace",
        nargs="?",
        default=str(HERE / "trace.json"),
        help="path to the OTLP/JSON trace (defaults to %(default)s)",
    )
    parser.add_argument("--out", metavar="DIR", help="directory for keys.json and the bundles")
    parser.add_argument(
        "--seed",
        metavar="HEX",
        help="tests only: the Ed25519 seed (64 hex digits) to sign with",
    )
    parser.add_argument(
        "--now",
        metavar="TIMESTAMP",
        help="tests only: the conversion time (CPL 3.1 timestamp)",
    )
    args = parser.parse_args(argv)
    if args.seed is not None and re.fullmatch(r"[0-9a-f]{64}", args.seed) is None:
        parser.error("--seed must be 64 lowercase hex digits")
    if args.now is not None and TIMESTAMP_RE.fullmatch(args.now) is None:
        parser.error("--now must be a CPL 3.1 timestamp such as 2026-09-23T10:00:00.000Z")

    spans = load_spans(Path(args.trace))
    private_key = (
        b64url_encode(bytes.fromhex(args.seed)) if args.seed is not None else generate_keypair()[0]
    )
    signer = Signer(private_key, "otel-converter")
    records = convert(spans, signer, "otel:" + Path(args.trace).name, args.now)
    for span_id, record in records.items():
        span = next(s for s in spans if s.span_id == span_id)
        print(
            f"span {span_id} {span.name!r} -> {record.record_id} "
            f"{_vocabulary(record.origin.producer_type)} "
            f"{_vocabulary(record.transformation.operation)} "
            f"inputs={len(record.input_refs)}"
        )
    print(f"records: {len(records)} from {len(spans)} spans")

    if not records:
        print("no mapped GenAI spans found; nothing to convert")
        return 1

    keys = key_file(signer)
    if args.out:
        out_dir = Path(args.out)
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "keys.json").write_bytes(keys)

    ok = True
    leaked: list[str] = []
    for root_id in roots(records):
        span = next(s for s in spans if s.span_id == root_id)
        store = MemoryRecordStore(list(records.values()))
        bundle = collect(records[root_id], store, f"otel-span-{root_id}")
        output_messages = span.attributes.get("gen_ai.output.messages")
        artifact = output_messages.encode("utf-8") if isinstance(output_messages, str) else None
        report: ChainReport = verify_bundle(bundle, keys, artifact=artifact)
        print(
            f"chain {root_id}: {len(bundle['records'])} records, "
            f"verified: {report.valid} {report.error_code or ''}"
            f"(retroactive: {len(report.retroactive_records)})"
        )
        tampered = copy.deepcopy(bundle)
        tampered["records"][0]["origin"]["producer_id"] += "-tampered"
        bad: ChainReport = verify_bundle(tampered, keys)
        print(f"chain {root_id} with one record tampered, verified: {bad.valid} ({bad.error_code})")
        ok = ok and report.valid and not bad.valid
        if not bad.valid and bad.error_code != "record_hash_mismatch":
            ok = False
        bundle_bytes = pel.canonicalize(bundle)
        leaked += leaked_values(spans, bundle_bytes.decode("utf-8"))
        if args.out:
            (Path(args.out) / f"bundle-{root_id}.json").write_bytes(bundle_bytes)

    print(f"content attribute values in the records: {len(leaked)}")
    return 0 if ok and not leaked else 1


if __name__ == "__main__":
    sys.exit(main())
