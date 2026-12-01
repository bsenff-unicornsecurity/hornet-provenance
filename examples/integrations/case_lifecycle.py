"""Synthetic case lifecycle with private decision evidence and scoped export verification."""

from __future__ import annotations

import argparse
from pathlib import Path
from secrets import token_urlsafe

from hornet_cpl import (
    CPLEmitter,
    CPLRecord,
    InputRef,
    MemoryRecordStore,
    Signer,
    collect,
    extensions,
    generate_keypair,
    key_id_for,
    pel,
    validator,
    verify_bundle,
)

CASE_TYPE = "x-example-case"
CASE_CONTEXT = "x-example-case-context"
CASE_ID = "case-demo-42"
TENANT_ID = "tenant-demo"


def verify_case(
    bundle: bytes,
    keys: bytes,
    artifact: bytes,
    *,
    expected_tenant: str,
    expected_case: str,
    expected_terminal: str,
) -> None:
    """Check exact bytes and trusted signatures, then apply caller-supplied case policy."""
    report = verify_bundle(bundle, keys, artifact=artifact)
    if not (report.valid and report.artifact_checked):
        raise ValueError(f"bundle verification failed: {report.error_code}")

    # A successful strict verification admits this exact immutable byte string.
    records = validator.parse_strict(bundle)["records"]
    if records[-1]["record_id"] != expected_terminal:
        raise ValueError("unexpected terminal record")
    for record in records:
        scope = record.get("extensions", {}).get(CASE_CONTEXT)
        if (
            not isinstance(scope, dict)
            or scope.get("tenant_id") != expected_tenant
            or scope.get("case_id") != expected_case
        ):
            raise ValueError(f"unexpected scope for {record['record_id']}")


def build_case() -> tuple[bytes, bytes, bytes, str]:
    """Return a bundle, public key file, exact report bytes and terminal record ID."""
    private_key, public_key = generate_keypair()
    signer_id = "demo-receipt-service"
    signer = Signer(private_key, signer_id=signer_id)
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
    emitter = CPLEmitter()
    scope = {"tenant_id": TENANT_ID, "case_id": CASE_ID}
    opened = extensions.transition(CASE_TYPE, CASE_ID, None, "open", sequence=1)
    # Bind the redacted event actually available to the service. The locator is
    # an assertion in signed metadata and identifies a separate raw vendor event.
    redacted_event = pel.canonicalize({"category": "identity", "event_id": "demo-1"})
    intake = emitter.emit(
        producer_type="tool",
        producer_id="demo-intake",
        operation="x-hcpl-create",
        content=extensions.transition_content("x-hcpl-create", opened),
        input_refs=[
            extensions.subject_ref(CASE_TYPE, CASE_ID),
            InputRef.for_content("document", "redacted-demo-1", redacted_event),
        ],
        extensions={
            CASE_CONTEXT: {**scope, "vendor_locator": "demo-stream:3:117"},
            extensions.TRANSITION: opened,
        },
        signer=signer,
    )

    def disposition(
        value: str,
        parent: CPLRecord,
        *,
        replaces: CPLRecord | None = None,
    ) -> CPLRecord:
        # Keep this whole container in protected storage in a real integration.
        # The salt stays out of the record and the exported bundle.
        private_decision = pel.canonicalize({"decision": value, "salt": token_urlsafe(32)})
        metadata = {CASE_CONTEXT: scope}
        parents = [parent]
        if replaces is not None:
            parents.append(replaces)
            metadata[extensions.RELATIONS] = extensions.relations(
                {replaces.record_id: "supersedes"}
            )
        record = emitter.emit(
            producer_type="human",
            producer_id="demo-analyst-1",
            operation="decide",
            content=private_decision,
            parent_records=parents,
            extensions=metadata,
            signer=signer,
        )
        report = validator.validate_record(
            record.to_dict(), keys, content=private_decision, require_signature=True
        )
        if not report.valid:
            raise RuntimeError(f"private decision did not verify: {report.error_code}")
        return record

    first = disposition("escalate", intake)
    corrected = disposition("close", intake, replaces=first)
    closed = extensions.transition(CASE_TYPE, CASE_ID, "open", "closed", sequence=2)
    close = emitter.emit(
        producer_type="orchestrator",
        producer_id="demo-case-workflow",
        operation="x-hcpl-transition",
        content=extensions.transition_content("x-hcpl-transition", closed),
        input_refs=[extensions.subject_ref(CASE_TYPE, CASE_ID)],
        parent_records=[intake, corrected],
        extensions={
            CASE_CONTEXT: scope,
            extensions.TRANSITION: closed,
            extensions.RELATIONS: extensions.relations({intake.record_id: "supersedes"}),
        },
        signer=signer,
    )
    artifact = pel.canonicalize({"case_id": CASE_ID, "state": "closed"})
    export = emitter.emit(
        producer_type="tool",
        producer_id="demo-export",
        operation="compose",
        content=artifact,
        parent_records=[close],
        extensions={CASE_CONTEXT: scope},
        signer=signer,
    )
    store = MemoryRecordStore()
    for record in emitter.get_records():
        store.put(record)
    bundle = pel.canonicalize(collect(export, store, name="case.json"))
    return bundle, keys, artifact, export.record_id


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="new directory for public proof files")
    args = parser.parse_args()

    bundle, keys, artifact, terminal = build_case()
    verify_case(
        bundle,
        keys,
        artifact,
        expected_tenant=TENANT_ID,
        expected_case=CASE_ID,
        expected_terminal=terminal,
    )
    if args.out is not None:
        args.out.mkdir(parents=True, exist_ok=False)
        (args.out / "case.json").write_bytes(artifact)
        (args.out / "case.json.provenance.json").write_bytes(bundle)
        (args.out / "demo-keys.json").write_bytes(keys)
    print(f"Verified case export with terminal {terminal}")


if __name__ == "__main__":
    main()
