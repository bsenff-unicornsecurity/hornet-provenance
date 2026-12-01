"""Build a complete and a still-valid incomplete signed synthetic export."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from hornet_cpl.chain import MemoryRecordStore, collect
from hornet_cpl.emitter import CPLEmitter
from hornet_cpl.signing import Signer, generate_keypair


def write_example(out: Path) -> None:
    """Write both bundles, their exact shared artifact, and public verification keys."""
    seed, _ = generate_keypair()
    signer = Signer(seed, "demo-inventory")
    emitter = CPLEmitter()
    first = emitter.emit(
        "tool", "intake", "retrieve", b"synthetic event A", signer=signer
    )
    second = emitter.emit(
        "tool", "intake", "retrieve", b"synthetic event B", signer=signer
    )
    expected = sorted(
        (
            {"record_id": item.record_id, "record_hash": item.integrity.record_hash}
            for item in (first, second)
        ),
        key=lambda item: item["record_id"],
    )
    data = b'{"state":"closed","synthetic":true}\n'
    out.mkdir(parents=True, exist_ok=True)
    (out / "case.json").write_bytes(data)
    (out / "keys.json").write_text(
        json.dumps(
            [
                {
                    "algorithm": "ed25519",
                    "key_id": signer.key_id,
                    "public_key": signer.public_key_b64url,
                    "signer_id": "demo-inventory",
                }
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    for name, parents in (("complete", (first, second)), ("missing", (first,))):
        export = emitter.emit(
            "tool",
            "exporter",
            "compose",
            data,
            parent_records=parents,
            extensions={"x-hcpl-export-inventory": expected},
            signer=signer,
        )
        bundle = collect(export, MemoryRecordStore([*parents, export]), "case.json")
        (out / f"{name}.provenance.json").write_text(
            json.dumps(bundle, separators=(",", ":")) + "\n", encoding="utf-8"
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    write_example(parser.parse_args().out)
