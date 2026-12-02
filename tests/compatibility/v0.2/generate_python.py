"""Freeze a new synthetic bundle using the historical Python 0.2.0 SDK."""

import json
import sys
from pathlib import Path

from hornet_cpl import CPLEmitter, __version__, pel
from hornet_cpl.chain import MemoryRecordStore, collect, verify_bundle
from hornet_cpl.signing import Signer, generate_keypair, key_id_for

if __version__ != "0.2.0":
    raise RuntimeError("Run against the historical Python 0.2.0 SDK")

root = Path(sys.argv[1])
root.mkdir(parents=True)
signer_id = "python-fixture-signer"
timestamp = "2026-12-01T15:00:00.000Z"
seed, public = generate_keypair()
signer = Signer(seed, signer_id)
emitter = CPLEmitter()
artifact = b'{"kind":"synthetic-python-report","schema":1}\n'
keys = pel.canonicalize(
    [{"key_id": key_id_for(public), "algorithm": "ed25519", "public_key": public}]
)


def emit(operation, content, ordinal, parents=()):
    value = emitter.emit(
        "tool",
        "python-fixture",
        operation,
        content,
        producer_version=__version__,
        record_id=f"cpl:950e8400-e29b-41d4-a716-44665544002{ordinal}",
        timestamp_utc=timestamp,
        parent_records=parents,
    )
    return value.with_signature(signer.signature_for(value.to_dict(), timestamp))


first = emit("retrieve", b"synthetic source\n", 1)
terminal = emit("compose", artifact, 2, [first])
bundle = pel.canonicalize(collect(terminal, MemoryRecordStore([first]), "artifact.json"))
report = verify_bundle(bundle, keys, artifact)
if not report.valid or not report.artifact_checked:
    raise RuntimeError("Historical Python verifier rejected the fixture")
files = {
    "artifact.json": artifact,
    "bundle.json": bundle,
    "public-keys.json": keys,
    "report.json": pel.canonicalize(report.to_dict()),
}
for name, data in files.items():
    (root / name).write_bytes(data)
print(
    json.dumps(
        {
            "id": root.name,
            "signing": "python-sdk-signer",
            "terminal_record_id": terminal.record_id,
            "record_count": 2,
            "files": {name: pel.hash_bytes(data) for name, data in files.items()},
        }
    )
)
