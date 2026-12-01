"""List the exact values a CPL/PEL bundle discloses for a local publication review."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Iterator

from hornet_cpl import DEFAULT_LIMITS, parse_strict

LINKABLE_FIELDS = frozenset(
    {
        "record_id",
        "parent_id",
        "ref_id",
        "request_id",
        "producer_id",
        "signer_id",
        "key_id",
        "hash_key_id",
        "public_key",
        "case_id",
        "tenant_id",
        "timestamp_utc",
        "signed_at",
        "not_before",
        "not_after",
        "timestamp_token",
    }
)


def disclosed_fields(value: Any, path: tuple[str, ...] = ()) -> Iterator[dict[str, Any]]:
    """Yield disclosed values and fields that warrant linkability review."""
    if isinstance(value, dict) and value:
        for name, member in value.items():
            yield from disclosed_fields(member, (*path, name))
    elif isinstance(value, list) and value:
        for index, member in enumerate(value):
            yield from disclosed_fields(member, (*path, str(index)))
    else:
        name = path[-1] if path else ""
        yield {
            "path": "".join("/" + part.replace("~", "~0").replace("/", "~1") for part in path),
            "value": value,
            "linkable": (
                name in LINKABLE_FIELDS
                or name.endswith("_hash")
                or isinstance(value, str)
                and value.startswith("sha256:")
                or "extensions" in path
            ),
        }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    limit = DEFAULT_LIMITS["max_bundle_bytes"]
    with args.bundle.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        parser.error("bundle exceeds the default verifier byte limit")
    bundle = parse_strict(data)
    if not isinstance(bundle, dict) or not isinstance(bundle.get("records"), list):
        parser.error("expected a CPL bundle object")
    for field in disclosed_fields(bundle):
        print(json.dumps(field, ensure_ascii=True))


if __name__ == "__main__":
    main()
