#!/usr/bin/env python3
"""Emit the merge record of one card (provenance/DESIGN.md section 3.6).

Usage:
    emit_merge_record.py CARD_KEY --board-json F --key F
        [--git-repo .] [--signer-id operator] [--out-dir provenance/records]
        [--retroactive]

Inputs, in order: the record of the first parent's state (the previous
merge record, or the genesis record at the baseline), the card's work
record, then its review and verify records. Content: the tree manifest of
the merge commit. Idempotent; the key and its path are never printed.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import release_chain as rc  # noqa: E402


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("card_key")
    p.add_argument("--board-json", required=True)
    p.add_argument("--git-repo", default=".")
    p.add_argument("--key", required=True, help="operator private key file (mode 0600)")
    p.add_argument("--signer-id", default="operator")
    p.add_argument("--out-dir", default="provenance/records")
    p.add_argument("--retroactive", action="store_true")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    return rc.run_main(_main, argv)


def _main(argv: Sequence[str] | None) -> int:
    args = _parser().parse_args(argv)
    card = rc.load_card(args.board_json, args.card_key)
    key = args.card_key
    repo = args.git_repo
    merge = rc.resolve_commit(repo, rc.meta_str(card, "merge_commit") or "")
    store = rc.RecordDir(args.out_dir)
    signer = rc.load_signer(args.key, args.signer_id)
    manifester = rc.TreeManifester(repo)

    inputs = [rc.ref_to(rc.base_record(store, manifester, repo, rc.first_parent(repo, merge)))]
    inputs.append(rc.ref_to(store.one("work", key)))
    inputs += [rc.ref_to(r) for r in store.find("review", key)]
    inputs += [rc.ref_to(r) for r in store.find("verify", key)]
    version = rc.git(repo, "--version").decode().strip().replace("git version ", "git@")
    record = rc.build_record(
        step="merge",
        key=key,
        producer_type="human",
        producer_id="operator",
        producer_version=version,
        operation="decide",
        description=f"Squash merge of {key}; content is the tree manifest of the merge commit",
        content=manifester.manifest(merge),
        inputs=inputs,
        timestamp_utc=rc.commit_time(repo, merge),
        retroactive=bool(args.retroactive),
        recorded_at=rc.utc_now() if args.retroactive else None,
    )
    rc.report(rc.emit(store, signer, record), "merge")
    return 0


if __name__ == "__main__":
    sys.exit(main())
