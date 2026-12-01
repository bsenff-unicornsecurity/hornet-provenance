#!/usr/bin/env python3
"""Acceptance helper: verify that a Markdown document cites enough reachable https sources.

Usage: python scripts/check_links.py FILE [--min N]

Exits non-zero if FILE has fewer than N distinct https links, or if any link is unreachable.
403/429 responses count as reachable (the page exists but blocks automated clients).
Standard library only.
"""
import argparse
import re
import sys
import urllib.error
import urllib.request

LINK = re.compile(r"https://[^\s)>\]\"'`]+")


def reachable(url: str) -> tuple[bool, str]:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (hcpl-linkcheck)"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status < 400, str(resp.status)
    except urllib.error.HTTPError as e:
        return e.code in (403, 429), str(e.code)
    except Exception as e:  # DNS, TLS, timeout
        return False, type(e).__name__


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--min", type=int, default=1)
    a = ap.parse_args()
    links = sorted({u.rstrip(".,;:") for u in LINK.findall(open(a.file, encoding="utf-8").read())})
    if len(links) < a.min:
        print(f"FAIL: {len(links)} distinct https links, need >= {a.min}")
        return 1
    bad = [(u, why) for u in links for ok, why in [reachable(u)] if not ok]
    for u, why in bad:
        print(f"UNREACHABLE ({why}): {u}")
    print(f"{len(links)} links checked, {len(bad)} unreachable")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
