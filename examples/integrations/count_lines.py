#!/usr/bin/env python3
"""
Count the lines of integration code in each example (evidence for claim K7).

The integration code of an example is what sits between its integration
markers, ``# --- integration begin ---`` / ``# --- integration end ---`` for
the Python examples and ``// --- integration begin ---`` /
``// --- integration end ---`` for the JavaScript ones: everything an
application adds to an existing model or tool call to emit a signed CPL
record. Counted are the lines that are not blank, not comments and not
docstrings (the Python rules) or not comments (the JavaScript rules). The
Python files are formatted with black and the JavaScript ones with prettier,
both at line length 100, so the count is not squeezed by long lines.

Usage::

    python examples/integrations/count_lines.py
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
EXAMPLES = (
    "openai_compatible.py",
    "anthropic_messages.py",
    "tool_call.py",
    "openai_compatible.mjs",
    "anthropic_messages.mjs",
    "tool_call.mjs",
)
PYTHON_BEGIN = "# --- integration begin ---"
PYTHON_END = "# --- integration end ---"
JS_BEGIN = "// --- integration begin ---"
JS_END = "// --- integration end ---"
# Stripped-line prefixes that make a JavaScript line a comment.
JS_COMMENT_PREFIXES = ("//", "/*", "*")


def integration_lines(path: Path) -> int:
    """Return the number of code lines between the markers of *path*."""
    begin: str
    end: str
    comment_prefixes: tuple[str, ...]
    if path.suffix == ".mjs":
        begin, end, comment_prefixes = JS_BEGIN, JS_END, JS_COMMENT_PREFIXES
    else:
        begin, end, comment_prefixes = PYTHON_BEGIN, PYTHON_END, ("#",)
    inside = False
    count = 0
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line == begin:
            inside = True
            continue
        if line == end:
            return count
        if not inside or not line or line.startswith(comment_prefixes):
            continue
        if line.startswith('"""') and line.endswith('"""') and len(line) >= 6:
            continue  # a one-line docstring (Python only; the JS examples use //)
        count += 1
    raise ValueError(f"{path.name}: integration markers missing or unbalanced")


def counts() -> dict[str, int]:
    return {name: integration_lines(HERE / name) for name in EXAMPLES}


def main() -> int:
    for name, count in counts().items():
        print(f"{name:<24} {count:>3} lines of integration code")
    return 0


if __name__ == "__main__":
    sys.exit(main())
