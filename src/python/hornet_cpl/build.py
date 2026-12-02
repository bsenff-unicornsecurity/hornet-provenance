"""
Build identification of the Python SDK (docs/FORMATS.md, "Build information").

:func:`build_info` names the implementation, the SDK and CPL versions and,
when the package runs from a git checkout of this repository, the commit it
runs from. The TypeScript and Rust SDKs record the commit when they are
built; comparing the three tells a stale build (a ``dist/`` or ``target/``
older than the source) from a current one.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
from typing import Any

__all__ = ["IMPLEMENTATION", "build_info"]

#: The implementation name reported by :func:`build_info`.
IMPLEMENTATION: str = "python"

_COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")


def _git(here: str, *args: str) -> str | None:
    """Return the stripped stdout of ``git -C here args``, or ``None``."""
    try:
        result = subprocess.run(
            ["git", "-C", here, *args],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return result.stdout.strip() if result.returncode == 0 else None


def _source_commit() -> str | None:
    """Return the commit of the checkout this package runs from, or ``None``.

    The package must be this repository's ``src/python/hornet_cpl`` (an
    installed copy inside some other repository reports ``None``).
    """
    here = os.path.dirname(os.path.abspath(__file__))
    top = _git(here, "rev-parse", "--show-toplevel")
    if top is None:
        return None
    try:
        if not os.path.samefile(os.path.join(top, "src", "python", "hornet_cpl"), here):
            return None
    except OSError:
        return None
    commit = _git(here, "rev-parse", "HEAD")
    return commit if commit is not None and _COMMIT_RE.fullmatch(commit) else None


def _packaged_commit() -> str | None:
    try:
        commit = Path(__file__).with_name("_build_commit.txt").read_text("ascii").strip()
    except (OSError, UnicodeError):
        return None
    return commit if _COMMIT_RE.fullmatch(commit) else None


def build_info() -> dict[str, Any]:
    """Return ``{implementation, sdk_version, cpl_version, commit}``.

    ``commit`` is the 40-hex commit the SDK runs from, or ``None`` when it
    cannot be determined (an unstamped build).
    """
    from . import __version__
    from .types import CPL_VERSION

    return {
        "implementation": IMPLEMENTATION,
        "sdk_version": __version__,
        "cpl_version": CPL_VERSION,
        "commit": _packaged_commit() or _source_commit(),
    }
