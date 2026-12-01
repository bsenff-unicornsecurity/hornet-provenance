"""
Offline-verify demo network guard, loaded as ``sitecustomize`` (guard/ first on
PYTHONPATH): socket connect and lookup entry points raise OSError and log each
attempt to the file named by ``HCPL_NET_LOG``.
"""

from __future__ import annotations

import os
import socket
from collections.abc import Callable
from typing import Any, NoReturn

MARK = "network access blocked"


def _deny(name: str) -> Callable[..., NoReturn]:
    def blocked(*args: Any, **kwargs: Any) -> NoReturn:
        log = os.environ.get("HCPL_NET_LOG")
        if log:
            with open(log, "a", encoding="utf-8") as handle:
                handle.write(f"python {name}\n")
        raise OSError(f"hornet-cpl offline demo: {MARK} ({name})")

    return blocked


def _block(module: Any, name: str) -> None:
    setattr(module, name, _deny(f"{module.__name__}.{name}"))


class _BlockedSocket(socket.socket):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        _deny("socket.socket")()


socket.socket = _BlockedSocket  # type: ignore[misc]
_block(socket, "create_connection")
_block(socket, "getaddrinfo")
_block(socket, "gethostbyname")
_block(socket, "gethostbyname_ex")
_block(socket, "gethostbyaddr")
