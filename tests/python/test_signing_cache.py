"""
Tests for the per-encoding public key cache of verify_ed25519 (PEL 4.6).

The cache (``_PUBLIC_KEY_CACHE``) stores, per 32-byte public key encoding, the
result of the checks on A (canonical point, not small-order) and the library
key object. These tests pin the behaviour the cache must keep: A is checked
(and its key object built) once per key encoding, R and S are checked for
every signature, every per-signature rejection still happens with a warm
cache, bad keys are cached as bad, and the cache is bounded.
"""

import json
import random
from collections.abc import Callable, Iterator
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import hornet_cpl.signing as signing
from hornet_cpl import CPLEmitter, Operation, ProducerType
from hornet_cpl.signing import (
    ED25519_L,
    SMALL_ORDER_ENCODINGS,
    Signer,
    b64url_decode,
    generate_keypair,
    sign_ed25519,
    verify_ed25519,
    verify_signature,
)
from hornet_cpl.trust import load_key_file

#: A 32-byte string that is not a canonical point encoding.
NON_CANONICAL = bytes.fromhex("f0" + "ff" * 30 + "7f")


@pytest.fixture(autouse=True)
def empty_cache() -> Iterator[None]:
    """Start (and leave) every test with an empty public key cache."""
    signing._PUBLIC_KEY_CACHE.clear()
    yield
    signing._PUBLIC_KEY_CACHE.clear()


def _counting(calls: list[bytes], func: Callable[[bytes], Any]) -> Callable[[bytes], Any]:
    """Return *func* that also appends ``bytes(arg)`` to *calls* on every call."""

    def wrapper(arg: bytes) -> Any:
        calls.append(bytes(arg))
        return func(arg)

    return wrapper


def test_public_key_decoded_once_r_every_signature(monkeypatch: pytest.MonkeyPatch) -> None:
    """A is checked (and its key object built) once; R is checked per signature."""
    private_key, public_b64 = generate_keypair()
    signer = Signer(private_key, "cache-test")
    assert public_b64 == signer.public_key_b64url
    emitter = CPLEmitter()
    records = [
        emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="p",
            operation=Operation.GENERATE,
            content=f"record {i}",
            signer=signer,
        ).to_dict()
        for i in range(100)
    ]
    key_file = json.dumps(
        [
            {
                "key_id": signer.key_id,
                "algorithm": "ed25519",
                "public_key": signer.public_key_b64url,
            }
        ]
    )
    store = load_key_file(key_file)
    public = b64url_decode(signer.public_key_b64url, 32)
    r_points = {
        b64url_decode(record["integrity"]["signature"]["value"], 64)[:32] for record in records
    }
    assert len(r_points) == 100

    canonical: list[bytes] = []
    small: list[bytes] = []
    handles: list[bytes] = []
    monkeypatch.setattr(
        signing, "is_canonical_point", _counting(canonical, signing.is_canonical_point)
    )
    monkeypatch.setattr(signing, "is_small_order", _counting(small, signing.is_small_order))
    monkeypatch.setattr(
        Ed25519PublicKey,
        "from_public_bytes",
        staticmethod(_counting(handles, Ed25519PublicKey.from_public_bytes)),
    )

    for _ in range(2):
        for record in records:
            assert verify_signature(record, store).valid

    for calls in (canonical, small):
        assert calls.count(public) == 1
        assert sum(1 for point in calls if point in r_points) == 200
        assert len(calls) == 201
    assert handles == [public]


def test_warm_key_keeps_every_signature_check() -> None:
    """With the key cached, every per-signature check still runs in order."""
    seed, public_b64 = generate_keypair()
    public = b64url_decode(public_b64, 32)
    seed2, public2_b64 = generate_keypair()
    public2 = b64url_decode(public2_b64, 32)
    message = b"warm"
    signature = sign_ed25519(seed, message)
    assert verify_ed25519(public, signature, message)
    assert verify_ed25519(public, signature, message)
    s = int.from_bytes(signature[32:], "little")
    for forged in (
        signature[:32] + (s + ED25519_L).to_bytes(32, "little"),
        SMALL_ORDER_ENCODINGS[2] + signature[32:],
        SMALL_ORDER_ENCODINGS[1] + bytes(32),
        NON_CANONICAL + signature[32:],
    ):
        assert not verify_ed25519(public, forged, message)
    assert not verify_ed25519(public, signature, b"other")

    signature2 = sign_ed25519(seed2, message)
    assert verify_ed25519(public2, signature2, message)
    assert not verify_ed25519(public2, signature, message)
    assert not verify_ed25519(public, signature2, message)


def test_bad_public_key_rejected_every_time() -> None:
    """A bad key is cached as bad and rejected on every call."""
    for key in (SMALL_ORDER_ENCODINGS[2], SMALL_ORDER_ENCODINGS[4], NON_CANONICAL):
        for _ in range(3):
            assert not verify_ed25519(key, SMALL_ORDER_ENCODINGS[1] + bytes(32), b"m")
        assert signing._PUBLIC_KEY_CACHE[key].ok is False


def test_cache_is_bounded() -> None:
    """The cache never holds more than _PUBLIC_KEY_CACHE_SIZE keys."""
    assert signing._PUBLIC_KEY_CACHE_SIZE == 1024
    rng = random.Random(7)
    peak = 0
    for _ in range(2600):
        verify_ed25519(rng.randbytes(32), bytes(64), b"m")
        peak = max(peak, len(signing._PUBLIC_KEY_CACHE))
    assert 0 < peak <= 1024

    seed, public_b64 = generate_keypair()
    public = b64url_decode(public_b64, 32)
    signature = sign_ed25519(seed, b"fresh")
    assert verify_ed25519(public, signature, b"fresh")
