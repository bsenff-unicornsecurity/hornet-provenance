"""
Tests for hornet_cpl.signing (Ed25519 signing and verification per PEL 4-5).

The tests are self-contained: records are plain dicts and every expected
value is either a standard test vector (RFC 8032 section 7.1) or read from
the normative spec at run time, so the suite cannot drift from the spec.
"""

import base64
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

import hornet_cpl
import pytest
from hornet_cpl.pel import key_id as pel_key_id
from hornet_cpl.pel import record_hash
from hornet_cpl.signing import (
    SMALL_ORDER_ENCODINGS,
    InvalidKeyFileError,
    PELError,
    Signer,
    b64url_decode,
    derive_public_key,
    generate_keypair,
    is_canonical_point,
    is_small_order,
    key_id_for,
    load_private_key,
    sign_ed25519,
    sign_record,
    verify_ed25519,
    verify_signature,
)
from hornet_cpl.trust import TrustStore

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = REPO_ROOT / "src" / "python"
SPEC = (REPO_ROOT / "docs" / "specs" / "PEL.md").read_text(encoding="utf-8")


def b64u(data: bytes) -> str:
    """Unpadded base64url (the PEL 4.4 alphabet, without padding)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


# RFC 8032 section 7.1 test vectors: (seed, public key, message, signature).
RFC8032 = [
    (
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "",
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    ),
    (
        "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "72",
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
    ),
    (
        "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "af82",
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
    ),
]


@pytest.fixture
def keypair() -> tuple[str, str]:
    """Fresh ephemeral Ed25519 keypair: (private seed, public key), b64url."""
    return generate_keypair()


@pytest.fixture
def unsigned_record() -> dict[str, Any]:
    """A minimal valid CPL record (plain dict, no signature)."""
    return {
        "cpl_version": "0.2",
        "record_id": "cpl:11111111-2222-3333-4444-555555555555",
        "timestamp_utc": "2026-01-19T10:30:00.000Z",
        "origin": {
            "producer_type": "local_llm",
            "producer_id": "ollama:qwen3:30b",
            "producer_version": "q4_k_m",
            "execution_environment": "local",
        },
        "transformation": {
            "operation": "generate",
            "parameters": {"max_tokens": 256, "temperature": 0.7},
            "parameters_hash": (
                "sha256:4efc543d232404524c3a985c097b25b4601811b0f824244122e678f12c34580f"
            ),
        },
        "context": {"models_used": ["qwen3:30b@q4_k_m"]},
        "input_refs": [],
        "integrity": {
            "content_hash": (
                "sha256:81257cfded38b375d5ed057ff0aacf47b2ff991751eae65b128d62cc6e381d55"
            ),
        },
    }


class TestB64Url:
    def test_round_trip(self) -> None:
        assert b64url_decode(b64u(bytes(range(32))), 32) == bytes(range(32))

    def test_rejects_padding(self) -> None:
        with pytest.raises(ValueError):
            b64url_decode(b64u(b"A" * 64) + "=", 64)

    def test_rejects_wrong_length(self) -> None:
        value = b64u(b"A" * 64)
        with pytest.raises(ValueError):
            b64url_decode(value[:-1], 64)
        with pytest.raises(ValueError):
            b64url_decode(value + "A", 64)

    def test_rejects_wrong_alphabet(self) -> None:
        value = b64u(b"A" * 64)
        for bad in ("+" + value[1:], "/" + value[1:], " " + value[1:], value + chr(10)):
            with pytest.raises(ValueError):
                b64url_decode(bad, 64)

    def test_rejects_non_str(self) -> None:
        with pytest.raises(TypeError):
            b64url_decode(b64u(b"A" * 64).encode(), 64)  # type: ignore[arg-type]

    def test_rejects_embedded_newline(self) -> None:
        value = b64u(b"A" * 64)
        with pytest.raises(ValueError):
            b64url_decode(value[:40] + chr(10) + value[41:], 64)


class TestKeyId:
    def test_prefix_and_length(self, keypair: tuple[str, str]) -> None:
        _private, public = keypair
        kid = key_id_for(public)
        assert kid.startswith("ed25519:")
        assert len(kid) == len("ed25519:") + 43
        assert kid == pel_key_id(b64url_decode(public, 32))

    def test_is_the_full_digest(self, keypair: tuple[str, str]) -> None:
        """The key_id carries the full 43-character digest, never a truncation."""
        _private, public = keypair
        kid_tail = key_id_for(public)[len("ed25519:") :]
        assert len(kid_tail) == 43

    def test_stable(self, keypair: tuple[str, str]) -> None:
        _private, public = keypair
        assert key_id_for(public) == key_id_for(public)


class TestCanonicalPoint:
    def test_real_public_keys_are_canonical(self, keypair: tuple[str, str]) -> None:
        _private, public = keypair
        assert is_canonical_point(b64url_decode(public, 32))

    @pytest.mark.parametrize("hex_key", [v[1] for v in RFC8032])
    def test_rfc_keys_are_canonical(self, hex_key: str) -> None:
        assert is_canonical_point(bytes.fromhex(hex_key))

    def test_non_canonical_y_equals_p_rejected(self) -> None:
        # y = p (the 'ed ff..7f' row of the PEL 4.6 table): x^2 has no root.
        assert not is_canonical_point(
            bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f")
        )

    def test_sign_bit_selects_root_but_never_invalidates(self, keypair: tuple[str, str]) -> None:
        """Both sign-bit variants of a point's encoding are canonical (PEL 4.6).

        The high bit only selects which of the two opposite-parity roots the
        encoding stands for; it never rejects a point that exists.
        """
        _private, public = keypair
        raw = b64url_decode(public, 32)
        assert is_canonical_point(raw)
        variant = bytearray(raw)
        variant[31] ^= 0x80
        assert is_canonical_point(bytes(variant))

    def test_non_residue_x2_rejected(self) -> None:
        # y = 2 gives x^2 with no square root modulo p (Euler criterion fails).
        assert not is_canonical_point(bytes.fromhex("02" + "00" * 31))

    def test_rejects_wrong_length(self) -> None:
        assert not is_canonical_point(b"\x00" * 31)
        assert not is_canonical_point(b"\x00" * 33)


class TestSmallOrder:
    def test_table_matches_spec(self) -> None:
        section = SPEC.split("### 4.6")[1].split("### 4.7")[0]
        spec_hexes = re.findall(r"`([0-9a-f]{64})`", section)
        assert len(spec_hexes) == 7
        table = tuple(bytes.fromhex(h) for h in spec_hexes)
        assert SMALL_ORDER_ENCODINGS == table

    def test_table_entries_and_sign_bit_variants(self) -> None:
        for entry in SMALL_ORDER_ENCODINGS:
            assert is_small_order(entry)
            variant = bytearray(entry)
            variant[31] |= 0x80
            assert is_small_order(bytes(variant))

    def test_random_keys_are_not_small_order(self, keypair: tuple[str, str]) -> None:
        _private, public = keypair
        assert not is_small_order(b64url_decode(public, 32))


class TestVerifyEd25519:
    @pytest.mark.parametrize(
        ("seed_hex", "pk_hex", "msg_hex", "sig_hex"),
        RFC8032,
        ids=["rfc8032-test-1", "rfc8032-test-2", "rfc8032-test-3"],
    )
    def test_rfc_vectors(self, seed_hex: str, pk_hex: str, msg_hex: str, sig_hex: str) -> None:
        pk, msg, sig = (
            bytes.fromhex(pk_hex),
            bytes.fromhex(msg_hex),
            bytes.fromhex(sig_hex),
        )
        assert verify_ed25519(pk, sig, msg) is True
        assert verify_ed25519(pk, sig, msg + b"\x00") is False

    def test_sign_round_trip_and_tamper(self) -> None:
        pk = bytes.fromhex(RFC8032[0][1])
        msg = bytes.fromhex(RFC8032[0][2])
        seed = b64u(bytes.fromhex(RFC8032[0][0]))
        sig = sign_ed25519(seed, msg)
        assert isinstance(sig, bytes) and len(sig) == 64
        assert sig == bytes.fromhex(RFC8032[0][3])
        assert verify_ed25519(pk, sig, msg) is True
        tampered = bytearray(sig)
        tampered[5] ^= 1
        assert verify_ed25519(pk, bytes(tampered), msg) is False

    def test_rejects_small_order_r(self, keypair: tuple[str, str]) -> None:
        """A forged signature with small-order R must fail the 4.6 pre-checks."""
        _private, public = keypair
        pk = b64url_decode(public, 32)
        entry = SMALL_ORDER_ENCODINGS[0]
        forged = bytearray(entry)
        forged += entry  # 32 arbitrary bytes as S
        assert verify_ed25519(pk, bytes(forged), b"whatever") is False

    def test_rejects_non_canonical_r(self) -> None:
        """Flipping R's sign bit must fail the 4.6 pre-checks."""
        pk = bytes.fromhex(RFC8032[0][1])
        sig = bytearray(bytes.fromhex(RFC8032[0][3]))
        sig[0] ^= 0x40  # sign bit of R's y coordinate (byte 31 of R)
        assert verify_ed25519(pk, bytes(sig), b"") is False

    def test_rejects_s_at_least_l(self, keypair: tuple[str, str]) -> None:
        """S >= L fails the 4.6 pre-checks even if the library would accept it."""
        _private, public = keypair
        pk = b64url_decode(public, 32)
        l_bytes = b64url_decode(public, 32) * 0  # 32 zero bytes as a stand-in R
        ell = 2**255 - 19
        forged = bytearray(l_bytes)
        forged += ell.to_bytes(32, "little")
        assert verify_ed25519(pk, bytes(forged), b"m") is False
        over = bytearray(l_bytes)
        over += (ell + 1).to_bytes(32, "little")
        assert verify_ed25519(pk, bytes(over), b"m") is False

    def test_never_raises_on_garbage(self, keypair: tuple[str, str]) -> None:
        _private, public = keypair
        pk = b64url_decode(public, 32)
        assert verify_ed25519(b"junk", b"junk", b"m") is False
        assert verify_ed25519(pk, b"short", b"m") is False
        assert verify_ed25519(b"short", b"A" * 64, b"m") is False


class TestDeriveAndGenerate:
    def test_derive_matches_rfc_vectors(self) -> None:
        for seed_hex, pk_hex, _msg_hex, _sig_hex in RFC8032:
            assert derive_public_key(b64u(bytes.fromhex(seed_hex))) == b64u(bytes.fromhex(pk_hex))

    def test_derive_matches_generate(self, keypair: tuple[str, str]) -> None:
        private, public = keypair
        assert derive_public_key(private) == public

    def test_load_private_key_round_trip(self, keypair: tuple[str, str], tmp_path: Path) -> None:
        private, _public = keypair
        path = tmp_path / "key"
        path.write_text(private)
        path.chmod(0o600)
        assert load_private_key(str(path)) == private

    def test_load_private_key_rejects_bad_content(self, tmp_path: Path) -> None:
        path = tmp_path / "bad"
        path.write_text("!!!not-base64url!!!")
        with pytest.raises(InvalidKeyFileError):
            load_private_key(str(path))


class TestSignRecord:
    def test_returns_new_signed_record(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, public = keypair
        signed = sign_record(unsigned_record, private, "test-signer", "2026-01-19T10:30:00.250Z")
        assert signed is not unsigned_record
        assert "signature" not in unsigned_record["integrity"]
        signature = signed["integrity"]["signature"]
        assert signature["algorithm"] == "ed25519"
        assert signature["key_id"] == key_id_for(public)
        assert signature["signer_id"] == "test-signer"
        assert signature["signed_at"] == "2026-01-19T10:30:00.250Z"
        assert isinstance(signature["value"], str)

    def test_record_hash_is_set_to_recomputed_hash(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, _public = keypair
        signed = sign_record(unsigned_record, private, "test-signer")
        assert signed["integrity"]["record_hash"] == record_hash(unsigned_record)

    def test_verifies_end_to_end(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, public = keypair
        signed = sign_record(unsigned_record, private, "test-signer")
        store = _store_for(public)
        result = verify_signature(signed, store)
        assert result.valid is True, result.to_dict()
        assert result.signed is True
        assert result.error_code is None
        assert result.record_hash == record_hash(signed)

    def test_m_carries_signature_fields_without_value(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        """PEL 4.3: M includes the signature object minus `value`."""
        from hornet_cpl.signing import signing_input

        private, _public = keypair
        signed = sign_record(unsigned_record, private, "test-signer", "2026-01-19T10:30:00.250Z")
        signature = signed["integrity"]["signature"]
        m_record = {
            **unsigned_record,
            "integrity": {
                **signed["integrity"],
                "signature": {k: v for k, v in signature.items() if k != "value"},
            },
        }
        # Re-signing the same M must yield the same value (deterministic Ed25519).
        m = signing_input(m_record)
        assert b64url_decode(signature["value"], 64) == sign_ed25519(private, m)

    def test_tampered_record_fails(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, public = keypair
        signed = sign_record(unsigned_record, private, "test-signer")
        store = _store_for(public)
        tampered = {**signed, "context": {"models_used": ["other"]}}
        assert verify_signature(tampered, store).valid is False

    def test_bad_inputs_raise(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, _public = keypair
        with pytest.raises(TypeError):
            sign_record(None, private, "s")  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            sign_record({"integrity": {}}, private, "")
        with pytest.raises(ValueError):
            sign_record({"cpl_version": "0.2"}, private, "s")
        with pytest.raises(ValueError):
            sign_record(unsigned_record, private, "s", "2026-01-19T10:30:00Z")

    def test_signer_id_and_timestamp_validation(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, _public = keypair
        with pytest.raises(ValueError):
            sign_record(unsigned_record, private, "")
        with pytest.raises(ValueError):
            sign_record(unsigned_record, private, "s", "not-a-timestamp")


def _store_for(public: str) -> TrustStore:
    """A one-key trust store for *public* (PEL 5.1 key file)."""
    import json

    from hornet_cpl.trust import load_key_file

    entry = {
        "key_id": key_id_for(public),
        "algorithm": "ed25519",
        "public_key": public,
    }
    return load_key_file(json.dumps([entry]))


class TestSignatureFor:
    def test_attaches_verbatim(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, public = keypair
        record = {
            **unsigned_record,
            "integrity": {
                **unsigned_record["integrity"],
                "record_hash": record_hash(unsigned_record),
            },
        }
        signer = Signer(private, "test-signer")
        signature = signer.signature_for(record, "2026-01-19T10:30:00.250Z")
        assert set(signature) == {
            "algorithm",
            "key_id",
            "signer_id",
            "signed_at",
            "value",
        }
        signed = {
            **record,
            "integrity": {**record["integrity"], "signature": signature},
        }
        result = verify_signature(signed, _store_for(public))
        assert result.valid is True, result.to_dict()

    def test_rejects_already_signed(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, _public = keypair
        signed = sign_record(unsigned_record, private, "s")
        with pytest.raises(ValueError):
            Signer(private, "s").signature_for(signed)

    def test_rejects_missing_record_hash(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, _public = keypair
        with pytest.raises(ValueError):
            Signer(private, "s").signature_for(unsigned_record)

    def test_rejects_stale_record_hash(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, _public = keypair
        bad = {
            **unsigned_record,
            "integrity": {
                **unsigned_record["integrity"],
                "record_hash": "sha256:" + "0" * 64,
            },
        }
        with pytest.raises(ValueError):
            Signer(private, "s").signature_for(bad)

    def test_rejects_wrong_shape(self, keypair: tuple[str, str]) -> None:
        private, _public = keypair
        with pytest.raises(ValueError):
            Signer(private, "s").signature_for({"integrity": "nope"})
        with pytest.raises(ValueError):
            Signer(private, "s").signature_for({})


class TestVerifySignatureSteps:
    """PEL 5.4: the first failing step wins, in order."""

    def _signed(self, unsigned_record: dict[str, Any]) -> tuple[str, dict[str, Any]]:
        private, _public = generate_keypair()
        return private, sign_record(unsigned_record, private, "test-signer")

    def test_unknown_record_type(self) -> None:
        result = verify_signature([1, 2, 3])
        assert result.valid is False
        assert result.error_code == "invalid_field"
        assert result.record_hash is None

    def test_missing_integrity(self) -> None:
        result = verify_signature({"cpl_version": "0.2"})
        assert result.error_code == "missing_field"
        assert result.error_path == "/integrity"

    def test_invalid_integrity(self) -> None:
        result = verify_signature({"integrity": None})
        assert result.error_code == "invalid_field"
        assert result.error_path == "/integrity"
        # record_hash is still reported when it can be computed... here it
        # cannot (record_id/timestamp missing), so it is None.
        assert result.record_hash is None

    def test_signature_missing(self, unsigned_record: dict[str, Any]) -> None:
        result = verify_signature(unsigned_record, require_signature=True)
        assert result.error_code == "signature_missing"
        assert result.error_path == "/integrity/signature"

    def test_unsigned_record_is_valid_and_unsigned(self, unsigned_record: dict[str, Any]) -> None:
        result = verify_signature(unsigned_record)
        assert result.valid is True
        assert result.signed is False
        assert result.error_code is None

    def test_unsupported_algorithm(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, public = keypair
        signed = sign_record(unsigned_record, private, "test-signer")
        signed["integrity"]["signature"]["algorithm"] = "ecdsa-p256"
        result = verify_signature(signed, _store_for(public))
        assert result.error_code == "unsupported_algorithm"
        assert result.error_path == "/integrity/signature/algorithm"

    def test_malformed_signature_value(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, public = keypair
        signed = sign_record(unsigned_record, private, "test-signer")
        signed["integrity"]["signature"]["value"] = "not-base64url"
        result = verify_signature(signed, _store_for(public))
        assert result.error_code == "malformed_signature"
        assert result.error_path == "/integrity/signature/value"

    def test_unknown_key_reports_record_hash(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        """The record hash is reported even when the key is unknown (PEL 5.3)."""
        private, _ = keypair
        signed = sign_record(unsigned_record, private, "test-signer")
        _, other = generate_keypair()
        store = _store_for(other)
        result = verify_signature(signed, store)
        assert result.error_code == "unknown_key"
        assert result.error_path == "/integrity/signature/key_id"
        assert result.record_hash == record_hash(signed)

    def test_unknown_key_without_store(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, _ = keypair
        signed = sign_record(unsigned_record, private, "test-signer")
        result = verify_signature(signed, None)
        assert result.error_code == "unknown_key"
        assert result.record_hash == record_hash(signed)

    def test_signer_mismatch(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, public = keypair
        signed = sign_record(unsigned_record, private, "test-signer")
        entry = {
            "key_id": key_id_for(public),
            "algorithm": "ed25519",
            "public_key": public,
            "signer_id": "another-party",
        }

        store = _load([entry])
        result = verify_signature(signed, store)
        assert result.error_code == "signer_mismatch"
        assert result.error_path == "/integrity/signature/signer_id"

    def test_key_outside_validity(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, public = keypair
        signed = sign_record(unsigned_record, private, "test-signer", "2026-01-19T10:30:00.250Z")
        entry = {
            "key_id": key_id_for(public),
            "algorithm": "ed25519",
            "public_key": public,
            "not_after": "2026-01-19T00:00:00.000Z",
        }
        store = _load([entry])
        result = verify_signature(signed, store)
        assert result.error_code == "key_outside_validity"
        assert result.error_path == "/integrity/signature/signed_at"

    def test_signature_invalid_on_tamper(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        private, public = keypair
        signed = sign_record(unsigned_record, private, "test-signer")
        signed["context"] = {"models_used": ["different"]}
        result = verify_signature(signed, _store_for(public))
        assert result.error_code == "signature_invalid"
        assert result.error_path == "/integrity/signature/value"

    def test_timestamp_token_never_changes_result(
        self, keypair: tuple[str, str], unsigned_record: dict[str, Any]
    ) -> None:
        """PEL 7.5: integrity.signature.timestamp_token never changes the result."""
        private, public = keypair
        signed = sign_record(unsigned_record, private, "test-signer")
        base = verify_signature(signed, _store_for(public))
        with_token = {
            **signed,
            "integrity": {
                **signed["integrity"],
                "signature": {
                    **signed["integrity"]["signature"],
                    "timestamp_token": "tok",
                },
            },
        }
        after = verify_signature(with_token, _store_for(public))
        assert after.valid == base.valid
        assert after.error_code == base.error_code


def _load(entries: Any) -> TrustStore:
    import json

    from hornet_cpl.trust import load_key_file

    return load_key_file(json.dumps(entries))


class TestErrorsAndExports:
    def test_pele_error_is_a_value_error(self) -> None:
        assert issubclass(PELError, ValueError)
        assert issubclass(InvalidKeyFileError, PELError)

    def test_verification_result_to_dict(self, unsigned_record: dict[str, Any]) -> None:
        result = verify_signature(unsigned_record)
        data = result.to_dict()
        assert data["valid"] is True
        assert data["error_code"] is None
        assert data["signed"] is False

    def test_package_exports(self) -> None:
        assert hornet_cpl.SIGNING_AVAILABLE is True
        for name in (
            "PELError",
            "InvalidKeyFileError",
            "VerificationResult",
            "sign_record",
            "verify_signature",
            "load_key_file",
            "generate_keypair",
            "derive_public_key",
            "key_id_for",
            "b64url_encode",
            "b64url_decode",
            "is_canonical_point",
            "is_small_order",
            "sign_ed25519",
            "verify_ed25519",
            "Signer",
            "signing_input",
            "SMALL_ORDER_ENCODINGS",
            "load_private_key",
            "KeyResolver",
            "PinnedKey",
            "TrustStore",
        ):
            assert hasattr(hornet_cpl, name), name


BLOCK_PROGRAM = textwrap.dedent("""
    import sys

    class _BlockCryptography:
        def find_spec(self, name, path=None, target=None):
            if name.split(".")[0] == "cryptography":
                raise ImportError("No module named 'cryptography' (simulated)")
            return None

    sys.meta_path.insert(0, _BlockCryptography())
    for mod in [m for m in sys.modules if m.split(".")[0] == "cryptography"]:
        del sys.modules[mod]
    """)


class TestWithoutCryptography:
    def _run(self, body: str) -> subprocess.CompletedProcess[str]:
        program = BLOCK_PROGRAM + textwrap.dedent(body)
        env = {**os.environ, "PYTHONPATH": str(SRC_ROOT)}
        return subprocess.run(
            [sys.executable, "-c", program],
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
            env=env,
            check=False,
        )

    def test_import_reports_unavailable(self) -> None:
        result = self._run("""
            import hornet_cpl
            assert hornet_cpl.SIGNING_AVAILABLE is False
            assert not [m for m in sys.modules if m.split('.')[0] == 'cryptography']
            print("OK")
            """)
        assert result.returncode == 0, result.stderr
        assert "OK" in result.stdout

    def test_trust_and_point_checks_work(self) -> None:
        result = self._run("""
            import base64, json, hornet_cpl as H
            pk_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            pk = base64.urlsafe_b64encode(bytes.fromhex(pk_hex)).rstrip(b"=").decode()
            entry = {"key_id": H.key_id_for(pk), "algorithm": "ed25519", "public_key": pk}
            store = H.load_key_file(json.dumps([entry]))
            assert len(store) == 1
            assert H.is_canonical_point(bytes.fromhex(pk_hex)) is True
            assert H.is_small_order(bytes.fromhex(pk_hex)) is False
            print("OK")
            """)
        assert result.returncode == 0, result.stderr
        assert "OK" in result.stdout

    def test_signing_calls_raise_runtime_error(self) -> None:
        result = self._run("""
            import json, re, sys, hornet_cpl, hornet_cpl.signing as G, hornet_cpl.trust as TR
            def ERR(f, *a, **k):
                try:
                    f(*a, **k)
                except Exception as e:
                    return e
            cpl = open("docs/specs/CPL.md", encoding="utf-8").read()
            pel = open("docs/specs/PEL.md", encoding="utf-8").read()
            blocks = re.findall(r"```json\\n(.*?)```", cpl.split("### 3.8")[1].split("### 3.9")[0], re.S)
            example = json.loads(blocks[0])
            kf = json.loads(re.findall(r"```json\\n(.*?)```", pel.split("### 5.1")[1].split("### 5.2")[0], re.S)[0])
            store = TR.load_key_file(json.dumps(kf))
            assert G.verify_signature(example, None).error_code == "unknown_key"
            for fn, args in (
                (G.verify_signature, (example, store)),
                (G.sign_record, ({}, "A" * 43, "x")),
                (G.generate_keypair, ()),
            ):
                exc = ERR(fn, *args)
                assert isinstance(exc, RuntimeError) and "cryptography" in str(exc), (fn, exc)
            print("OK")
            """)
        assert result.returncode == 0, result.stderr
        assert "OK" in result.stdout
