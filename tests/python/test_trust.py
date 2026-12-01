"""
Tests for hornet_cpl.trust (pinned-key trust store, decision D4).
"""

import subprocess
import sys
import textwrap
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from hornet_cpl import KeyResolver, PinnedKey, TrustStore
from hornet_cpl.signing import generate_keypair, key_id_for

UTC = timezone.utc
T0 = datetime(2026, 1, 15, 12, 0, 0, tzinfo=UTC)


@pytest.fixture
def pinned_key() -> PinnedKey:
    """A pinned key whose key_id matches its public key (no window)."""
    _private, public = generate_keypair()
    return PinnedKey(key_id=key_id_for(public), public_key=public)


@pytest.fixture
def windowed_key() -> PinnedKey:
    """A pinned key with a 2026-01-01 .. 2026-12-31 validity window and label."""
    _private, public = generate_keypair()
    return PinnedKey(
        key_id=key_id_for(public),
        public_key=public,
        not_before=datetime(2026, 1, 1, tzinfo=UTC),
        not_after=datetime(2026, 12, 31, tzinfo=UTC),
        label="emitter-prod-1",
    )


class TestResolve:
    def test_unknown_key_returns_none(self, pinned_key: PinnedKey) -> None:
        store = TrustStore()
        store.add(pinned_key)
        assert store.resolve("ed25519:unknown") is None

    def test_unknown_key_in_empty_store(self) -> None:
        assert TrustStore().resolve("ed25519:unknown") is None

    def test_window_before(self, windowed_key: PinnedKey) -> None:
        store = TrustStore()
        store.add(windowed_key)
        assert windowed_key.not_before is not None
        assert (
            store.resolve(windowed_key.key_id, at=windowed_key.not_before - timedelta(days=1))
            is None
        )

    def test_window_inside(self, windowed_key: PinnedKey) -> None:
        store = TrustStore()
        store.add(windowed_key)
        assert store.resolve(windowed_key.key_id, at=T0) == windowed_key.public_key

    def test_window_after(self, windowed_key: PinnedKey) -> None:
        store = TrustStore()
        store.add(windowed_key)
        assert store.resolve(windowed_key.key_id, at=T0 + timedelta(days=400)) is None

    def test_window_bounds_are_inclusive(self, windowed_key: PinnedKey) -> None:
        store = TrustStore()
        store.add(windowed_key)
        assert (
            store.resolve(windowed_key.key_id, at=windowed_key.not_before)
            == windowed_key.public_key
        )
        assert (
            store.resolve(windowed_key.key_id, at=windowed_key.not_after) == windowed_key.public_key
        )

    def test_at_none_ignores_windows(self, windowed_key: PinnedKey) -> None:
        """Without a reference time, validity windows must not block resolution."""
        store = TrustStore()
        store.add(windowed_key)
        expired = PinnedKey(
            key_id=windowed_key.key_id,
            public_key=windowed_key.public_key,
            not_before=datetime(2030, 1, 1, tzinfo=UTC),
            not_after=datetime(2030, 2, 1, tzinfo=UTC),
        )
        store.remove(windowed_key.key_id)
        store.add(expired)
        assert store.resolve(expired.key_id) == expired.public_key

    def test_windowless_key_resolves_with_at(self, pinned_key: PinnedKey) -> None:
        store = TrustStore()
        store.add(pinned_key)
        assert store.resolve(pinned_key.key_id, at=T0) == pinned_key.public_key

    def test_non_utc_reference_time(self, windowed_key: PinnedKey) -> None:
        """A non-UTC `at` is compared in absolute time."""
        store = TrustStore()
        store.add(windowed_key)
        at_local = (T0 + timedelta(hours=2)).astimezone(timezone(timedelta(hours=2)))
        assert store.resolve(windowed_key.key_id, at=at_local) == windowed_key.public_key

    def test_naive_at_rejected(self, pinned_key: PinnedKey) -> None:
        store = TrustStore()
        store.add(pinned_key)
        with pytest.raises(ValueError, match="timezone-aware"):
            store.resolve(
                # Naive on purpose: this is the input under test.
                pinned_key.key_id,
                at=datetime(2026, 1, 15, 12, 0, 0),  # noqa: DTZ001
            )


class TestAdd:
    def test_add_and_contains(self, pinned_key: PinnedKey) -> None:
        store = TrustStore()
        store.add(pinned_key)
        assert pinned_key.key_id in store
        assert len(store) == 1

    def test_key_id_mismatch_rejected(self, pinned_key: PinnedKey) -> None:
        store = TrustStore()
        bad = PinnedKey(key_id="ed25519:wrong-id", public_key=pinned_key.public_key)
        with pytest.raises(ValueError, match="does not match the derived key_id"):
            store.add(bad)
        assert pinned_key.key_id not in store

    def test_duplicate_key_id_rejected(self, pinned_key: PinnedKey) -> None:
        store = TrustStore()
        store.add(pinned_key)
        with pytest.raises(ValueError, match="already pinned"):
            store.add(pinned_key)

    def test_naive_not_before_rejected(self, pinned_key: PinnedKey) -> None:
        naive_key = PinnedKey(
            key_id=pinned_key.key_id,
            public_key=pinned_key.public_key,
            not_before=datetime(2026, 1, 1),  # noqa: DTZ001 - naive on purpose
        )
        with pytest.raises(ValueError, match="not_before"):
            TrustStore().add(naive_key)

    def test_naive_not_after_rejected(self, pinned_key: PinnedKey) -> None:
        naive_key = PinnedKey(
            key_id=pinned_key.key_id,
            public_key=pinned_key.public_key,
            not_after=datetime(2026, 12, 31),  # noqa: DTZ001 - naive on purpose
        )
        with pytest.raises(ValueError, match="not_after"):
            TrustStore().add(naive_key)

    def test_add_and_load_work_without_cryptography(self) -> None:
        """Trust is pure stdlib: loading and pinning need no `cryptography`."""
        src_root = str(Path(__file__).resolve().parents[2] / "src" / "python")
        program = textwrap.dedent("""
            import base64, json, sys

            class _BlockCryptography:
                def find_spec(self, name, path=None, target=None):
                    if name.split(".")[0] == "cryptography":
                        raise ImportError("No module named 'cryptography' (simulated)")
                    return None

            sys.meta_path.insert(0, _BlockCryptography())
            for mod in [m for m in sys.modules if m.split(".")[0] == "cryptography"]:
                del sys.modules[mod]

            from hornet_cpl.signing import key_id_for
            from hornet_cpl.trust import TrustStore, load_key_file

            pk_hex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
            pk = base64.urlsafe_b64encode(bytes.fromhex(pk_hex)).rstrip(b"=").decode()
            kid = key_id_for(pk)
            store = load_key_file(
                json.dumps([{"key_id": kid, "algorithm": "ed25519", "public_key": pk}])
            )
            assert len(store) == 1
            assert store.resolve(kid) == pk
            print("OK")
            """)
        result = subprocess.run(
            [sys.executable, "-c", program],
            capture_output=True,
            text=True,
            cwd=src_root,
            check=False,
        )
        assert result.returncode == 0, f"unexpected outcome:\n{result.stderr}"
        assert "OK" in result.stdout


class TestRemove:
    def test_remove_then_resolve_none(self, pinned_key: PinnedKey) -> None:
        store = TrustStore()
        store.add(pinned_key)
        store.remove(pinned_key.key_id)
        assert store.resolve(pinned_key.key_id) is None
        assert len(store) == 0

    def test_remove_unknown_raises(self) -> None:
        with pytest.raises(KeyError):
            TrustStore().remove("ed25519:unknown")


class TestJson:
    def test_round_trip_equality(self, pinned_key: PinnedKey, windowed_key: PinnedKey) -> None:
        store = TrustStore()
        store.add(pinned_key)
        store.add(windowed_key)

        text = store.to_json()
        restored = TrustStore.from_json(text)

        assert restored == store
        for key in (pinned_key, windowed_key):
            assert restored.resolve(key.key_id) == key.public_key
        assert restored.resolve(windowed_key.key_id, at=T0) == windowed_key.public_key
        assert pinned_key.key_id in restored
        assert windowed_key.key_id in restored

    def test_round_trip_preserves_window_and_label(self, windowed_key: PinnedKey) -> None:
        store = TrustStore()
        store.add(windowed_key)
        restored = TrustStore.from_json(store.to_json())
        assert restored == store
        assert restored.to_json() == store.to_json()

    def test_round_trip_preserves_signer_id(self, pinned_key: PinnedKey) -> None:
        """A pinned signer_id round-trips through to_json/from_json."""
        keyed = PinnedKey(
            key_id=pinned_key.key_id,
            public_key=pinned_key.public_key,
            signer_id="emitter-prod-1",
        )
        store = TrustStore()
        store.add(keyed)
        assert '"signer_id": "emitter-prod-1"' in store.to_json()
        restored = TrustStore.from_json(store.to_json())
        assert restored == store
        restored_key = restored.get(pinned_key.key_id)
        assert restored_key is not None
        assert restored_key.signer_id == "emitter-prod-1"

    def test_non_utc_offsets_normalise_on_round_trip(self, pinned_key: PinnedKey) -> None:
        """Keys with non-UTC offsets round-trip to an equal UTC-normalised store."""
        offset = timezone(timedelta(hours=2))
        store = TrustStore()
        store.add(
            PinnedKey(
                key_id=pinned_key.key_id,
                public_key=pinned_key.public_key,
                not_before=datetime(2026, 1, 1, 3, 0, 0, tzinfo=offset),
                not_after=datetime(2026, 12, 31, 3, 0, 0, tzinfo=offset),
            )
        )
        restored = TrustStore.from_json(store.to_json())
        assert restored == store

    def test_rfc3339_z_timestamps(self, windowed_key: PinnedKey) -> None:
        store = TrustStore()
        store.add(windowed_key)
        text = store.to_json()
        assert '"not_before": "2026-01-01T00:00:00Z"' in text
        assert '"not_after": "2026-12-31T00:00:00Z"' in text
        assert '"label": "emitter-prod-1"' in text

    def test_from_json_rejects_missing_keys_list(self) -> None:
        with pytest.raises(ValueError, match="'keys' list"):
            TrustStore.from_json("{}")

    def test_from_json_rejects_bad_entry_types(self) -> None:
        with pytest.raises(ValueError, match="string 'key_id' and 'public_key'"):
            TrustStore.from_json('{"keys": [{"key_id": 1, "public_key": "x"}]}')

    def test_from_json_rejects_unknown_fields(self) -> None:
        with pytest.raises(ValueError, match="unknown fields"):
            TrustStore.from_json('{"keys": [{"key_id": "a", "public_key": "b", "revoked": true}]}')

    def test_from_json_rejects_naive_timestamp(self) -> None:
        with pytest.raises(ValueError, match="UTC offset"):
            TrustStore.from_json(
                '{"keys": [{"key_id": "a", "public_key": "b", "not_before": "2026-01-01T00:00:00"}]}'
            )


class TestProtocol:
    def test_trust_store_is_a_key_resolver(self) -> None:
        assert isinstance(TrustStore(), KeyResolver)
