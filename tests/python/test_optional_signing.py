"""Regression guard: `hornet_cpl` must import without `cryptography`.

Emitting CPL records needs no signing. Signing (Ed25519) is an ADDITIVE,
optional capability that depends on `cryptography` — a package that
provenance-only consumers do not necessarily install.

On 2026-07-29 `hornet_cpl/__init__.py` imported `.signing` unconditionally. Every
consumer without `cryptography` broke on `import hornet_cpl` — including a
provenance-only consumer whose generation-provenance path swallows exceptions
and so silently stopped recording provenance while the repo-wide pytest gate
went red.

These tests pin the contract: package import must survive a missing
`cryptography`, `SIGNING_AVAILABLE` must report the truth, and calling a signing
function without the dependency must raise a clear, actionable error rather than
failing obscurely or silently succeeding.
"""

import subprocess
import sys
import textwrap
from pathlib import Path

SRC_ROOT = str(Path(__file__).resolve().parents[2] / "src" / "python")


def _run_without_cryptography(body: str) -> subprocess.CompletedProcess[str]:
    """Run `body` in a subprocess where importing `cryptography` fails.

    A meta_path finder that raises ImportError for `cryptography` and its
    submodules simulates the dependency being absent, without touching the real
    environment.
    """
    program = textwrap.dedent("""
        import sys

        class _BlockCryptography:
            def find_module(self, name, path=None):
                return self if self._blocked(name) else None

            def find_spec(self, name, path=None, target=None):
                if self._blocked(name):
                    raise ImportError("No module named 'cryptography' (simulated)")
                return None

            @staticmethod
            def _blocked(name):
                return name == "cryptography" or name.startswith("cryptography.")

        sys.meta_path.insert(0, _BlockCryptography())
        for mod in [m for m in sys.modules if m.startswith("cryptography")]:
            del sys.modules[mod]
        """) + textwrap.dedent(body)

    return subprocess.run(
        [sys.executable, "-c", program],
        capture_output=True,
        text=True,
        cwd=SRC_ROOT,
        check=False,
    )


def test_package_imports_without_cryptography() -> None:
    """`import hornet_cpl` must succeed and report signing unavailable."""
    result = _run_without_cryptography("""
        import hornet_cpl
        assert hornet_cpl.SIGNING_AVAILABLE is False, "expected signing unavailable"
        print("IMPORT_OK")
        """)
    assert result.returncode == 0, f"import failed:\n{result.stderr}"
    assert "IMPORT_OK" in result.stdout


def test_provenance_emission_works_without_cryptography() -> None:
    """The provenance-only path — unsigned records — must still work."""
    result = _run_without_cryptography("""
        from hornet_cpl.emitter import CPLEmitter
        from hornet_cpl.types import ExecutionEnvironment, Operation, ProducerType

        emitter = CPLEmitter(default_environment=ExecutionEnvironment.LOCAL)
        record = emitter.emit(
            producer_type=ProducerType.LOCAL_LLM,
            producer_id="jerri",
            operation=Operation.GENERATE,
            content="It's 3pm.",
            models_used=["qwen3.6-35b-a3b"],
            system_prompt="You are Jerri.",
            input_prompt="what time is it",
        )
        assert record.integrity.content_hash.startswith("sha256:"), record.integrity.content_hash
        print("EMIT_OK")
        """)
    assert result.returncode == 0, f"emission failed:\n{result.stderr}"
    assert "EMIT_OK" in result.stdout


def test_signing_call_without_cryptography_raises_actionable_error() -> None:
    """Calling a signing function without the dep must fail loudly and clearly."""
    result = _run_without_cryptography("""
        import hornet_cpl

        try:
            hornet_cpl.sign_record({}, "A" * 43, "node")
        except RuntimeError as exc:
            assert "cryptography" in str(exc), exc
            print("RAISED_OK")
        else:
            raise AssertionError("expected RuntimeError, signing silently succeeded")
        """)
    assert result.returncode == 0, f"unexpected outcome:\n{result.stderr}"
    assert "RAISED_OK" in result.stdout


def test_signing_available_when_cryptography_present() -> None:
    """In a normal environment the real signing API is exported and functional."""
    import json

    import hornet_cpl

    assert hornet_cpl.SIGNING_AVAILABLE is True
    private_key, public_key = hornet_cpl.generate_keypair()
    record = {
        "cpl_version": "0.2",
        "record_id": "cpl:11111111-2222-3333-4444-555555555555",
        "timestamp_utc": "2026-01-19T10:30:00.000Z",
        "origin": {
            "producer_type": "local_llm",
            "producer_id": "test",
            "producer_version": "1",
            "execution_environment": "local",
        },
        "transformation": {
            "operation": "generate",
            "parameters": {},
            "parameters_hash": "sha256:" + "0" * 64,
        },
        "context": {},
        "input_refs": [],
        "integrity": {"content_hash": "sha256:" + "0" * 64},
    }
    signed = hornet_cpl.sign_record(record, private_key, "test-node")
    store = hornet_cpl.load_key_file(
        json.dumps(
            [
                {
                    "key_id": hornet_cpl.key_id_for(public_key),
                    "algorithm": "ed25519",
                    "public_key": public_key,
                }
            ]
        )
    )
    result = hornet_cpl.verify_signature(signed, store)
    assert result.valid is True
    assert result.signed is True
