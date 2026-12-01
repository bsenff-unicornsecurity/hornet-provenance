"""
Tests for ``hornet_cpl.build_info`` and the legacy key identifier helpers
(``hornet_cpl.legacy_key_id``, ``TrustStore.find_legacy``; PEL 4.2 note).
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import hornet_cpl
from hornet_cpl import TrustStore, key_id_for, legacy_key_id, load_key_file

REPO = Path(__file__).resolve().parents[2]
TEST1_PUBLIC = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"
TEST2_PUBLIC = "PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw"


def test_build_info_shape() -> None:
    info = hornet_cpl.build_info()
    assert set(info) == {"implementation", "sdk_version", "cpl_version", "commit"}
    assert info["implementation"] == "python"
    assert info["sdk_version"] == hornet_cpl.__version__
    assert info["cpl_version"] == "0.2"
    assert info["commit"] is None or re.fullmatch(r"[0-9a-f]{40}", info["commit"])


def test_build_info_commit_is_the_checkout_head() -> None:
    package = Path(hornet_cpl.__file__).resolve().parent
    if package != (REPO / "src" / "python" / "hornet_cpl").resolve():
        return  # an installed copy: the commit is not ours to check
    head = subprocess.run(
        ["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True
    )
    if head.returncode == 0:
        assert hornet_cpl.build_info()["commit"] == head.stdout.strip()


def test_legacy_key_id_is_the_v01_prefix() -> None:
    assert key_id_for(TEST1_PUBLIC) == "ed25519:If4x36FUomFia_hUBG_SJxt77UtqvkWqWId-9H-XIbk"
    assert legacy_key_id(TEST1_PUBLIC) == "ed25519:If4x36FUomFia_hU"
    assert key_id_for(TEST1_PUBLIC).startswith(legacy_key_id(TEST1_PUBLIC))


def test_find_legacy_maps_a_registry_row_forward() -> None:
    store = load_key_file(
        (
            '[{"key_id":"%s","algorithm":"ed25519","public_key":"%s"},'
            '{"key_id":"%s","algorithm":"ed25519","public_key":"%s"}]'
        )
        % (key_id_for(TEST1_PUBLIC), TEST1_PUBLIC, key_id_for(TEST2_PUBLIC), TEST2_PUBLIC)
    )
    found = store.find_legacy(legacy_key_id(TEST2_PUBLIC))
    assert [key.key_id for key in found] == [key_id_for(TEST2_PUBLIC)]
    assert store.find_legacy("ed25519:AAAAAAAAAAAAAAAA") == []
    assert TrustStore().find_legacy(legacy_key_id(TEST1_PUBLIC)) == []
