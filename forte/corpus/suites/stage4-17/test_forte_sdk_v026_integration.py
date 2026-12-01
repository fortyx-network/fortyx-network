"""SDK v0.26.0 -> existing FORTYX consensus compatibility gate tests."""
import importlib.util
from pathlib import Path
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools/forte_sdk_v026_compat.py"
SDK_EXAMPLES = ROOT / "tools/forte-sdk/examples"

spec = importlib.util.spec_from_file_location("forte_sdk_v026_compat", SCRIPT)
compat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compat)


@pytest.mark.parametrize("filename", [
    "portable_counter.forte", "secure_counter_v05.forte",
    "forte_linear_v100.forte", "forte_borrow_v130.forte",
    "forte_auto_v150.forte", "forte_compact_proof_v160.forte",
])
def test_existing_consensus_accepts_sdk_v026_common_subset(filename):
    program = compat.compile_compatible((SDK_EXAMPLES / filename).read_text(encoding="utf-8"))
    assert program["code_hash"]


@pytest.mark.parametrize("filename", ["portable_mutable_state.forte", "offline_asset_sender.forte"])
def test_new_sdk_features_fail_closed_until_consensus_upgrade(filename):
    with pytest.raises(ValueError):
        compat.compile_compatible((SDK_EXAMPLES / filename).read_text(encoding="utf-8"))


def test_cli_writes_only_valid_program(tmp_path):
    output = tmp_path / "verified.json"
    good = subprocess.run([sys.executable, str(SCRIPT), str(SDK_EXAMPLES / "portable_counter.forte"),
                           "--out", str(output)], capture_output=True, text=True)
    assert good.returncode == 0, good.stderr
    assert output.is_file()
    output.unlink()
    bad = subprocess.run([sys.executable, str(SCRIPT), str(SDK_EXAMPLES / "offline_asset_sender.forte"),
                          "--out", str(output)], capture_output=True, text=True)
    assert bad.returncode != 0
    assert not output.exists()
