"""OT (Modbus) in-sandbox e2e — the proxy policing an industrial protocol behind
the eBPF bypass lock. Skipped unless root + eBPF tooling (same privileged host as
the other conclusive runs)."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_SCRIPT = (Path(__file__).resolve().parents[2]
           / "nazelo-trust" / "examples" / "conclusive" / "ot_in_sandbox.py")
_TOOLS = ("bpftool", "tc", "clang", "nsenter", "ip")

_requires = pytest.mark.skipif(
    os.geteuid() != 0 or not all(shutil.which(t) for t in _TOOLS)
    or not _SCRIPT.exists(),
    reason="needs root + eBPF tooling + the conclusive script",
)


@_requires
def test_ot_modbus_in_sandbox_blocks_forbidden_function_code():
    proc = subprocess.run([sys.executable, str(_SCRIPT)],
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, f"OT e2e failed:\n{proc.stdout}\n{proc.stderr}"
    assert "RESULT: PASS" in proc.stdout
