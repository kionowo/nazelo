"""JAQ atomic reconfiguration e2e — swap the live egress filter to a reduced
allow-list with no bypass window. Skipped unless root + eBPF tooling."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_SCRIPT = (Path(__file__).resolve().parents[2]
           / "nazelo-trust" / "examples" / "conclusive" / "jaq_reconfig.py")
_TOOLS = ("bpftool", "tc", "clang", "nsenter", "ip")
_requires = pytest.mark.skipif(
    os.geteuid() != 0 or not all(shutil.which(t) for t in _TOOLS) or not _SCRIPT.exists(),
    reason="needs root + eBPF tooling + the conclusive script")
@_requires
def test_atomic_tighten_keeps_a_drops_b():
    p = subprocess.run([sys.executable, str(_SCRIPT)], capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, f"{p.stdout}\n{p.stderr}"
    assert "RESULT: PASS" in p.stdout
