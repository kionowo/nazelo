"""L7 in-sandbox e2e — runs the real proxy + eBPF bypass-lock in a netns.

Skipped unless running as root with the eBPF tooling present (the same
privileged host the conclusive scripts need). When it runs, it is the end-to-end
proof that under the bypass lock the workload's only egress path is the proxy,
the proxy enforces the host policy, and an unlisted host is dropped.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

_SCRIPT = (Path(__file__).resolve().parents[2]
           / "nazelo-trust" / "examples" / "conclusive" / "l7_in_sandbox.py")

_TOOLS = ("bpftool", "tc", "clang", "nsenter", "ip")

_requires = pytest.mark.skipif(
    os.geteuid() != 0
    or not all(shutil.which(t) for t in _TOOLS)
    or not _SCRIPT.exists(),
    reason="needs root + eBPF tooling + the conclusive script",
)


@_requires
def test_l7_in_sandbox_bypass_lock_and_enforcement():
    proc = subprocess.run([sys.executable, str(_SCRIPT)],
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, f"L7 e2e failed:\n{proc.stdout}\n{proc.stderr}"
    assert "RESULT: PASS" in proc.stdout
