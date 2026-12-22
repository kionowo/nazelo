"""Every eBPF program this product can generate must load into the kernel.

Compiling is not loading. The verifier rejects programs clang accepts, and the
attach path fails closed — so a program that does not load does not mean
"unfiltered traffic", it means "the sandbox refuses to run at all". A customer
sees a feature that never works.

Two such programs were shipped that way, and no test could have caught them
because every existing test stopped at generation:

* MQTT topic blocking never loaded, on any kernel. The topic comparison read
  past the window the verifier had validated.
* The TCP/IP egress filter stopped loading on kernel 6.17: a pointer difference
  cast to __u32 compiles to a shift on a pointer register, which is prohibited.

So this generates the whole matrix, compiles it, and loads it for real.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from nazelo.ebpf_egress import EbpfEgressController, L7InspectionRule

_NEEDS = ("clang", "bpftool")


def _ready() -> bool:
    return os.geteuid() == 0 and all(shutil.which(t) for t in _NEEDS)


pytestmark = pytest.mark.skipif(
    not _ready(), reason=f"loading a BPF program needs root and {', '.join(_NEEDS)}"
)

CASES = {
    "no-l7": None,
    "modbus": L7InspectionRule(protocol="modbus", blocked_functions=(0x05, 0x06)),
    "s7": L7InspectionRule(protocol="s7", blocked_functions=(0x05,)),
    "fhir": L7InspectionRule(protocol="fhir", blocked_functions=(0x44, 0x50)),
    "mqtt-wildcard": L7InspectionRule(protocol="mqtt", blocked_topics=("cmd/#",)),
    "mqtt-exact": L7InspectionRule(
        protocol="mqtt", blocked_topics=("factory/line1/stop",)
    ),
    "mqtt-any": L7InspectionRule(protocol="mqtt", blocked_topics=("#",)),
    "mqtt-several": L7InspectionRule(
        protocol="mqtt", blocked_topics=("cmd/#", "a/b", "x/y/z")
    ),
    "can": L7InspectionRule(protocol="can", blocked_can_ids=(0x100, 0x7DF)),
}


def _build_and_load(source: str, name: str, work: Path) -> tuple:
    """*work*: the test's own tmp_path — a bare mkdtemp here was left behind
    by every root run, one per program."""
    csrc = work / "prog.c"
    obj = work / "prog.o"
    csrc.write_text(source, encoding="utf-8")
    compiled = subprocess.run(
        ["clang", "-O2", "-g", "-target", "bpf",
         "-I/usr/include/x86_64-linux-gnu", "-c", str(csrc), "-o", str(obj)],
        capture_output=True, text=True, timeout=120,
    )
    if compiled.returncode != 0:
        return "clang", compiled.stderr
    pin = f"/sys/fs/bpf/nazelo_loadtest_{name}"
    subprocess.run(["rm", "-f", pin], capture_output=True)
    loaded = subprocess.run(
        ["bpftool", "prog", "load", str(obj), pin],
        capture_output=True, text=True, timeout=120,
    )
    subprocess.run(["rm", "-f", pin], capture_output=True)
    if loaded.returncode != 0:
        return "verifier", loaded.stderr
    return "ok", ""


@pytest.mark.parametrize("name", sorted(CASES))
def test_the_generated_program_loads(name, tmp_path):
    rule = CASES[name]
    if rule is not None and rule.protocol == "can":
        source = EbpfEgressController._generate_can_bpf_program(rule.blocked_can_ids)
    else:
        source = EbpfEgressController._generate_bpf_program(
            None, allow_all_when_empty=True, l7_inspection=rule
        )
    stage, detail = _build_and_load(source, name, tmp_path)
    interesting = [
        line for line in detail.splitlines()
        if any(w in line for w in ("invalid", "prohibited", "error", "unreachable"))
    ]
    assert stage == "ok", (
        f"the {name} program failed at the {stage} stage — attach fails closed, so "
        f"this sandbox would refuse to run: {interesting[:3]}"
    )
