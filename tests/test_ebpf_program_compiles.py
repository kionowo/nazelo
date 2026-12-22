"""The generated eBPF program must compile AND load on a stock toolchain.

Six defects were found in a row, each hidden behind the one
before it, while trying to attach a real egress policy in a Debian-based
devcontainer. None was cosmetic: the attach path fails **closed**, so a program
that will not build or will not load means the sandbox refuses to run the
workload at all. The egress feature looked broken; the toolchain assumptions
and one bounds check were.

  1. `asm/types.h` not found — `linux/bpf.h` reaches it through
     `linux/types.h`, and on a multiarch system `asm/` lives under
     /usr/include/<triplet>/, not /usr/include/. The compile now adds that -I
     when the directory exists.
  2. `IPPROTO_TCP` / `IPPROTO_UDP` undeclared — the classifier compares against
     both and no included header declared them. `linux/in.h` added.
  3. `failed to guess program type from ELF section 'classifier/egress'` —
     libbpf in strict mode refuses the sectioned name. `SEC("tc")` is the
     modern spelling; the tc attach references the pinned program, not the
     section, so nothing downstream depended on the old name.
  4. `invalid access to packet, off=16 size=2, R1 offset is outside of the
     packet` — the verifier's rejection. The bounds check was performed on one
     derivation of `ip + ihl*4` and the port read from another: an intervening
     packet access gave the compiler a reason to rematerialise the pointer, and
     the fresh one carried no validated window. Fixed by reading `ihl` once,
     stating `ihl >= 5`, and pinning the derived pointer with a barrier.
  5. `BTF is required, but is missing or corrupted` — only the inspecting
     variant, whose ringbuf map is a BTF-encoded declaration. `-g` added.
  6. `R4 invalid zero-sized read` / `R4 min value is negative` — the sampled
     length, a difference of two packet pointers. Masked it is refused as
     possibly zero, unmasked as possibly negative, and a `!= 0` test does not
     narrow the register that reaches the helper. Fixed by sampling a
     CONSTANT number of bytes, chosen from a ladder of powers of two.

The compile tests guard 1, 2 and 5; the load tests guard 3, 4 and 6, and they
are the ones that matter — a program can compile perfectly and be refused by
the kernel, which is exactly what happened five times.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import tempfile

import pytest

from nazelo.ebpf_egress import EbpfEgressController
from nazelo.network_rules import NetworkRule, resolve_rules


def _compile(src: str) -> subprocess.CompletedProcess:
    cmd = ["clang", "-O2", "-target", "bpf"]
    arch_include = f"/usr/include/{platform.machine()}-linux-gnu"
    if os.path.isdir(arch_include):
        cmd.append(f"-I{arch_include}")
    with tempfile.TemporaryDirectory() as tmp:
        c_path = os.path.join(tmp, "egress.c")
        o_path = os.path.join(tmp, "egress.o")
        with open(c_path, "w", encoding="utf-8") as handle:
            handle.write(src)
        cmd += ["-c", c_path, "-o", o_path]
        return subprocess.run(cmd, capture_output=True, text=True)


needs_clang = pytest.mark.skipif(
    shutil.which("clang") is None, reason="clang not installed"
)


@needs_clang
def test_the_egress_classifier_compiles():
    clauses = resolve_rules(
        [NetworkRule.allow_domain("example.com", ports=[443], transport="tcp")]
    )
    result = _compile(EbpfEgressController._generate_bpf_program(clauses))
    assert result.returncode == 0, result.stderr


@needs_clang
def test_the_allow_all_classifier_compiles():
    result = _compile(
        EbpfEgressController._generate_bpf_program([], allow_all_when_empty=True)
    )
    assert result.returncode == 0, result.stderr


@needs_clang
def test_the_inspecting_classifier_compiles():
    clauses = resolve_rules([NetworkRule.allow_domain("example.com", ports=[443])])
    result = _compile(
        EbpfEgressController._generate_bpf_program(clauses, inspect_enabled=True)
    )
    assert result.returncode == 0, result.stderr


@needs_clang
def test_the_section_name_is_the_one_libbpf_accepts():
    # `classifier/egress` loaded fine under the pre-strict libbpf and is refused
    # by every current one. The failure surfaces only at `bpftool prog load`,
    # i.e. after a container has been started — so it is worth catching here.
    src = EbpfEgressController._generate_bpf_program([], allow_all_when_empty=True)
    assert 'SEC("tc")' in src
    assert 'SEC("classifier/egress")' not in src


# ---------------------------------------------------------------------------
# Loading — the half a successful compile does not prove
# ---------------------------------------------------------------------------

needs_loader = pytest.mark.skipif(
    shutil.which("clang") is None
    or shutil.which("bpftool") is None
    or os.geteuid() != 0,
    reason="loading a BPF program needs clang, bpftool and root",
)


def _load(src: str) -> subprocess.CompletedProcess:
    cmd = ["clang", "-O2", "-g", "-target", "bpf"]
    arch_include = f"/usr/include/{platform.machine()}-linux-gnu"
    if os.path.isdir(arch_include):
        cmd.append(f"-I{arch_include}")
    with tempfile.TemporaryDirectory() as tmp:
        c_path = os.path.join(tmp, "egress.c")
        o_path = os.path.join(tmp, "egress.o")
        with open(c_path, "w", encoding="utf-8") as handle:
            handle.write(src)
        subprocess.run(cmd + ["-c", c_path, "-o", o_path], check=True)
        pin = f"/sys/fs/bpf/nazelo_test_{os.getpid()}"
        subprocess.run(["rm", "-f", pin], check=False)
        try:
            return subprocess.run(
                ["bpftool", "prog", "load", o_path, pin],
                capture_output=True,
                text=True,
            )
        finally:
            subprocess.run(["rm", "-f", pin], check=False)


@needs_loader
def test_the_egress_classifier_loads():
    """The verifier accepts it — defect 4's acceptance criterion."""
    clauses = resolve_rules([NetworkRule.allow_domain("example.com", ports=[443])])
    result = _load(EbpfEgressController._generate_bpf_program(clauses))
    assert result.returncode == 0, result.stderr


@needs_loader
def test_the_allow_all_and_deny_all_classifiers_load():
    for clauses, allow_all in (([], True), ([], False)):
        result = _load(
            EbpfEgressController._generate_bpf_program(
                clauses, allow_all_when_empty=allow_all
            )
        )
        assert result.returncode == 0, result.stderr


@needs_loader
def test_a_cidr_clause_with_a_port_loads():
    clauses = resolve_rules([NetworkRule.allow_cidr("10.0.0.0/8", ports=[5432])])
    result = _load(EbpfEgressController._generate_bpf_program(clauses))
    assert result.returncode == 0, result.stderr


@needs_loader
def test_the_inspecting_classifier_loads():
    """Constant-size sampling rungs — the sixth defect, and the last.

    A variable length cannot be passed to bpf_skb_load_bytes on this kernel,
    whatever the formulation: masked it is refused as possibly zero-sized,
    unmasked as possibly negative, and a `!= 0` does not narrow the register
    that reaches the helper (reproduced in four lines, outside this program).
    Constant sizes remove the argument entirely.
    """
    clauses = resolve_rules([NetworkRule.allow_domain("example.com", ports=[443])])
    result = _load(
        EbpfEgressController._generate_bpf_program(clauses, inspect_enabled=True)
    )
    assert result.returncode == 0, result.stderr
