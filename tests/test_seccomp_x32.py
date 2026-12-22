"""An x32 syscall cannot slip past the no-spawn filters.

The audit's reproduction (on WSL2, whose kernel has x32): under the
``process.allow_spawn: false`` filter, ``syscall(57)`` failed with EPERM — and
``syscall(57 | 0x40000000)``, the same ``fork`` through the x32 ABI, forked a
child. x32 syscalls carry ``AUDIT_ARCH_X86_64``, so the arch check let it
through, and the number matched none of the x86_64 spawn numbers.

Both programs are run here through a small classic-BPF interpreter, so the
decision is held on any kernel; and, where the kernel has x32 and bwrap runs,
the live fork is attempted under the real filter.
"""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import struct
import subprocess
import sys
import textwrap

import pytest

from nazelo.seccomp_filter import no_spawn_program
from nazelo.seccomp_notify import no_spawn_notify_program

_X86_64 = 0xC000003E
_I386 = 0x40000003
_X32 = 0x40000000
_KILL, _ALLOW, _NOTIF = 0x80000000, 0x7FFF0000, 0x7FC00000
_EPERM = 0x00050001


def _run(prog: bytes, arch: int, nr: int) -> int:
    """What *prog* returns for one syscall: a classic-BPF interpreter for the
    four instructions these programs use."""
    insns = [struct.unpack("<HBBI", prog[i:i + 8]) for i in range(0, len(prog), 8)]
    data = {0: nr, 4: arch}
    a, pc = 0, 0
    while True:
        code, jt, jf, k = insns[pc]
        if code == 0x20:                       # LD | W | ABS
            a = data[k]
        elif code == 0x15:                     # JMP | JEQ | K
            pc += jt if a == k else jf
        elif code == 0x35:                     # JMP | JGE | K
            pc += jt if a >= k else jf
        elif code == 0x06:                     # RET | K
            return k
        else:
            raise AssertionError(f"unexpected opcode {code:#x}")
        pc += 1


@pytest.mark.parametrize("program, denied", [
    (no_spawn_program, _EPERM), (no_spawn_notify_program, _NOTIF)])
def test_an_x32_spawn_is_killed_not_allowed(program, denied):
    prog = program()
    for nr in (56, 57, 58, 435):
        assert _run(prog, _X86_64, nr) == denied
        assert _run(prog, _X86_64, nr | _X32) == _KILL      # the bypass
    assert _run(prog, _X86_64, 0) == _ALLOW                  # read
    assert _run(prog, _X86_64, 59) == _ALLOW                 # execve
    assert _run(prog, _X86_64, 0 | _X32) == _KILL            # any x32 call
    assert _run(prog, _I386, 2) == _KILL                     # i386 fork


_PROBE = textwrap.dedent("""
    import ctypes, os, sys
    libc = ctypes.CDLL(None, use_errno=True)
    r = libc.syscall(int(sys.argv[1]))
    if r == 0:
        os._exit(0)            # the child: nothing to say
    print("forked" if r > 0 else "refused", flush=True)
""")


def _x32_kernel() -> bool:
    """Whether this kernel runs x32 syscalls (``CONFIG_X86_X32_ABI``): an
    unfiltered x32 ``getpid`` answers instead of failing with ENOSYS."""
    if platform.machine() != "x86_64":
        return False
    libc = ctypes.CDLL(None, use_errno=True)
    return libc.syscall(39 | _X32) > 0 or ctypes.get_errno() != errno.ENOSYS


def _bwrap_works() -> bool:
    from nazelo.backends import fs_launcher_available
    return platform.system() == "Linux" and fs_launcher_available()


@pytest.mark.skipif(not (_x32_kernel() and _bwrap_works()),
                    reason="needs a kernel with x32 and a bwrap that runs")
def test_a_live_x32_fork_under_the_filter_forks_nothing(tmp_path):
    from nazelo.backends import _make_seccomp_no_spawn_fd

    probe = tmp_path / "probe.py"
    probe.write_text(_PROBE, encoding="utf-8")

    def under_filter(nr: int) -> subprocess.CompletedProcess:
        fd = _make_seccomp_no_spawn_fd()
        try:
            return subprocess.run(
                ["bwrap", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
                 "--seccomp", str(fd), sys.executable, str(probe), str(nr)],
                pass_fds=(fd,), capture_output=True, text=True, timeout=30)
        finally:
            os.close(fd)

    assert under_filter(57).stdout.strip() == "refused"       # x86_64 fork: EPERM
    x32 = under_filter(57 | _X32)
    assert "forked" not in x32.stdout
    # Killed by SIGSYS: directly, or as reported by a bwrap that stayed parent.
    assert x32.returncode in (-31, 128 + 31), x32
