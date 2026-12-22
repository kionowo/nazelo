"""A minimal seccomp BPF filter that forbids a workload from spawning children.

permit process governance: when the signed permit sets ``process.allow_spawn:
false`` naZelo must make the sandboxed workload unable to create any new process
— so it cannot fork a ``curl`` or a shell that egresses outside the enforced
path. bwrap installs a classic-BPF seccomp program (``--seccomp <fd>``) just
before it ``execve``\\s the workload; this module builds that program by hand
(no libseccomp dependency).

The filter denies the process-creation syscalls — ``clone``, ``fork``,
``vfork``, ``clone3`` — with ``EPERM`` (the spawn attempt fails cleanly and is
observable; the parent stays alive), and allows everything else, INCLUDING the
one ``execve`` bwrap itself performs to launch the workload (that exec needs no
fork). Fail-closed on the ABI, twice. A syscall arriving under a non-x86_64
arch (an i386 ``int 0x80`` reaching ``fork`` by its i386 number) kills the
process. And an **x32** syscall kills it too: x32 runs under the *same*
``AUDIT_ARCH_X86_64``, with bit 30 (``__X32_SYSCALL_BIT``) set in the number,
so the arch check lets it through and ``57 | 0x40000000`` is a ``fork`` that
matches none of the numbers below. The audit forked a child that way on a
kernel built with x32 support (WSL2's is one); every number at or above
``0x40000000`` is now refused before any is compared.
"""

from __future__ import annotations

import struct

# --- classic-BPF opcodes (linux/bpf_common.h) --------------------------------
_BPF_LD = 0x00
_BPF_W = 0x00
_BPF_ABS = 0x20
_BPF_JMP = 0x05
_BPF_JEQ = 0x10
_BPF_JGE = 0x30
_BPF_JSET = 0x40
_BPF_K = 0x00
_BPF_RET = 0x06

# --- seccomp_data offsets (linux/seccomp.h: struct seccomp_data) --------------
_OFF_NR = 0
_OFF_ARCH = 4
#: The low 32 bits of the first argument (x86_64 is little-endian): the flags
#: of ``clone`` and ``unshare``.
_OFF_ARG0_LO = 16

# --- arch + return actions ----------------------------------------------------
_AUDIT_ARCH_X86_64 = 0xC000003E
#: ``__X32_SYSCALL_BIT``: an x32 syscall is its number with this bit set.
_X32_SYSCALL_BIT = 0x40000000
_RET_ALLOW = 0x7FFF0000
_RET_KILL_PROCESS = 0x80000000
_EPERM = 1
_RET_ERRNO_EPERM = 0x00050000 | _EPERM
_ENOSYS = 38
_RET_ERRNO_ENOSYS = 0x00050000 | _ENOSYS

# --- x86_64 syscall numbers of the process-creation calls --------------------
_NR_CLONE = 56
_NR_FORK = 57
_NR_VFORK = 58
_NR_CLONE3 = 435
_NR_UNSHARE = 272

#: ``CLONE_NEWUSER`` (linux/sched.h), in the flags of ``clone`` and ``unshare``.
_CLONE_NEWUSER = 0x10000000

_SPAWN_SYSCALLS = (_NR_CLONE, _NR_FORK, _NR_VFORK, _NR_CLONE3)


def _stmt(code: int, k: int) -> bytes:
    return struct.pack("<HBBI", code, 0, 0, k)


def _jump(code: int, k: int, jt: int, jf: int) -> bytes:
    return struct.pack("<HBBI", code, jt, jf, k)


def no_spawn_program() -> bytes:
    """The packed ``struct sock_filter[]`` bwrap reads from ``--seccomp <fd>``.

    Layout: verify the arch (kill on mismatch), kill an x32 syscall, then match
    each spawn syscall and branch to a single ``EPERM`` return; everything else
    is allowed.
    """
    prog: list[bytes] = []
    # A = arch; if not x86_64, kill the process (close the foreign-ABI bypass).
    prog.append(_stmt(_BPF_LD | _BPF_W | _BPF_ABS, _OFF_ARCH))
    prog.append(_jump(_BPF_JMP | _BPF_JEQ | _BPF_K, _AUDIT_ARCH_X86_64, 1, 0))
    prog.append(_stmt(_BPF_RET | _BPF_K, _RET_KILL_PROCESS))
    # A = syscall nr. An x32 number (bit 30 set) passed the arch check above
    # and would match none of the x86_64 numbers below: killed before them.
    prog.append(_stmt(_BPF_LD | _BPF_W | _BPF_ABS, _OFF_NR))
    prog.append(_jump(_BPF_JMP | _BPF_JGE | _BPF_K, _X32_SYSCALL_BIT, 0, 1))
    prog.append(_stmt(_BPF_RET | _BPF_K, _RET_KILL_PROCESS))
    # Each spawn syscall jumps to the shared deny return.
    n = len(_SPAWN_SYSCALLS)
    for i, nr in enumerate(_SPAWN_SYSCALLS):
        # Instructions remaining between this compare and the deny return: one
        # compare per later syscall, plus the ALLOW return that sits before deny.
        jt = (n - 1 - i) + 1
        prog.append(_jump(_BPF_JMP | _BPF_JEQ | _BPF_K, nr, jt, 0))
    prog.append(_stmt(_BPF_RET | _BPF_K, _RET_ALLOW))
    prog.append(_stmt(_BPF_RET | _BPF_K, _RET_ERRNO_EPERM))
    return b"".join(prog)


def no_nested_userns_program() -> bytes:
    """The packed ``struct sock_filter[]`` that keeps a workload from making a
    user namespace of its own — Docker's default profile's rule, by hand.

    Where bwrap's ``--disable-userns`` cannot be used (bwrap as root, as if
    set-uid: it cannot open the sandbox's ``user.max_user_namespaces`` to set
    it), bwrap installs this with ``--add-seccomp-fd``. ``unshare`` and
    ``clone`` with ``CLONE_NEWUSER`` in their flags fail with ``EPERM``.
    ``clone3`` takes its flags in a structure a filter cannot read, so it
    fails with ``ENOSYS`` whatever they are: the C library then falls back to
    ``clone``, which is judged on its flags (glibc's ``pthread_create`` and
    ``posix_spawn`` do; so do Go and Rust). The same arch and x32 checks as
    :func:`no_spawn_program` come first: a foreign ABI is killed.
    """
    prog: list[bytes] = []
    prog.append(_stmt(_BPF_LD | _BPF_W | _BPF_ABS, _OFF_ARCH))
    prog.append(_jump(_BPF_JMP | _BPF_JEQ | _BPF_K, _AUDIT_ARCH_X86_64, 1, 0))
    prog.append(_stmt(_BPF_RET | _BPF_K, _RET_KILL_PROCESS))
    prog.append(_stmt(_BPF_LD | _BPF_W | _BPF_ABS, _OFF_NR))
    prog.append(_jump(_BPF_JMP | _BPF_JGE | _BPF_K, _X32_SYSCALL_BIT, 0, 1))
    prog.append(_stmt(_BPF_RET | _BPF_K, _RET_KILL_PROCESS))
    # clone3: flags out of reach, so not at all.
    prog.append(_jump(_BPF_JMP | _BPF_JEQ | _BPF_K, _NR_CLONE3, 0, 1))
    prog.append(_stmt(_BPF_RET | _BPF_K, _RET_ERRNO_ENOSYS))
    # unshare or clone: judged on CLONE_NEWUSER in the first argument.
    prog.append(_jump(_BPF_JMP | _BPF_JEQ | _BPF_K, _NR_UNSHARE, 1, 0))
    prog.append(_jump(_BPF_JMP | _BPF_JEQ | _BPF_K, _NR_CLONE, 0, 3))
    prog.append(_stmt(_BPF_LD | _BPF_W | _BPF_ABS, _OFF_ARG0_LO))
    prog.append(_jump(_BPF_JMP | _BPF_JSET | _BPF_K, _CLONE_NEWUSER, 0, 1))
    prog.append(_stmt(_BPF_RET | _BPF_K, _RET_ERRNO_EPERM))
    prog.append(_stmt(_BPF_RET | _BPF_K, _RET_ALLOW))
    return b"".join(prog)
