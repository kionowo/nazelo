"""Enforcer-observed no-spawn: a seccomp USER_NOTIF supervisor.

permit process governance can already DENY a spawn (``seccomp_filter.py``,
``SECCOMP_RET_ERRNO``). That is enforcement, but the enforcer does not *observe*
the attempt — only the workload's own ``Cannot fork`` reaches the chain, and a
workload's self-report is IMPORTED evidence (it proves nothing). This module
makes the denial ENFORCER-observed: the spawn syscalls return
``SECCOMP_RET_USER_NOTIF``, and a supervisor in the same sandbox reads each
notification, records it, and responds ``EPERM`` — so a blocked ``clone`` is a
sealed fact, not a claim.

The whole thing runs INSIDE the sandbox, so nothing crosses the bwrap boundary:

    launcher (this module, the bwrap target)
      ├─ fork BEFORE any filter is installed (so the fork itself is not caught)
      ├─ child:  install the USER_NOTIF filter, hand the listener fd to the
      │          parent over a preexisting socketpair, then execve the workload
      │          (the filter survives execve)
      └─ parent: read notifications, append each denied syscall to a denials
                 file, respond EPERM; reap the workload; exit with its code

The backend reads the denials file afterwards and seals
``sandbox.process.blocked`` — see backends._read_spawn_denials.
"""

from __future__ import annotations

import ctypes
import errno
import json
import os
import socket
import struct
import sys
from typing import List

# --- seccomp syscall + flags --------------------------------------------------
_NR_SECCOMP = 317  # x86_64
_SET_MODE_FILTER = 1
_FILTER_FLAG_NEW_LISTENER = 1 << 3
_PR_SET_NO_NEW_PRIVS = 38

_AUDIT_ARCH_X86_64 = 0xC000003E
_X32_SYSCALL_BIT = 0x40000000
_RET_ALLOW = 0x7FFF0000
_RET_USER_NOTIF = 0x7FC00000
_RET_KILL_PROCESS = 0x80000000

# clone, fork, vfork, clone3 — the process-creation calls (x86_64).
_SPAWN_SYSCALLS = (56, 57, 58, 435)
_SYSCALL_NAMES = {56: "clone", 57: "fork", 58: "vfork", 435: "clone3"}

# struct sizes (x86_64): seccomp_notif = 80, seccomp_notif_resp = 24.
_NOTIF_SIZE = 80
_RESP_SIZE = 24


class _sock_fprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def no_spawn_notify_program() -> bytes:
    """The classic-BPF program: USER_NOTIF on each spawn syscall (so the
    supervisor sees and denies it), ALLOW otherwise; a foreign ABI is killed —
    an i386 one by the arch check, an x32 one (same arch, bit 30 set in the
    number, so ``fork`` is ``57 | 0x40000000``) by the range check after it.
    See ``nazelo.seccomp_filter`` for the bypass that check closes."""
    def stmt(code: int, k: int) -> bytes:
        return struct.pack("<HBBI", code, 0, 0, k)

    def jump(code: int, k: int, jt: int, jf: int) -> bytes:
        return struct.pack("<HBBI", code, jt, jf, k)

    ld, jeq, jge, ret = 0x20, 0x15, 0x35, 0x06
    prog = [stmt(ld, 4), jump(jeq, _AUDIT_ARCH_X86_64, 1, 0),
            stmt(ret, _RET_KILL_PROCESS), stmt(ld, 0),
            jump(jge, _X32_SYSCALL_BIT, 0, 1), stmt(ret, _RET_KILL_PROCESS)]
    n = len(_SPAWN_SYSCALLS)
    for i, nr in enumerate(_SPAWN_SYSCALLS):
        prog.append(jump(jeq, nr, (n - 1 - i) + 1, 0))
    prog.append(stmt(ret, _RET_ALLOW))
    prog.append(stmt(ret, _RET_USER_NOTIF))
    return b"".join(prog)


def _install_listener() -> int:
    """Install the filter and return the USER_NOTIF listener fd. Must run in the
    process that is to be governed (here: the child, before it execve's)."""
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.syscall.restype = ctypes.c_long
    libc.syscall.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_long,
                             ctypes.c_void_p]
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "prctl(NO_NEW_PRIVS) failed")
    prog = no_spawn_notify_program()
    buf = ctypes.create_string_buffer(prog, len(prog))
    fp = _sock_fprog(len(prog) // 8, ctypes.cast(buf, ctypes.c_void_p))
    fd = libc.syscall(_NR_SECCOMP, _SET_MODE_FILTER, _FILTER_FLAG_NEW_LISTENER,
                      ctypes.byref(fp))
    if fd < 0:
        raise OSError(ctypes.get_errno(), "seccomp(NEW_LISTENER) failed")
    return int(fd)


def _IOC(direction: int, typ: int, nr: int, size: int) -> int:
    return (direction << 30) | (typ << 8) | nr | (size << 16)


_NOTIF_RECV = _IOC(3, ord("!"), 0, _NOTIF_SIZE)
_NOTIF_SEND = _IOC(3, ord("!"), 1, _RESP_SIZE)


def _handle_one(listener_fd: int, out) -> None:
    """Handle exactly ONE notification: record the denied spawn and answer EPERM.

    Called only when poll() reports the listener readable, so the RECV has a
    notification waiting — SECCOMP_IOCTL_NOTIF_RECV ignores O_NONBLOCK and would
    otherwise block, which is why we never 'drain until empty' here."""
    # fcntl is Linux-only and imported here rather than at module scope: a
    # top-level import makes this module — and every module that imports it —
    # unimportable on Windows, which is how a portability check fails for a
    # function nobody was going to call there anyway. Deliberately NOT a
    # try/except with a stub: the supervisor cannot do its job without the real
    # ioctl, so anywhere it actually runs, the import must succeed loudly.
    import fcntl

    notif = bytearray(_NOTIF_SIZE)
    try:
        fcntl.ioctl(listener_fd, _NOTIF_RECV, notif, True)
    except OSError:
        return
    nid, pid, _flags = struct.unpack_from("<QII", notif, 0)
    nr, _arch = struct.unpack_from("<iI", notif, 16)
    out.write(json.dumps({
        "syscall": _SYSCALL_NAMES.get(nr, str(nr)),
        "syscall_nr": nr, "pid": pid, "action": "denied", "errno": "EPERM",
    }) + "\n")
    resp = bytearray(struct.pack("<QqiI", nid, 0, -errno.EPERM, 0))
    try:
        fcntl.ioctl(listener_fd, _NOTIF_SEND, resp, True)
    except OSError:
        return


def _supervise(listener_fd: int, child_pid: int, denials_path: str) -> int:
    """Observe until the workload exits, then return its status.

    Polls the listener on a short timeout; a readable listener means one spawn
    attempt to record and deny. Between polls it reaps the child with
    ``WNOHANG`` — the moment it exits we return WITHOUT another RECV (an exited
    child has no pending notification, and RECV would block on an empty listener,
    which was the original hang). Returns the raw ``waitpid`` status."""
    import select

    out = open(denials_path, "a", buffering=1, encoding="utf-8")
    os.set_blocking(listener_fd, False)
    poller = select.poll()
    poller.register(listener_fd, select.POLLIN)
    try:
        while True:
            for _fd, ev in poller.poll(200):  # ms
                if ev & select.POLLIN:
                    _handle_one(listener_fd, out)
            done_pid, status = os.waitpid(child_pid, os.WNOHANG)
            if done_pid == child_pid:
                return status
    finally:
        out.close()


def run_supervised(argv: List[str], denials_path: str) -> int:
    """Run ``argv`` under enforcer-observed no-spawn. Returns the workload's exit
    code. Every blocked spawn is appended to ``denials_path`` as one JSON line."""
    import array

    parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    # Pre-warm every code path the child runs BETWEEN installing the filter and
    # execve: any first-touch import/allocation there could hit a governed
    # syscall while no supervisor is reading yet (the USER_NOTIF bootstrap race),
    # which would deadlock. Touching them now — before the filter exists — makes
    # that window contain only already-resolved sendmsg/close/execve.
    array.array("i", [0])
    _ = ctypes.CDLL("libc.so.6", use_errno=True)
    pid = os.fork()
    if pid == 0:
        # child → the workload. Install the filter, hand the listener up, exec.
        try:
            parent_sock.close()
            lfd = _install_listener()
            socket.send_fds(child_sock, [b"L"], [lfd])
            child_sock.close()
            os.close(lfd)  # the parent holds the supervising copy now
            os.execvp(argv[0], argv)
        except Exception as exc:  # noqa: BLE001 — child cannot recover; report code
            sys.stderr.write(f"seccomp-notify launcher failed: {exc}\n")
            os._exit(127)
    # parent → the supervisor. Receive the listener fd, then observe.
    child_sock.close()
    _msg, fds, _flags, _addr = socket.recv_fds(parent_sock, 8, 1)
    parent_sock.close()
    listener_fd = fds[0]
    status = _supervise(listener_fd, pid, denials_path)
    os.close(listener_fd)
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return 1


def _main(argv: List[str]) -> int:
    # usage: python -m nazelo.seccomp_notify <denials_path> -- <cmd...>
    if len(argv) < 3 or "--" not in argv:
        sys.stderr.write("usage: seccomp_notify <denials_path> -- <cmd...>\n")
        return 2
    denials_path = argv[1]
    cmd = argv[argv.index("--") + 1:]
    if not cmd:
        sys.stderr.write("seccomp_notify: empty command\n")
        return 2
    return run_supervised(cmd, denials_path)


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv))
