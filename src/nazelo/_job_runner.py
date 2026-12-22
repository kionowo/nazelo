"""In-sandbox supervisor for one external job (Linux, TL2 or TL3). Standard
library only: it is run as ``python3 -I -S _job_runner.py CONFIG -- ARGV...``
from a read-only staged copy, never imported by naZelo itself.

The workload runs in a child confined to writing beneath the size-bounded
scratch tmpfs (and ``/dev``), so the job's every write is under that ceiling:
by Landlock at TL2; at TL3, where gVisor has no Landlock, by running the child
as nobody in a sandbox whose every other writable place is root's (``/tmp``
and ``/dev`` 0755, the output directory the host's). The host output
directory is writable only by this process,
which copies ``<scratch>/out`` there once the workload and everything it left
running are dead, then writes a report the workload cannot forge.

This process is made non-dumpable first, so the workload (same uid) can
neither ptrace it nor open its ``/proc`` entries.
"""
import ctypes
import json
import os
import signal
import stat
import sys

PR_SET_DUMPABLE = 4
PR_SET_NO_NEW_PRIVS = 38
SYS_CREATE, SYS_ADD_RULE, SYS_RESTRICT = 444, 445, 446  # same on x86_64/arm64
LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_RULE_PATH_BENEATH = 1
# Write-side filesystem rights (reads are left alone: the mounts govern them).
WRITE_FILE, REMOVE_DIR, REMOVE_FILE = 1 << 1, 1 << 4, 1 << 5
MAKE_ALL = sum(1 << b for b in range(6, 13))  # char, dir, reg, sock, fifo, block, sym
REFER, TRUNCATE = 1 << 13, 1 << 14
SCOPE_ABSTRACT_UNIX, SCOPE_SIGNAL = 1 << 0, 1 << 1

_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long


class _Ruleset(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64),
                ("handled_access_net", ctypes.c_uint64),
                ("scoped", ctypes.c_uint64)]


class _PathBeneath(ctypes.Structure):
    # The kernel's struct is __attribute__((packed)): u64 then s32, 12 bytes,
    # the same under either ctypes layout once packed. Python 3.14 warns on
    # _pack_ without _layout_, into the job's own stderr.
    _layout_ = "ms"
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def _err(what):
    e = ctypes.get_errno()
    return OSError(e, f"{what}: {os.strerror(e)}")


def landlock_abi():
    abi = _libc.syscall(SYS_CREATE, None, ctypes.c_size_t(0),
                        ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION))
    return abi if abi > 0 else 0


def confine_writes(abi, writable):
    """Restrict this process and its descendants to writing beneath *writable*
    ``{path: rights}``. Irrevocable."""
    handled = WRITE_FILE | REMOVE_DIR | REMOVE_FILE | MAKE_ALL
    if abi >= 2:
        handled |= REFER
    if abi >= 3:
        handled |= TRUNCATE
    attr = _Ruleset(handled, 0, SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL if abi >= 6 else 0)
    size = ctypes.sizeof(_Ruleset) if abi >= 6 else (16 if abi >= 4 else 8)
    fd = _libc.syscall(SYS_CREATE, ctypes.byref(attr), ctypes.c_size_t(size),
                       ctypes.c_uint32(0))
    if fd < 0:
        raise _err("landlock_create_ruleset")
    try:
        for path, rights in writable.items():
            pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
            try:
                rule = _PathBeneath(rights & handled, pfd)
                if _libc.syscall(SYS_ADD_RULE, ctypes.c_int(fd),
                                 ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                                 ctypes.byref(rule), ctypes.c_uint32(0)) != 0:
                    raise _err(f"landlock_add_rule {path}")
            finally:
                os.close(pfd)
        if _libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
            raise _err("PR_SET_NO_NEW_PRIVS")
        if _libc.syscall(SYS_RESTRICT, ctypes.c_int(fd), ctypes.c_uint32(0)) != 0:
            raise _err("landlock_restrict_self")
    finally:
        os.close(fd)


NOBODY = 65534


def _capabilities_held():
    """Whether this process holds any capability (effective or permitted)."""
    with open("/proc/self/status", encoding="ascii") as f:
        for line in f:
            if line.startswith(("CapEff:", "CapPrm:")) and int(line.split()[1], 16):
                return True
    return False


def _ancestors():
    keep, pid = {1, os.getpid()}, os.getpid()
    while pid > 1:
        try:
            with open(f"/proc/{pid}/stat", "rb") as f:
                pid = int(f.read().rsplit(b")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            break
        keep.add(pid)
    return keep


def kill_the_rest():
    """SIGKILL every process in the namespace but this one and its ancestors
    (pid 1 among them), until none is left."""
    import time

    keep = _ancestors()
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        others = [int(p) for p in os.listdir("/proc")
                  if p.isdigit() and int(p) not in keep and _alive(int(p))]
        if not others:
            return True
        for pid in others:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        time.sleep(0.01)
    return False


def _alive(pid):
    """Not yet dead: a zombie waits only for pid 1 to reap it and runs nothing."""
    try:
        with open(f"/proc/{pid}/stat", "rb") as f:
            return f.read().rsplit(b")", 1)[1].split()[0] not in (b"Z", b"X")
    except (OSError, IndexError):
        return False


def copy_out(src, dst, skip):
    """Copy *src* into the existing empty *dst* without following links.
    Symlinks are recreated as symlinks (the host rejects the output for
    them); anything else that is not a file or directory is listed."""
    rejected = []
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        rel = os.path.relpath(dirpath, src)
        target = dst if rel == "." else os.path.join(dst, rel)
        for name in dirnames + filenames:
            if rel == "." and name == skip:
                rejected.append(name)
                continue
            s, d = os.path.join(dirpath, name), os.path.join(target, name)
            st = os.lstat(s)
            if stat.S_ISDIR(st.st_mode):
                os.mkdir(d, 0o755)
            elif stat.S_ISLNK(st.st_mode):
                os.symlink(os.readlink(s), d)
            elif stat.S_ISREG(st.st_mode):
                fi = os.open(s, os.O_RDONLY | os.O_NOFOLLOW)
                try:
                    fo = os.open(d, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                                 0o755 if st.st_mode & 0o111 else 0o644)
                    try:
                        while True:
                            chunk = os.read(fi, 1 << 20)
                            if not chunk:
                                break
                            os.write(fo, chunk)
                    finally:
                        os.close(fo)
                finally:
                    os.close(fi)
            else:
                rejected.append(os.path.join(rel, name))
    return rejected


def main(argv):
    cfg = json.loads(argv[1])
    assert argv[2] == "--"
    command = argv[3:]
    scratch, host_out = cfg["scratch"], cfg["host_out"]
    out, tmp = os.path.join(scratch, "out"), os.path.join(scratch, "tmp")
    report = {"exit": None, "signal": None, "setup_error": None, "rejected": [],
              "survivors_killed": None, "scratch_used": None, "scratch_size": None,
              "landlock_abi": 0}
    _libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    abi = landlock_abi()
    report["landlock_abi"] = abi
    # How the job's writes are kept to the scratch: Landlock where the kernel
    # has it (TL2); else, as root inside a sandbox that closes everything but
    # the scratch to other users (TL3: gVisor has no Landlock), by running the
    # job as nobody — it then holds no capability and owns nothing but what
    # it makes in the scratch.
    mode = "landlock" if abi >= 1 else "privsep" if os.getuid() == 0 else None
    report["confinement"] = mode
    if mode is None:
        report["setup_error"] = ("neither Landlock nor root to separate privileges: "
                                 "the job's writes cannot be confined")
    else:
        r, w = os.pipe2(os.O_CLOEXEC)
        pid = os.fork()
        if pid == 0:
            try:
                os.close(r)
                # Python ignores both at startup, and an ignored signal stays
                # ignored across exec: a write past RLIMIT_FSIZE would then
                # fail with EFBIG instead of stopping the job.
                for sig in (signal.SIGXFSZ, signal.SIGPIPE):
                    signal.signal(sig, signal.SIG_DFL)
                if mode == "privsep":
                    os.setgroups([])
                    os.setgid(NOBODY)
                    os.setuid(NOBODY)
                    if _capabilities_held():
                        raise PermissionError("the job still holds capabilities")
                os.mkdir(out, 0o700)
                os.mkdir(tmp, 0o700)
                os.chdir(out)
                if cfg.get("max_file_bytes"):
                    import resource  # POSIX-only; this runs in the Linux sandbox

                    n = cfg["max_file_bytes"]
                    resource.setrlimit(resource.RLIMIT_FSIZE, (n, n))
                if mode == "landlock":
                    confine_writes(abi, {scratch: ~0, "/dev": WRITE_FILE | TRUNCATE})
                os.execv(command[0], command)
            except BaseException as exc:  # noqa: BLE001 — reported, then exit
                os.write(w, f"{type(exc).__name__}: {exc}".encode()[:4000])
            os._exit(127)
        os.close(w)
        failure = b""
        while chunk := os.read(r, 4096):
            failure += chunk
        os.close(r)
        _, status = os.waitpid(pid, 0)
        if failure:
            report["setup_error"] = failure.decode(errors="replace")
        elif os.WIFSIGNALED(status):
            report["signal"] = os.WTERMSIG(status)
        else:
            report["exit"] = os.WEXITSTATUS(status)
        report["survivors_killed"] = kill_the_rest()
        if report["survivors_killed"] and not failure:
            report["rejected"] = copy_out(out, host_out, cfg["report_name"])
        vfs = os.statvfs(scratch)
        report["scratch_size"] = vfs.f_blocks * vfs.f_frsize
        report["scratch_used"] = (vfs.f_blocks - vfs.f_bfree) * vfs.f_frsize
    fd = os.open(os.path.join(host_out, cfg["report_name"]),
                 os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
    with os.fdopen(fd, "w") as f:
        json.dump(report, f)
    if report["signal"]:
        return 128 + report["signal"]
    return report["exit"] if report["exit"] is not None else 125


if __name__ == "__main__":
    sys.exit(main(sys.argv))
