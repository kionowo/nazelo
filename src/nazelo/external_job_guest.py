"""Guest side of the external-job contract's linux lane on a Windows host.

Runs inside a dedicated WSL2 distro — a Linux kernel in a Hyper-V utility VM —
as ``python -m nazelo.external_job_guest``, started by
:mod:`nazelo.wsl_guest` with ``wsl.exe -u root``. Nothing is shared between
the two sides but this process's stdin and stdout:

- stdin: a tar holding ``job.json`` and ``inputs/<name>/…`` (each input as the
  host staged it);
- stdout: a tar holding ``outcome.json`` and ``out/…`` (what the job left in
  its output directory), or ``outcome.json`` alone with a ``refused`` code.

The guest refuses to run anything while the host shares a file system into it
or Windows interop is enabled: the VM boundary is the point. The distro's
``/etc/wsl.conf`` turns drives and interop off; as root the guest also
detaches what that file cannot (the GPU driver store, WSLg's sockets) before
it checks. As root it then gives itself a delegated
cgroup v2 subtree, drops to the unprivileged job user, re-plans the job — its
staged copies are re-hashed against the pinned digests — and runs it under
:func:`nazelo.external_job.run` (TL2, or TL3 where runsc is installed).

``--check`` prints the same checks as JSON and runs nothing.
"""
from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path, PurePosixPath

#: The unprivileged user jobs run as (created when the distro is provisioned).
JOB_USER = os.environ.get("NAZELO_GUEST_USER", "nazelo")
CGROUP_PARENT = Path("/sys/fs/cgroup/nazelo-guest")
#: Ceiling on what the host may send: the inputs and the job description.
MAX_REQUEST_BYTES = 4 << 30


def check(mounts_text: str | None = None,
          binfmt: Path = Path("/proc/sys/fs/binfmt_misc")) -> dict:
    """What would make this guest unfit to run a job, and its naZelo version."""
    problems = []
    try:
        if mounts_text is None:
            mounts_text = Path("/proc/mounts").read_text(encoding="utf-8")
        mounts = mounts_text.splitlines()
    except OSError as exc:
        mounts, problems = [], [f"/proc/mounts unreadable: {exc}"]
    for line in mounts:
        fields = line.split()
        if len(fields) < 3:
            continue
        # Any file system the host shares into the VM (drives, the driver
        # store, WSLg's sockets) is a channel to Windows the job would inherit.
        if _is_host_share(fields):
            problems.append(f"the host shares {fields[0]} at {fields[1]} ({fields[2]})")
    if (binfmt / "WSLInterop").exists() or (binfmt / "WSLInterop-late").exists():
        problems.append("Windows interop is enabled: the guest could start Windows programs")
    try:
        from importlib.metadata import version
        nazelo_version = version("nazelo")
    except Exception:  # noqa: BLE001 — reported, not fatal for the check itself
        nazelo_version = None
    return {"problems": problems, "nazelo_version": nazelo_version,
            "landlock_abi": _landlock_abi(), "runsc": shutil.which("runsc") is not None}


def _is_host_share(fields: list) -> bool:
    return fields[2] in ("9p", "drvfs", "virtiofs") or fields[1].startswith(
        ("/mnt/wslg", "/tmp/.X11-unix"))


def close_host_shares() -> list:
    """As root: detach every file system the host shares into this VM (some,
    such as the GPU driver store and WSLg's, ``/etc/wsl.conf`` cannot turn
    off) and unregister Windows interop. Returns what could not be closed;
    :func:`check` then says whether the guest is fit."""
    import subprocess

    left = []
    lines = Path("/proc/mounts").read_text(encoding="utf-8").splitlines()
    points = sorted({f[1] for f in (line.split() for line in lines)
                     if len(f) >= 3 and _is_host_share(f)}, key=len, reverse=True)
    for point in points:
        point = point.replace("\\040", " ")
        done = subprocess.run(["umount", "-l", point], capture_output=True)
        if done.returncode != 0:
            left.append(f"{point}: {done.stderr.decode(errors='replace').strip()}")
    for name in ("WSLInterop", "WSLInterop-late"):
        entry = Path("/proc/sys/fs/binfmt_misc") / name
        if entry.exists():
            try:
                entry.write_text("-1", encoding="ascii")
            except OSError as exc:
                left.append(f"{entry}: {exc}")
    return left


def _landlock_abi() -> int:
    if sys.platform != "linux":
        return 0
    from nazelo.external_job import _landlock_abi as abi
    return abi()


def _become_job_user() -> None:
    """As root: a cgroup subtree of this run's own, delegated to the job user,
    with this process in a leaf of it; then that user's identity."""
    import pwd

    user = pwd.getpwnam(JOB_USER)
    root = Path("/sys/fs/cgroup")
    (root / "cgroup.subtree_control").write_text("+cpu +memory +pids", encoding="ascii")
    CGROUP_PARENT.mkdir(exist_ok=True)
    (CGROUP_PARENT / "cgroup.subtree_control").write_text("+cpu +memory +pids",
                                                          encoding="ascii")
    for old in CGROUP_PARENT.glob("run-*"):  # what earlier runs left, emptied
        for leaf in sorted(old.rglob("*"), reverse=True):
            if leaf.is_dir():
                try:
                    leaf.rmdir()
                except OSError:
                    pass
        try:
            old.rmdir()
        except OSError:
            pass
    run = CGROUP_PARENT / f"run-{os.getpid()}"
    (run / "supervisor").mkdir(parents=True)
    for path in [run, *run.rglob("*")]:
        os.chown(path, user.pw_uid, user.pw_gid)
    (run / "supervisor" / "cgroup.procs").write_text(str(os.getpid()), encoding="ascii")
    (run / "cgroup.subtree_control").write_text("+cpu +memory +pids", encoding="ascii")
    os.environ.update({"NAZELO_CGROUP_ROOT": str(run), "HOME": user.pw_dir,
                       "USER": user.pw_name, "LOGNAME": user.pw_name})
    os.initgroups(user.pw_name, user.pw_gid)
    os.setgid(user.pw_gid)
    os.setuid(user.pw_uid)


def safe_relpath(name: str) -> PurePosixPath:
    """*name* (a path inside a tar) as a relative POSIX path, or ValueError.
    Read the same on both sides: on Windows ``/etc/x`` is not absolute and
    joining it to a directory leaves that directory, and ``\\`` and ``C:``
    are separators and drives there."""
    path = PurePosixPath(name)
    if (not name or name.startswith("/") or "\\" in name or ":" in name
            or path.is_absolute() or ".." in path.parts or not path.parts):
        raise ValueError(f"unsafe path: {name!r}")
    return path


def _safe_extract(stream, dest: Path, limit: int) -> None:
    """Extract a tar stream: regular files and directories only, every path
    relative and inside *dest*, at most *limit* bytes in all."""
    total = 0
    with tarfile.open(fileobj=stream, mode="r|") as tar:
        for member in tar:
            target = dest / safe_relpath(member.name)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                total += member.size
                if total > limit:
                    raise ValueError("request larger than allowed")
                target.parent.mkdir(parents=True, exist_ok=True)
                with tar.extractfile(member) as src, open(target, "xb") as out:
                    shutil.copyfileobj(src, out)
                # Executable whatever the tar says: a Windows host has no
                # execute bit to send, and a pinned program must still run.
                # Its digest covers its bytes, never its mode.
                target.chmod(0o755)
            else:
                raise ValueError(f"not a file or directory in request: {member.name!r}")


def _reply(outcome: dict, out_dir: Path | None = None) -> None:
    buf = sys.stdout.buffer
    with tarfile.open(fileobj=buf, mode="w|") as tar:
        data = json.dumps(outcome).encode()
        info = tarfile.TarInfo("outcome.json")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
        if out_dir is not None:
            for path in sorted(out_dir.rglob("*")):
                if path.is_symlink() or not (path.is_file() or path.is_dir()):
                    continue  # the manifest in outcome.json already rejects the output
                tar.add(path, arcname="out/" + path.relative_to(out_dir).as_posix(),
                        recursive=False)
    buf.flush()


def _find_port(name: str) -> str:
    """The device of the virtio-console port the host named *name*."""
    for entry in Path("/sys/class/virtio-ports").glob("*"):
        try:
            if (entry / "name").read_text(encoding="ascii").strip() == name:
                return f"/dev/{entry.name}"
        except OSError:
            continue
    raise FileNotFoundError(f"no virtio-console port named {name!r}")


def _read_exact(fd: int, n: int, *, wait_for_host: float = 0.0) -> bytes:
    """*n* bytes from *fd*. A virtio-console port reads as end-of-file while
    the host has not connected yet; with *wait_for_host*, that is waited out
    (that long at most) until the first byte comes."""
    import time

    buf = bytearray()
    deadline = time.monotonic() + wait_for_host
    while len(buf) < n:
        chunk = os.read(fd, min(1 << 20, n - len(buf)))
        if not chunk:
            if not buf and time.monotonic() < deadline:
                time.sleep(0.05)
                continue
            raise EOFError(f"the port closed after {len(buf)} of {n} bytes")
        buf += chunk
    return bytes(buf)


def serve_port(name: str) -> None:
    """Virtualization.framework guest: one framed exchange on the virtio port
    *name* — an 8-byte big-endian length, then the request tar; the answer
    the same way. The job runs in a child (:func:`main`, which gives up root
    for good); this process stays root to answer and to power the VM off."""
    import subprocess

    fd = os.open(_find_port(name), os.O_RDWR)
    try:
        size = int.from_bytes(_read_exact(fd, 8, wait_for_host=120), "big")
        if size > MAX_REQUEST_BYTES:
            raise ValueError("request larger than allowed")
        request = _read_exact(fd, size)
        child = subprocess.run([sys.executable, "-m", "nazelo.external_job_guest"],
                               input=request, stdout=subprocess.PIPE)
        reply = child.stdout
        view = memoryview(len(reply).to_bytes(8, "big") + reply)
        while view:
            view = view[os.write(fd, view):]
        # A write returns once the bytes are queued in this VM, not once the
        # host has them: powering off now would drop the end of a large
        # answer. The host sends one byte when it has read it all.
        import select

        if select.select([fd], [], [], 60)[0]:
            os.read(fd, 1)
    finally:
        os.close(fd)


def power_off() -> None:
    """Stop the VM at once (this process is its init: returning would panic)."""
    import ctypes

    os.sync()
    ctypes.CDLL(None, use_errno=True).reboot(0x4321FEDC)  # LINUX_REBOOT_CMD_POWER_OFF


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if "--port" in argv:
        try:
            serve_port(argv[argv.index("--port") + 1])
        except Exception as exc:  # noqa: BLE001 — on the console; the host sees no answer
            print(f"nazelo guest: {type(exc).__name__}: {exc}", file=sys.stderr, flush=True)
        finally:
            if "--power-off" in argv:
                power_off()
        return 0
    if "--check" in argv:
        if os.getuid() == 0:
            close_host_shares()
        print(json.dumps(check()))
        return 0
    from nazelo import external_job as ej

    if os.getuid() == 0:
        close_host_shares()
    report = check()
    if report["problems"]:
        _reply({"refused": ej.JobRefusal.LANE_UNAVAILABLE.value,
                "message": "this WSL guest is not isolated from Windows: "
                           + "; ".join(report["problems"])})
        return 0
    if os.getuid() == 0:
        _become_job_user()
    # Tokens are issued and verified inside this one run.
    os.environ.setdefault("NAZELO_SIGNING_KEY", os.urandom(32).hex())
    work = Path(tempfile.mkdtemp(prefix="nazelo-guest-"))
    try:
        try:
            _safe_extract(sys.stdin.buffer, work / "request", MAX_REQUEST_BYTES)
            spec = json.loads((work / "request" / "job.json").read_text(encoding="utf-8"))
            inputs = tuple(
                ej.PinnedInput(i["name"], work / "request" / "inputs" / i["name"]
                               / (i["basename"] if i["kind"] == "file" else ""), i["sha256"])
                for i in spec["inputs"])
            job = ej.ExternalJob(
                lane="linux", argv=tuple(spec["argv"]), inputs=inputs,
                output_dir=work / "out", quotas=ej.JobQuotas(**spec["quotas"]),
                phase=spec.get("phase", ""), isolation=spec.get("isolation", "tl2"),
                env=tuple(tuple(pair) for pair in spec.get("env", ())))
        except (ValueError, KeyError, TypeError, OSError) as exc:
            _reply({"refused": ej.JobRefusal.INPUT_INVALID.value,
                    "message": f"malformed request: {exc}"})
            return 0
        try:
            outcome = ej.run(job)
        except ej.JobRefused as exc:
            _reply({"refused": exc.code.value, "message": exc.message})
            return 0
        _reply({
            "status": outcome.status.value, "exit_code": outcome.exit_code,
            "stdout": outcome.stdout, "stderr": outcome.stderr, "signal": outcome.signal,
            "run_refusal": outcome.run_refusal, "argv": list(outcome.argv),
            "backend": outcome.backend, "input_digests": outcome.input_digests,
            "outputs": outcome.outputs, "enforcement": outcome.enforcement,
            "runtime_config": outcome.runtime_config,
            "runner_report": outcome.runner_report, "guest": report,
        }, work / "out")
        return 0
    finally:
        for dirpath, _, _ in os.walk(work):
            try:
                os.chmod(dirpath, 0o755)
            except OSError:
                pass
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
