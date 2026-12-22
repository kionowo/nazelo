"""Native sandbox policies and bounded process supervision."""

from pathlib import Path


def sbpl_literal(path):
    value = str(Path(path).resolve())
    if not value.startswith("/") or any(c in value for c in ('\\', '"', '\n', '\r', '\0')):
        raise ValueError(f"unsafe Seatbelt path: {value!r}")
    return '"' + value + '"'

def build_macos_seatbelt_profile(read_paths, write_paths, *, allow_process_spawn=True):
    reads = sorted({sbpl_literal(p) for p in read_paths})
    writes = sorted({sbpl_literal(p) for p in write_paths})
    if not reads:
        raise ValueError("Seatbelt execution needs an explicit read grant")
    forms = [
        "(version 1)", "(deny default)", "(allow sysctl-read)",
        "(allow process-exec)",
        '(allow file-read* (literal "/") (subpath "/System") (subpath "/usr/lib") '
        '(subpath "/usr/bin") (subpath "/bin") (subpath "/sbin") '
        '(subpath "/Library/Apple/System/Library"))',
    ]
    if allow_process_spawn:
        forms.append("(allow process-fork)")
    for p in reads:
        forms.extend((f"(allow file-read* (subpath {p}))",
                      f"(allow file-map-executable (subpath {p}))"))
    forms.extend(f"(allow file-write* (subpath {p}))" for p in writes)
    forms.extend((
        '(allow file-map-executable (subpath "/System") (subpath "/usr/lib") '
        '(subpath "/usr/bin") (subpath "/bin") (subpath "/sbin") '
        '(subpath "/Library/Apple/System/Library"))',
        '(allow file-read* (literal "/dev/null") (literal "/dev/zero") '
        '(literal "/dev/random") (literal "/dev/urandom"))',
        '(allow file-write* (literal "/dev/null"))',
    ))
    return "\n".join(forms) + "\n"


def run_seatbelt(command, *, cwd, env, read_paths, write_paths, timeout,
                 max_output_bytes, before_resume=None):
    """Supervise one non-forking Seatbelt workload with bounded host capture.

    Forking is denied in SBPL: a process group alone cannot contain setsid().
    The supervisor applies the deadline to pipe draining as well as the child.
    """
    import os
    import selectors
    import shutil
    import signal
    import subprocess
    import tempfile
    import time

    launcher = shutil.which("sandbox-exec")
    if not launcher:
        raise OSError("sandbox-exec is not installed")
    profile = build_macos_seatbelt_profile(
        read_paths, write_paths, allow_process_spawn=False
    )
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    truncated = timed_out = False
    proc = None
    selector = selectors.DefaultSelector()
    # The profile is trusted host state; it is never placed in a write grant.
    with tempfile.TemporaryDirectory(prefix="nazelo-seatbelt-") as temporary:
        path = Path(temporary) / "policy.sb"
        path.write_text(profile, encoding="utf-8")
        try:
            if before_resume is not None:
                before_resume()
            proc = subprocess.Popen(
                [launcher, "-f", str(path), *command], cwd=cwd, env=env,
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                stderr=subprocess.PIPE, start_new_session=True,
            )
            for name in buffers:
                stream = getattr(proc, name)
                os.set_blocking(stream.fileno(), False)
                selector.register(stream, selectors.EVENT_READ, name)
            deadline = time.monotonic() + timeout
            drain_deadline = None
            while selector.get_map() or proc.poll() is None:
                now = time.monotonic()
                if drain_deadline is None and (now >= deadline or truncated):
                    timed_out = now >= deadline
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    drain_deadline = now + 2
                if drain_deadline is not None and now >= drain_deadline:
                    break
                for key, _ in selector.select(0.05):
                    try:
                        chunk = os.read(key.fileobj.fileno(), 8192)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                        continue
                    target = buffers[key.data]
                    room = max(0, max_output_bytes - len(target))
                    target.extend(chunk[:room])
                    truncated |= len(chunk) > room
            proc.wait(timeout=2)
            return {
                "exit_code": proc.returncode,
                "stdout": buffers["stdout"].decode("utf-8", "replace"),
                "stderr": buffers["stderr"].decode("utf-8", "replace"),
                "timed_out": timed_out, "truncated": truncated,
                "cleanup_errors": [],
                "runtime": {"isolation": "seatbelt", "network": "deny_all",
                            "pid": proc.pid, "process_spawn": "denied", "resource_limits": {}},
            }
        finally:
            if proc is not None:
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=2)
                for name in buffers:
                    stream = getattr(proc, name)
                    if stream is not None:
                        stream.close()
            selector.close()
