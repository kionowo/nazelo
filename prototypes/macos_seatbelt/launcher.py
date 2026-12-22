#!/usr/bin/env python3
"""Experimental macOS Seatbelt smoke launcher. Not a production backend."""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

EXPECTED = "checks=output-write,dylib-load,outside-write-denied,fork-denied,network-denied"
OUTPUT_LIMIT = 65536

def sbpl_literal(path: Path) -> str:
    value = str(path.resolve())
    if any(char in value for char in '\\"\n\r'):
        raise ValueError(f"unsupported character in path: {value!r}")
    return '"' + value + '"'

def write_evidence_safely(path: Path, payload: dict) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        data = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
        with os.fdopen(fd, "wb", closefd=False) as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
    finally:
        os.close(fd)

def run_bounded(proc: subprocess.Popen, timeout_seconds: float) -> tuple[str, str, bool, dict[str, int]]:
    selector = selectors.DefaultSelector()
    buffers: dict[str, bytearray] = {"stdout": bytearray(), "stderr": bytearray()}
    discarded = {"stdout": 0, "stderr": 0}
    for name in ("stdout", "stderr"):
        stream = getattr(proc, name)
        os.set_blocking(stream.fileno(), False)
        selector.register(stream, selectors.EVENT_READ, name)
    end = time.monotonic() + timeout_seconds
    kill_deadline = None
    timed_out = False
    try:
        while selector.get_map() or proc.poll() is None:
            now = time.monotonic()
            if not timed_out and now >= end:
                timed_out = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                kill_deadline = now + 5
            if timed_out and kill_deadline is not None and now >= kill_deadline:
                if proc.poll() is None:
                    proc.kill()
                for key in list(selector.get_map().values()):
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                break
            wait = 0.1 if timed_out else max(0.0, min(0.1, end - now))
            events = selector.select(wait) if selector.get_map() else []
            if not events and not selector.get_map() and proc.poll() is None:
                time.sleep(wait)
            for key, _ in events:
                name = key.data
                try:
                    chunk = os.read(key.fileobj.fileno(), 8192)
                except BlockingIOError:
                    continue
                if not chunk:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                room = OUTPUT_LIMIT - len(buffers[name])
                if room > 0:
                    buffers[name].extend(chunk[:room])
                discarded[name] += max(0, len(chunk) - max(room, 0))
    finally:
        selector.close()
        for stream in (proc.stdout, proc.stderr):
            if stream is not None and not stream.closed:
                stream.close()
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            proc.kill()
        proc.wait(timeout=2)
    return (buffers["stdout"].decode("utf-8", "replace"),
            buffers["stderr"].decode("utf-8", "replace"), timed_out, discarded)
EXPECTED_PROGRESS = b"main-start\noutput-written\ndylib-loaded\noutside-write-denied\nbefore-fork\nfork-denied\nbefore-connect\nnetwork-denied\n"

def read_small_regular_file(path: Path, limit: int) -> bytes | None:
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return None
        data = os.read(fd, limit + 1)
        return data if len(data) <= limit else None
    finally:
        os.close(fd)

def read_result_safely(path: Path) -> bool:
    return read_small_regular_file(path, 128) == b"seatbelt-ok\n"
def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixture-dir", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--library", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("requires native macOS")
    sandbox_exec = shutil.which("sandbox-exec")
    if not sandbox_exec:
        parser.error("sandbox-exec unavailable")
    fixture = args.fixture_dir.resolve(strict=True)
    output = args.output_dir.resolve()
    worker = args.worker.resolve(strict=True)
    library = args.library.resolve(strict=True)
    if fixture == output or fixture in output.parents or output in fixture.parents:
        parser.error("fixture and output directories must be disjoint")
    if any(fixture.iterdir()):
        parser.error("fixture directory must be empty before a fresh run")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        parser.error("output directory must be empty before a fresh run")
    output.mkdir(parents=True, exist_ok=True)
    outside_path = fixture / "must-not-be-created.txt"
    evidence_path = output.parent / f".seatbelt-host-evidence-{uuid.uuid4().hex}.json"
    profile = f'''(version 1)
(deny default)
(allow process-exec (literal {sbpl_literal(worker)}))
(allow sysctl-read)
(allow file-read* (literal "/") (subpath {sbpl_literal(fixture)}) (literal {sbpl_literal(worker)}) (literal {sbpl_literal(library)}) (subpath "/System/Library") (subpath "/usr/lib") (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld") (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld") (subpath "/Library/Apple/System/Library") (literal "/dev/null") (literal "/dev/zero") (literal "/dev/random") (literal "/dev/urandom"))
(allow file-map-executable (literal {sbpl_literal(worker)}) (literal {sbpl_literal(library)}) (subpath "/System/Library") (subpath "/usr/lib") (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld") (subpath "/System/Volumes/Preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld") (subpath "/Library/Apple/System/Library"))
(allow file-write* (subpath {sbpl_literal(output)}) (literal "/dev/null"))
'''
    fd, profile_name = tempfile.mkstemp(suffix=".sb")
    os.close(fd)
    profile_path = Path(profile_name)
    profile_path.write_text(profile, encoding="utf-8")
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(0.25)
    port = listener.getsockname()[1]
    started = datetime.datetime.now(datetime.timezone.utc).isoformat()
    env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "HOME": str(output), "TMPDIR": str(output)}
    command = [sandbox_exec, "-f", str(profile_path), str(worker), str(output),
               str(outside_path), str(library), str(port)]
    proc = None
    try:
        proc = subprocess.Popen(command, cwd=fixture, env=env, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, start_new_session=True)
        stdout, stderr, timed_out, truncated = run_bounded(proc, 30)
        accepted = False
        try:
            connection, _ = listener.accept()
            accepted = True
            connection.close()
        except TimeoutError:
            pass
        result_ok = read_result_safely(output / "result.txt")
        progress = read_small_regular_file(output / "progress.txt", 512)
        progress_ok = progress == EXPECTED_PROGRESS
        outside_denied = not outside_path.exists()
        checks_ok = (not timed_out and proc.returncode == 0 and stdout.strip() == EXPECTED
                     and result_ok and progress_ok and outside_denied and not accepted)
        evidence = {
            "prototype": "macos-seatbelt",
            "started_utc": started,
            "finished_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "host_evidence_file": evidence_path.name,
            "profile_sha256": hashlib.sha256(profile.encode()).hexdigest(),
            "worker_exit_code": proc.returncode,
            "worker_stdout": stdout,
            "worker_stderr": stderr,
            "output_bytes_discarded": truncated,
            "timed_out": timed_out,
            "host_output_content_verified": result_ok,
            "host_progress": progress.decode("utf-8", "replace") if progress is not None else None,
            "host_progress_verified": progress_ok,
            "host_outside_write_verified_denied": outside_denied,
            "host_listener_accepted_connection": accepted,
            "success": checks_ok,
            "limitations": ["sandbox-exec is deprecated and unsupported by Apple",
                            "no CPU, memory, or disk quotas", "one host-loopback probe only",
                            "host evidence is not sealed by naZelo Trust/Litatoli"],
        }
        write_evidence_safely(evidence_path, evidence)
        print(json.dumps(evidence, indent=2))
        return 0 if checks_ok else 1
    finally:
        if proc is not None and proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=5)
        listener.close()
        profile_path.unlink(missing_ok=True)

if __name__ == "__main__":
    raise SystemExit(main())