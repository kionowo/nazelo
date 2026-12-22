"""Native engine integration: policy refusal and real OS isolation fixtures."""
from __future__ import annotations

import os
import platform
import shutil
import socket
import subprocess
from pathlib import Path

import pytest

from nazelo.backends import TrustLevel1Backend
from nazelo.protocols import ExecutionRequest, VerificationStatus
from nazelo.tokens import SandboxProfile, TrustLevel


def profile(output=None, **changes):
    caps = {"exec", "fs:read:workspace", "proc:no-spawn"}
    if output:
        caps.add("fs:write:" + str(output))
    return SandboxProfile(trust_level=TrustLevel.LOCAL, owner="native-fixture",
                          capabilities=frozenset(caps), ttl_seconds=120, **changes)


def test_native_refuses_governed_egress_before_running(monkeypatch, tmp_path):
    from dataclasses import replace
    backend = TrustLevel1Backend(workspace_path=tmp_path, profile=replace(
        profile(), capabilities=profile().capabilities | {"egress"}))
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    with pytest.raises(PermissionError, match="deny-all"):
        backend.execute(ExecutionRequest(["/usr/bin/true"], timeout=5))


def test_seatbelt_refuses_aggregate_resource_contract(monkeypatch, tmp_path):
    backend = TrustLevel1Backend(workspace_path=tmp_path,
                                 profile=profile(memory_max_bytes=1024**3))
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    assert not backend.probe().ok
    with pytest.raises(PermissionError, match="aggregate CPU/memory"):
        backend.execute(ExecutionRequest(["/usr/bin/true"], timeout=5))


@pytest.mark.skipif(platform.system() != "Windows", reason="Win32 sharing semantics")
def test_native_windows_refuses_nonempty_write_scope(tmp_path):
    from nazelo._windows_appcontainer import run_appcontainer
    (tmp_path / "existing.txt").write_text("old", encoding="utf-8")
    with pytest.raises(PermissionError, match="fresh empty"):
        run_appcontainer(["unused.exe"], cwd=tmp_path, env={}, read_paths={tmp_path},
                         write_paths={tmp_path}, timeout=5, max_output_bytes=4096)


@pytest.mark.skipif(platform.system() != "Windows", reason="Win32 DACL semantics")
def test_cleanup_removes_package_sid_from_a_protected_descendant(tmp_path):
    from nazelo._windows_appcontainer import _PinnedAcl, grant, remove_sid_tree
    child = tmp_path / "protected.txt"
    child.write_text("result", encoding="utf-8")
    sid = "S-1-15-2-1-2-3-4-5-6-7"
    grant(child, sid, "RX")
    subprocess.run(["icacls", str(child), "/inheritance:d"], check=True, capture_output=True)
    pin = _PinnedAcl(child)
    try:
        assert pin.control.value & 0x1000
    finally:
        pin.close()
    assert remove_sid_tree(tmp_path, sid) == []
    acl = subprocess.run(["icacls", str(child)], capture_output=True, check=True)
    assert sid.encode("ascii") not in acl.stdout


@pytest.mark.skipif(platform.system() != "Windows", reason="WFP requires native Windows")
def test_creation_job_contains_suspended_child_before_authority_check(monkeypatch):
    import ctypes

    from nazelo import _windows_appcontainer as native

    created_jobs, retained = [], []
    create_job, matches = native.kernel32.CreateJobObjectW, native.token_matches
    is_in_job = native.kernel32.IsProcessInJob
    is_in_job.argtypes = [native.HANDLE, native.HANDLE, ctypes.POINTER(native.BOOL)]
    is_in_job.restype = native.BOOL
    duplicate = native.kernel32.DuplicateHandle
    duplicate.argtypes = [native.HANDLE, native.HANDLE, native.HANDLE,
                          ctypes.POINTER(native.HANDLE), native.DWORD,
                          native.BOOL, native.DWORD]
    duplicate.restype = native.BOOL

    def capture_job(*args):
        job = create_job(*args)
        created_jobs.append(job)
        return job

    def check_membership(process, sid):
        present = native.BOOL()
        native.check(is_in_job(process, created_jobs[-1], ctypes.byref(present)),
                     "Inspect creation job membership")
        assert present.value, "Child is not in this run's job at token validation"
        handle = native.HANDLE()
        current = native.kernel32.GetCurrentProcess()
        native.check(duplicate(current, process, current, ctypes.byref(handle),
                               0, False, 2), "Retain process for termination check")
        retained.append(handle)
        return matches(process, sid)

    def refuse_resume():
        raise PermissionError("fixture authority expired after setup")

    monkeypatch.setattr(native.kernel32, "CreateJobObjectW", capture_job)
    monkeypatch.setattr(native, "token_matches", check_membership)
    root = Path(os.environ["SystemRoot"])
    try:
        result = native.run_appcontainer(
            [str(root / "System32/cmd.exe"), "/d", "/c", "echo", "UNEXPECTED"],
            cwd=root, env={"SystemRoot": str(root)}, read_paths=set(),
            write_paths=set(), timeout=10, max_output_bytes=4096,
            before_resume=refuse_resume,
        )
        assert retained, result
        assert "fixture authority expired" in result.get("failure", ""), result
        assert result["runtime"]["job_assigned_at_creation"]
        assert result["stdout"] == "" and not result["cleanup_errors"], result
        assert native.kernel32.WaitForSingleObject(retained[0], 0) == native.WAIT_OBJECT_0
    finally:
        for handle in retained:
            native.kernel32.CloseHandle(handle)


@pytest.mark.skipif(platform.system() != "Windows", reason="WFP requires native Windows")
@pytest.mark.parametrize("family,transport", [(4, "tcp"), (6, "tcp"), (4, "udp"), (6, "udp")])
def test_wfp_blocks_live_loopback_for_both_ip_families(tmp_path, family, transport):
    from nazelo._windows_appcontainer import run_appcontainer
    compiler = shutil.which("gcc") or "C:/msys64/mingw64/bin/gcc.exe"
    source = Path(__file__).resolve().parents[1] / "prototypes/windows_appcontainer/network.c"
    program = tmp_path / "network.exe"
    subprocess.run([compiler, str(source), "-o", str(program), "-lws2_32"], check=True)
    listener = socket.socket(socket.AF_INET6 if family == 6 else socket.AF_INET,
                             socket.SOCK_DGRAM if transport == "udp" else socket.SOCK_STREAM)
    try:
        listener.bind(("::1" if family == 6 else "127.0.0.1", 0))
        if transport == "tcp":
            listener.listen(1)
        listener.settimeout(0.5)
        result = run_appcontainer(
            [str(program), str(family), transport, str(listener.getsockname()[1])],
            cwd=tmp_path, env={}, read_paths={tmp_path}, write_paths=set(),
            timeout=10, max_output_bytes=4096, no_spawn=True,
        )
        assert result["exit_code"] == 0, result
        assert "network-attempted=1" in result["stdout"]
        assert not result["cleanup_errors"] and not result["timed_out"]
        with pytest.raises(TimeoutError):
            listener.recvfrom(1024) if transport == "udp" else listener.accept()
    finally:
        listener.close()


@pytest.mark.skipif(platform.system() != "Windows", reason="Win32 job lifetime semantics")
def test_supervisor_death_kills_its_suspended_native_child(tmp_path):
    import json
    import sys
    import time

    from nazelo import _windows_appcontainer as native

    # This fixture never resumes its trusted cmd.exe child. Stub WFP so this
    # lifetime-only test also runs unelevated; it makes no network assertion
    # and installs no persistent firewall state that a killed host cannot undo.
    state_path = tmp_path / "supervisor-state.json"
    script = tmp_path / "supervisor.py"
    script.write_text(f'''
import ctypes, json, os, sys, time
from pathlib import Path
sys.path.insert(0, {str(Path(native.__file__).resolve().parents[1])!r})
from nazelo import _windows_appcontainer as native, _windows_wfp as wfp
class NoNetworkFixture:
    ids = []
    def __init__(self, sid): pass
    def close(self): return []
wfp.DenyNetwork = NoNetworkFixture
state = {{}}
path = Path({str(state_path)!r})
def publish():
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(state), encoding='utf-8')
    os.replace(temporary, path)
original_profile = native.create_profile
def capture_profile(name):
    value = original_profile(name)
    state['profile'] = name
    publish()
    return value
native.create_profile = capture_profile
original_matches = native.token_matches
native.kernel32.GetProcessId.argtypes = [native.HANDLE]
native.kernel32.GetProcessId.restype = native.DWORD
def capture_child(process, sid):
    state['pid'] = native.kernel32.GetProcessId(process)
    if not original_matches(process, sid):
        return False
    # This barrier precedes the old separate AssignProcessToJobObject call.
    state['suspended'] = True
    publish()
    time.sleep(60)
    raise RuntimeError('fixture was not stopped')
native.token_matches = capture_child
def refuse_resume():
    raise RuntimeError('fixture unexpectedly reached resume')
root = Path(os.environ['SystemRoot'])
result = native.run_appcontainer(
    [str(root / 'System32/cmd.exe'), '/d', '/c', 'exit', '0'],
    cwd=root, env={{'SystemRoot': str(root)}}, read_paths=set(), write_paths=set(),
    timeout=10, max_output_bytes=4096, before_resume=refuse_resume)
raise RuntimeError(str(result))
''', encoding="utf-8")
    process = subprocess.Popen([sys.executable, str(script)], stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE)
    child = None
    state = {}
    native.kernel32.OpenProcess.argtypes = [native.DWORD, native.BOOL, native.DWORD]
    native.kernel32.OpenProcess.restype = native.HANDLE
    try:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline and process.poll() is None:
            if state_path.exists():
                state = json.loads(state_path.read_text(encoding="utf-8"))
                if state.get("suspended"):
                    break
            time.sleep(0.05)
        assert state.get("suspended"), "Supervisor did not reach its suspended-child fixture"
        child = native.kernel32.OpenProcess(0x100001, False, state["pid"])
        native.check(child, "Open suspended fixture process")
        assert native.kernel32.WaitForSingleObject(child, 0) == native.WAIT_TIMEOUT
        process.kill()  # No finally blocks or application cleanup execute here.
        process.wait(timeout=10)
        assert native.kernel32.WaitForSingleObject(child, 5000) == native.WAIT_OBJECT_0
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=10)
        if process.stderr:
            process.stderr.close()
        if child:
            try:
                # If the assertion fails, do not leave a suspended process.
                # This fallback runs after the lifetime assertion, never as
                # part of its oracle.
                if native.kernel32.WaitForSingleObject(child, 0) != native.WAIT_OBJECT_0:
                    native.check(native.kernel32.TerminateProcess(child, 1),
                                 "Terminate leaked fixture process")
                    assert native.kernel32.WaitForSingleObject(child, 5000) == native.WAIT_OBJECT_0
            finally:
                native.kernel32.CloseHandle(child)
        if state_path.exists():
            state = json.loads(state_path.read_text(encoding="utf-8"))
        if state.get("profile"):
            assert native.remove_profile(state["profile"], None) is None


@pytest.mark.skipif(platform.system() not in {"Windows", "Darwin"}, reason="native OS required")
def test_native_cli_argv_and_runtime_diagnostics(tmp_path, monkeypatch):
    import json

    from click.testing import CliRunner

    from nazelo.cli import main

    monkeypatch.setenv("NAZELO_SIGNING_KEY", "01" * 32)
    args = ["run", "--argv", "--workspace", str(tmp_path),
            "-c", "exec", "-c", "fs:read:workspace", "--json"]
    if platform.system() == "Windows":
        args += ["--memory-max", "128M", "--cpu", "0.5"]
        command = [str(Path(os.environ["SystemRoot"]) / "System32/cmd.exe"),
                   "/d", "/c", "exit", "0"]
    else:
        command = ["/usr/bin/true"]
    result = CliRunner().invoke(main, [*args, "--", *command])
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["reason"] is None and not payload["truncated"]
    assert payload["runtime_config"]["network"] == "deny_all"
    assert payload["evidence"]["sealed"] is False
    if platform.system() == "Windows":
        assert payload["runtime_config"]["memory_max_bytes"] == 128 * 1024**2
        assert payload["runtime_config"]["job_assigned_at_creation"]


@pytest.mark.skipif(platform.system() not in {"Windows", "Darwin"}, reason="native OS required")
def test_native_library_filesystem_network_and_cleanup(tmp_path):
    repo = Path(__file__).resolve().parents[1]
    inputs, output = tmp_path / "input", tmp_path / "output"
    inputs.mkdir()
    output.mkdir()
    host = platform.system()
    if host == "Windows":
        compiler = shutil.which("gcc") or str(Path("C:/msys64/mingw64/bin/gcc.exe"))
        fixture = repo / "prototypes/windows_appcontainer"
        worker, library = inputs / "worker.exe", inputs / "payload.dll"
        subprocess.run([compiler, "-municode", str(fixture / "worker.c"), "-o", str(worker),
                        "-lws2_32", "-ladvapi32"], check=True)
        subprocess.run([compiler, "-shared", str(fixture / "payload.c"), "-o", str(library)],
                       check=True)
    else:
        fixture = repo / "prototypes/macos_seatbelt"
        worker, library = inputs / "worker", inputs / "payload.dylib"
        subprocess.run(["clang", str(fixture / "worker.c"), "-o", str(worker)], check=True)
        subprocess.run(["clang", "-dynamiclib", str(fixture / "payload.c"), "-o", str(library)],
                       check=True)
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(0.2)
    port = str(listener.getsockname()[1])
    denied = inputs / "unauthorized.txt"
    target = output / "payload-output.txt"
    command = ([str(worker), "--dll", str(library), "--output", str(target),
                "--denied", str(denied), "--port", port] if host == "Windows" else
               [str(worker), str(output), str(denied), str(library), port])
    events = []

    class Recorder:
        def record_sandbox_event(self, event, details):
            events.append((event, details))
            return True

    try:
        backend = TrustLevel1Backend(workspace_path=inputs, profile=profile(output),
                                     evidence_recorder=Recorder())
        assert backend.probe().ok, backend.probe().reason
        result = backend.execute(ExecutionRequest(command, timeout=60, max_output_bytes=65536))
        assert result.exit_code == 0, (result.stderr, result.stdout)
        assert result.verification_status == VerificationStatus.PASSED
        assert not result.reason and not result.truncated and not result.evidence_failures
        assert not denied.exists()
        assert (target if host == "Windows" else output / "result.txt").is_file()
        with pytest.raises(TimeoutError):
            listener.accept()
        assert [event for event, _ in events] == [
            "sandbox.create", "sandbox.exec", "sandbox.destroy"]
        if host == "Windows":
            sid = result.runtime_config["appcontainer_sid"]
            for path in (inputs, output, target, worker, library):
                acl = subprocess.run(["icacls", str(path)], capture_output=True, check=True)
                assert sid.encode("ascii") not in acl.stdout, acl.stdout
    finally:
        listener.close()


@pytest.mark.skipif(platform.system() not in ("Darwin", "Windows"),
                    reason="the host-native lane of the external-job contract")
def test_native_external_job_inherits_nothing_and_gets_what_it_declares(tmp_path, monkeypatch):
    """A host-native job's environment is its base (every name of the
    execution floor given a value) and what it declares: a variable of the
    host's own never reaches it."""
    from nazelo import external_job as ej

    monkeypatch.setenv("NAZELO_TEST_HOST_SECRET", "s3cret")
    monkeypatch.setenv("LANG", "host-locale")
    if platform.system() == "Windows":
        argv = (str(Path(os.environ["SystemRoot"]) / "System32" / "cmd.exe"), "/d", "/c", "set")
        # Set by the AppContainer launcher itself, not taken from the host's
        # environment: the system root and the container's own temp dirs.
        # COMSPEC and PATHEXT cmd.exe sets for itself when they are missing:
        # the host's own values, made unmistakable here, must not show.
        forced = {"SYSTEMROOT", "WINDIR", "LOCALAPPDATA", "TEMP", "TMP", "PROMPT",
                  "COMSPEC", "PATHEXT"}
        monkeypatch.setenv("COMSPEC", r"C:\host\sentinel.exe")
        monkeypatch.setenv("PATHEXT", ".HOSTSENTINEL")
    else:
        argv, forced = ("/usr/bin/env",), set()
    outcome = ej.run(ej.ExternalJob(
        lane="host-native", argv=argv, inputs=(), output_dir=tmp_path / "o",
        quotas=ej.JobQuotas(wall_seconds=60), env=(("MOKILI_TOLERANCE", "4ulp"),)))
    assert outcome.valid, (outcome.status, outcome.stderr)
    seen = dict(line.split("=", 1) for line in outcome.stdout.splitlines()
                if "=" in line and not line.startswith("="))
    expected = {**ej.native_job_env(tmp_path / "o"), "MOKILI_TOLERANCE": "4ulp"}
    upper = {k.upper(): v for k, v in seen.items()}
    assert "NAZELO_TEST_HOST_SECRET" not in upper
    assert "sentinel" not in upper.get("COMSPEC", "").lower()
    assert "HOSTSENTINEL" not in upper.get("PATHEXT", "")
    assert upper["MOKILI_TOLERANCE"] == "4ulp" and upper["LANG"] == "C"
    extra = set(upper) - {k.upper() for k in expected} - forced
    assert not extra, f"variables the job did not declare: {sorted(extra)}"
