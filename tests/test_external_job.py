"""External-function job contract: refusals before running, outcome mapping,
and (where TL2 runs) real isolated compiles and ceilings."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
from dataclasses import replace
from pathlib import Path

import pytest

import nazelo.backends as _backends
from nazelo import external_job as ej
from nazelo.external_job import (
    ExternalJob,
    JobQuotas,
    JobRefusal,
    JobRefused,
    JobStatus,
    PinnedInput,
)
from nazelo.protocols import ExecutionResult, RunRefusal

# The real cgroup functions, captured before conftest's autouse stand-ins
# replace them: the TL2 tests are about the ceilings themselves, so they run
# only where the real ones hold (root, or a delegated NAZELO_CGROUP_ROOT).
_REAL_CGROUP = {name: getattr(_backends, name)
                for name in ("setup_limited_cgroup", "kill_cgroup", "_cgroup_trial")}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def src(tmp_path):
    p = tmp_path / "f.c"
    p.write_bytes(b"double f(double x){return 2*x;}\n")
    return p


def job(src, out, **changes):
    base = ExternalJob(
        lane="linux",
        argv=("/usr/bin/gcc", "-c", "{in:src}", "-o", "{out}/f.o"),
        inputs=(PinnedInput("src", src, sha(src.read_bytes())),),
        output_dir=out, quotas=JobQuotas(wall_seconds=30), phase="compile")
    return replace(base, **changes)


def refused(code, fn, *a, **kw):
    with pytest.raises(JobRefused) as info:
        fn(*a, **kw)
    assert info.value.code is code, info.value
    return info.value


def needs_linux_runner():
    if platform.system() != "Linux" or ej._landlock_abi() < 1 \
            or not os.access("/usr/bin/python3", os.X_OK):
        pytest.skip("the linux lane needs Linux, Landlock and /usr/bin/python3")


class FakeBackend:
    """Stands in for TL2 and for the in-sandbox runner: *files* are what the
    runner copies out, *report* overrides fields of the report it writes."""

    backend_name = "fake"

    def __init__(self, result=None, files=None, report=None, write_report=True, events=None):
        self.result, self.files, self.request = result, files or {}, None
        self.report, self.write_report, self.events = report or {}, write_report, events

    def execute(self, request):
        self.request = request
        cfg = json.loads(request.command[4])
        out = Path(cfg["host_out"])
        for rel, data in self.files.items():
            if isinstance(data, bytes):
                (out / rel).write_bytes(data)
            else:
                (out / rel).symlink_to(data)
        if self.write_report:
            report = {"exit": 0, "signal": None, "setup_error": None, "rejected": [],
                      "survivors_killed": True, "scratch_used": 4096,
                      "scratch_size": 1 << 30, "landlock_abi": 7, **self.report}
            (out / cfg["report_name"]).write_text(json.dumps(report), encoding="utf-8")
        result = self.result or ExecutionResult(
            command="x", exit_code=0, stdout="", stderr="", backend_name="fake")
        if self.events is not None:
            result.runtime_config = {"limits": {}, "limit_events": self.events}
        return result


def run_fake(j, backend):
    needs_linux_runner()
    return ej.run(j, backend_factory=lambda plan, rec: backend, system="Linux")


# -- refusals: nothing runs -------------------------------------------------------

def test_linux_lane_is_refused_off_linux(src, tmp_path):
    for system in ("Windows", "Darwin"):
        refused(JobRefusal.LANE_UNAVAILABLE, ej.plan, job(src, tmp_path / "o"), system=system)


def test_argv_must_be_a_list_with_an_absolute_or_pinned_program(src, tmp_path):
    out = tmp_path / "o"
    for argv in ("gcc -c x", ("gcc", "-c"), ("/usr/bin/gcc", "{in:nope}"),
                 ("/usr/bin/gcc", "a\0b")):
        refused(JobRefusal.ARGV_INVALID, ej.plan, job(src, out, argv=argv), system="Linux")


def test_digest_mismatch_is_refused_on_the_staged_copy(src, tmp_path):
    needs_linux_runner()
    j = job(src, tmp_path / "o", inputs=(PinnedInput("src", src, "0" * 64),))
    refused(JobRefusal.INPUT_DIGEST_MISMATCH, ej.plan, j, system="Linux")


def test_symlinked_inputs_are_refused(src, tmp_path):
    link = tmp_path / "link.c"
    link.symlink_to(src)
    j = job(src, tmp_path / "o", inputs=(PinnedInput("src", link, sha(src.read_bytes())),))
    refused(JobRefusal.INPUT_INVALID, ej.plan, j, system="Linux")
    tree = tmp_path / "lib"
    tree.mkdir()
    (tree / "l.c").symlink_to(src)
    refused(JobRefusal.INPUT_INVALID, ej.tree_digest, tree)


def test_output_dir_must_be_fresh(src, tmp_path):
    needs_linux_runner()
    out = tmp_path / "o"
    out.mkdir()
    (out / "stale.o").write_bytes(b"x")
    refused(JobRefusal.OUTPUT_DIR_NOT_EMPTY, ej.plan, job(src, out), system="Linux")


def test_quotas_are_validated_and_unenforceable_ones_refused(src, tmp_path):
    out = tmp_path / "o"
    refused(JobRefusal.QUOTA_INVALID, ej.plan,
            job(src, out, quotas=JobQuotas(wall_seconds=0)), system="Linux")
    refused(JobRefusal.QUOTA_INVALID, ej.plan,
            job(src, out, quotas=JobQuotas(wall_seconds=5, memory_bytes=True)), system="Linux")
    native = dict(lane="host-native")
    mac = job(src, out, quotas=JobQuotas(wall_seconds=5, memory_bytes=1 << 28), **native)
    refused(JobRefusal.QUOTA_UNENFORCEABLE, ej.plan, mac, system="Darwin")
    win = job(src, out, quotas=JobQuotas(wall_seconds=5, max_file_bytes=1 << 20), **native)
    refused(JobRefusal.QUOTA_UNENFORCEABLE, ej.plan, win, system="Windows")
    win = job(src, out, quotas=JobQuotas(wall_seconds=5, max_processes=4), **native)
    refused(JobRefusal.QUOTA_UNENFORCEABLE, ej.plan, win, system="Windows")
    small_pids = job(src, out, quotas=JobQuotas(wall_seconds=5, max_processes=2))
    refused(JobRefusal.QUOTA_UNENFORCEABLE, ej.plan, small_pids, system="Linux")


def test_scratch_grant_is_refused_by_backends_that_do_not_mount_it(tmp_path):
    from nazelo.backends import TrustLevel1Backend
    from nazelo.tokens import SandboxProfile, TrustLevel
    prof = SandboxProfile(trust_level=TrustLevel.LOCAL, owner="t", ttl_seconds=60,
                          capabilities=frozenset({"exec", "fs:read:workspace",
                                                  "fs:scratch:1048576"}))
    with pytest.raises(PermissionError, match="TL2 and TL3 only"):
        TrustLevel1Backend(workspace_path=tmp_path, profile=prof)
    with pytest.raises(PermissionError, match="malformed"):
        _backends.scratch_bytes({"fs:scratch:-1"})


# -- planning ---------------------------------------------------------------------

def test_plan_substitutes_staged_paths_and_reports_enforcement(src, tmp_path):
    needs_linux_runner()
    lib = tmp_path / "lib"
    (lib / "sub").mkdir(parents=True)
    (lib / "sub" / "h.h").write_bytes(b"#define K 2\n")
    j = job(src, tmp_path / "o",
            argv=("/usr/bin/gcc", "-I{in:lib}/sub", "-c", "{in:src}", "-o", "{out}/f.o"),
            inputs=(PinnedInput("src", src, sha(src.read_bytes())),
                    PinnedInput("lib", lib, ej.tree_digest(lib))),
            quotas=JobQuotas(wall_seconds=5, disk_bytes=1 << 20))
    p = ej.plan(j, system="Linux")
    try:
        assert p.argv[1] == f"-I{p.stage}/lib/sub"
        assert p.argv[3] == f"{p.stage}/src/f.c"
        assert p.argv[5] == f"{ej.SCRATCH}/out/f.o"
        assert Path(p.argv[3]).read_bytes() == src.read_bytes()
        assert p.enforcement == {"wall_seconds": "enforced", "disk_bytes": "enforced"}
        assert p.runner.read_bytes() == Path(ej.__file__).with_name("_job_runner.py").read_bytes()
        with pytest.raises(PermissionError):
            Path(p.argv[3]).write_bytes(b"tamper")
        assert "fs:scratch:1048576" in ej._profile_for(p).capabilities
    finally:
        ej.cleanup_stage(p.stage)
    assert not p.stage.exists()


def test_native_lanes_keep_the_output_dir_and_refuse_a_disk_ceiling(src, tmp_path):
    for system in ("Windows", "Darwin"):
        refused(JobRefusal.QUOTA_UNENFORCEABLE, ej.plan,
                job(src, tmp_path / f"o-{system}", lane="host-native",
                    quotas=JobQuotas(wall_seconds=5, disk_bytes=1 << 20)), system=system)
    p = ej.plan(job(src, tmp_path / "o", lane="host-native"), system="Windows")
    try:
        assert p.argv[4] == f"{p.output_dir}/f.o" and p.runner is None
        assert "disk_bytes" not in p.enforcement
    finally:
        ej.cleanup_stage(p.stage)


@pytest.mark.parametrize("env", [
    (("1BAD", "x"),),
    (("NAZELO_SIGNING_KEY", "x"),),
    (("A", "x"), ("A", "y")),
    (("A", "x\0y"),),
    (("A",),),
    tuple((f"V{i}", "x") for i in range(ej.MAX_JOB_ENV + 1)),
])
def test_a_malformed_env_declaration_is_refused(src, tmp_path, env):
    refused(JobRefusal.ENV_INVALID, ej.plan, job(src, tmp_path / "o", env=env), system="Windows")


def test_every_lane_gives_the_whole_floor_a_value_and_adds_only_what_is_declared(
        src, tmp_path, monkeypatch):
    from nazelo.backends import _ENV_EXECUTION_FLOOR

    declared = {"SOLVER_TOLERANCE": "4ulp", "PATH": "/opt/solver/bin:/usr/bin:/bin"}
    p = ej.plan(job(src, tmp_path / "o", lane="host-native", env=declared), system="Windows")
    try:
        env = ej._request(p).env
        assert set(_ENV_EXECUTION_FLOOR) <= set(env)
        assert env["SOLVER_TOLERANCE"] == "4ulp" and env["PATH"] == declared["PATH"]
        assert env["HOME"] == env["TMPDIR"] == str(p.output_dir)
        caps = ej._profile_for(p).capabilities
        assert {"env:allow:SOLVER_TOLERANCE", "env:allow:PATH", "proc:governed"} <= caps
    finally:
        ej.cleanup_stage(p.stage)
    # What the backends then build from it (build_sandbox_env, governed): the
    # request's values, and nothing of this process's environment.
    from nazelo.backends import build_sandbox_env, parse_env_allow
    from nazelo.protocols import ExecutionRequest

    monkeypatch.setenv("HOST_SECRET", "s3cret")
    monkeypatch.setenv("LANG", "fr_FR.UTF-8")
    p = ej.plan(job(src, tmp_path / "o2", lane="host-native", env=declared), system="Windows")
    try:
        req = ej._request(p)
        seen = build_sandbox_env(ExecutionRequest(command=["x"], env=req.env),
                                 env_allow=parse_env_allow(ej._profile_for(p).capabilities))
        assert seen == req.env and "HOST_SECRET" not in seen and seen["LANG"] == "C"
    finally:
        ej.cleanup_stage(p.stage)


def test_tree_digest_is_order_and_location_independent(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    for root, order in ((a, ("x", "y")), (b, ("y", "x"))):
        for name in order:
            (root / "d").mkdir(parents=True, exist_ok=True)
            (root / "d" / name).write_bytes(name.encode())
    assert ej.tree_digest(a) == ej.tree_digest(b)
    (b / "d" / "x").write_bytes(b"changed")
    assert ej.tree_digest(a) != ej.tree_digest(b)


# -- outcome mapping --------------------------------------------------------------

def test_ok_run_goes_through_the_runner_with_a_fixed_request(src, tmp_path):
    backend = FakeBackend(files={"f.o": b"obj"})
    o = run_fake(job(src, tmp_path / "o", quotas=JobQuotas(wall_seconds=30, max_file_bytes=4096)),
                 backend)
    assert o.status is JobStatus.OK and o.valid, o.stderr
    assert o.outputs == {"f.o": {"sha256": sha(b"obj"), "bytes": 3}}
    assert not (tmp_path / "o" / ej._REPORT).exists() and o.runner_report["exit"] == 0
    req = backend.request
    assert req.command[:3] == ["/usr/bin/python3", "-I", "-S"] and req.command[5] == "--"
    assert req.command[6:] == list(o.argv) and o.argv[0] == "/usr/bin/gcc"
    assert json.loads(req.command[4])["max_file_bytes"] == 4096
    assert req.env == ej.JOB_ENV and req.timeout == 30 and not req.unsafe_shell


@pytest.mark.parametrize("report,events,result,status,sig", [
    ({"exit": 1}, None, None, JobStatus.WORKLOAD_FAILED, None),
    ({"exit": 1}, {"oom_kill": 1, "pids_max": 0}, None, JobStatus.MEMORY_EXCEEDED, None),
    ({"exit": 1}, {"oom_kill": 0, "pids_max": 3}, None, JobStatus.PROCESS_LIMIT_EXCEEDED, None),
    ({"exit": None, "signal": 9}, None, None, JobStatus.WORKLOAD_KILLED, 9),
    ({"exit": None, "signal": 25}, None, None, JobStatus.FILE_SIZE_EXCEEDED, 25),
    ({"exit": 1, "scratch_used": 1 << 20, "scratch_size": 1 << 20}, None, None,
     JobStatus.DISK_QUOTA_EXCEEDED, None),
    ({"exit": 0, "scratch_used": 1 << 20, "scratch_size": 1 << 20}, None, None,
     JobStatus.DISK_QUOTA_EXCEEDED, None),
    ({"setup_error": "Landlock is not available"}, None, None, JobStatus.SANDBOX_ERROR, None),
    ({"survivors_killed": False}, None, None, JobStatus.SANDBOX_ERROR, None),
    ({"rejected": ["fifo"]}, None, None, JobStatus.OUTPUT_INVALID, None),
    ({}, None, (-1, RunRefusal.TIMEOUT, False), JobStatus.WALL_TIME_EXCEEDED, None),
    ({}, None, (-1, RunRefusal.TEARDOWN_DEGRADED, False), JobStatus.SANDBOX_ERROR, None),
    ({}, None, (0, None, True), JobStatus.OUTPUT_CAPTURE_EXCEEDED, None),
])
def test_endings_map_to_named_statuses(src, tmp_path, report, events, result, status, sig):
    res = None
    if result:
        code, reason, truncated = result
        res = ExecutionResult(command="x", exit_code=code, stdout="", stderr="",
                              backend_name="fake", reason=reason, truncated=truncated)
    o = run_fake(job(src, tmp_path / "o"), FakeBackend(res, report=report, events=events))
    assert o.status is status and not o.valid, (o.status, o.stderr)
    assert o.signal == sig


def test_a_missing_or_forged_report_is_not_success(src, tmp_path):
    o = run_fake(job(src, tmp_path / "o1"), FakeBackend(write_report=False))
    assert o.status is JobStatus.SANDBOX_ERROR and "no report" in o.stderr
    o = run_fake(job(src, tmp_path / "o2"), FakeBackend(files={"escape": "/etc/passwd"}))
    assert o.status is JobStatus.OUTPUT_INVALID and "escape" in o.stderr


def test_codes_are_published():
    text = (Path(__file__).resolve().parents[1] / "docs" / "REFERENCE.md").read_text("utf-8")
    section = text.split("#### External-function job codes", 1)[1]
    for code in list(JobRefusal) + list(JobStatus):
        assert f"`{code.value}`" in section, code




def test_tl3_isolation_is_linux_only_and_promises_no_process_ceiling(src, tmp_path):
    out = tmp_path / "o"
    for system in ("Windows", "Darwin"):
        refused(JobRefusal.LANE_UNAVAILABLE, ej.plan, job(src, out, isolation="tl3"),
                system=system)
    refused(JobRefusal.LANE_UNAVAILABLE, ej.plan, job(src, out, isolation="tl9"), system="Linux")
    refused(JobRefusal.QUOTA_UNENFORCEABLE, ej.plan,
            job(src, out, isolation="tl3", quotas=JobQuotas(wall_seconds=5, max_processes=4096)),
            system="Linux")


def test_tl3_profile_always_asks_for_a_cgroup(src, tmp_path):
    needs_linux_runner()
    p = ej.plan(job(src, tmp_path / "o", isolation="tl3"), system="Linux")
    try:
        prof = ej._profile_for(p)
        assert prof.memory_max_bytes == ej.TL3_DEFAULT_MEMORY_BYTES
        assert prof.cpu_millicores == ej.TL3_DEFAULT_CPU_MILLICORES
        assert f"fs:scratch:{ej.DEFAULT_SCRATCH_BYTES}" in prof.capabilities
        assert int(prof.trust_level) == 3
    finally:
        ej.cleanup_stage(p.stage)


def test_tl3_scratch_spec_closes_tmp_and_dev_to_the_job(tmp_path):
    mounts = _backends._with_runsc_scratch(
        [{"destination": "/tmp", "type": "tmpfs", "source": "tmpfs"},
         {"destination": "/dev", "type": "tmpfs", "source": "tmpfs"},
         {"destination": "/proc", "type": "proc", "source": "proc"}], str(tmp_path), 4096)
    by_dest = {m["destination"]: m for m in mounts}
    assert by_dest["/tmp"]["options"] == by_dest["/dev"]["options"] == ["mode=0755"]
    assert by_dest[_backends.SCRATCH_MOUNT]["options"] == ["size=4096", "mode=1777"]
    assert (tmp_path / _backends.SCRATCH_MOUNT.lstrip("/")).is_dir()


def test_runsc_runs_in_the_hosts_environment_not_the_jobs(monkeypatch):
    monkeypatch.setenv("NAZELO_SIGNING_KEY", "00" * 32)
    monkeypatch.setenv("TMPDIR", "/var/tmp")
    env = _backends._runsc_host_env()
    assert env["TMPDIR"] == "/var/tmp" and "NAZELO_SIGNING_KEY" not in env

# -- real isolation ---------------------------------------------------------------

@pytest.fixture(params=["tl2", "tl3"])
def real(request, tmp_path_factory, monkeypatch):
    """The isolation each real test runs under, with real ceilings — or a skip,
    a failure instead where ``NAZELO_REQUIRE_TL2`` / ``NAZELO_REQUIRE_TL3`` is
    set (the CI job that exists to run these), so that job can never go green
    on tests that did not run."""
    isolation = request.param
    if os.environ.get(f"NAZELO_REQUIRE_{isolation.upper()}"):
        monkeypatch.setattr(pytest, "skip", pytest.fail)
    if platform.system() != "Linux" or not shutil.which("gcc"):
        pytest.skip("Linux with gcc needed")
    needs_linux_runner()
    for name, fn in _REAL_CGROUP.items():
        monkeypatch.setattr(_backends, name, fn)
    from nazelo.tokens import SandboxProfile, TrustLevel
    if isolation == "tl2":
        cls, tl, extra = _backends.TrustLevel2Backend, TrustLevel.CONTAINED, {}
    else:
        if not shutil.which("runsc"):
            pytest.skip("TL3 needs runsc")
        # A ceiling, so the probe measures the cgroup TL3 jobs always get.
        cls, tl, extra = (_backends.GVisorExecutionBackend, TrustLevel.ISOLATED,
                          {"memory_max_bytes": 256 << 20})
    prof = SandboxProfile(trust_level=tl, owner="probe", ttl_seconds=60,
                          capabilities=frozenset({"exec", "fs:read:workspace"}), **extra)
    probe = cls(workspace_path=tmp_path_factory.mktemp("probe-ws"), profile=prof).probe()
    if not probe.ok:
        pytest.skip(f"{isolation.upper()} unavailable: {probe.reason}")
    return isolation


def _c_program(tmp_path, isolation, name, body):
    """Compile *body* (C) in a job and return (path, digest) of the binary."""
    srcf = tmp_path / f"{name}.c"
    srcf.write_bytes(b"#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n"
                     b"#include <unistd.h>\n#include <fcntl.h>\n" + body)
    built = ej.run(job(srcf, tmp_path / f"build-{name}", isolation=isolation,
                       argv=("/usr/bin/gcc", "{in:src}", "-o", "{out}/prog"),
                       inputs=(PinnedInput("src", srcf, sha(srcf.read_bytes())),),
                       quotas=JobQuotas(wall_seconds=60)))
    assert built.valid, (built.status, built.stderr)
    exe = tmp_path / f"build-{name}" / "prog"
    return exe, built.outputs["prog"]["sha256"]


def _run_program(tmp_path, isolation, exe, digest_, out, quotas, *args):
    return ej.run(job(exe, tmp_path / out, isolation=isolation, argv=("{in:exe}", *args),
                      inputs=(PinnedInput("exe", exe, digest_),), quotas=quotas,
                      phase="simulate"))


def test_real_compiles_a_pinned_source_into_the_single_output(real, src, tmp_path):
    o = ej.run(job(src, tmp_path / "o", isolation=real, quotas=JobQuotas(
        wall_seconds=60, cpu_millicores=1000, memory_bytes=512 << 20,
        max_file_bytes=16 << 20, disk_bytes=64 << 20)))
    assert o.status is JobStatus.OK, (o.status, o.exit_code, o.stderr)
    assert list(o.outputs) == ["f.o"] and o.backend == f"sandbox_{real}"
    assert o.runtime_config["limits"]["memory_bytes"] == 512 << 20
    assert o.runtime_config["limit_events"] == {"oom_kill": 0, "pids_max": 0}
    assert o.runner_report["confinement"] == {"tl2": "landlock", "tl3": "privsep"}[real]


def test_real_tl3_job_runs_as_nobody_without_capabilities(real, src, tmp_path):
    if real != "tl3":
        return  # TL2 runs the job as the caller, confined by Landlock
    o = ej.run(job(src, tmp_path / "o", isolation=real,
                   argv=("/bin/grep", "-E", "^(Uid|Gid|CapEff|CapPrm):", "/proc/self/status")))
    assert o.valid, o.stderr
    fields = dict(line.split(":", 1) for line in o.stdout.splitlines())
    assert fields["Uid"].split()[0] == fields["Gid"].split()[0] == "65534"
    assert int(fields["CapEff"], 16) == int(fields["CapPrm"], 16) == 0


def test_real_job_sees_only_the_fixed_environment(real, src, tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", "/mnt/c/evil:" + os.environ["PATH"])
    monkeypatch.setenv("PYTHONPATH", "/host/site")
    monkeypatch.setenv("USER", "host-user")
    o = ej.run(job(src, tmp_path / "o", isolation=real, argv=("/usr/bin/env",)))
    assert o.valid, o.stderr
    seen = dict(line.split("=", 1) for line in o.stdout.splitlines() if "=" in line)
    # bwrap's --chdir sets PWD to the request's cwd (the staged inputs).
    seen.pop("PWD", None)
    assert seen == ej.JOB_ENV


def test_real_job_gets_exactly_what_it_declares(real, src, tmp_path, monkeypatch):
    monkeypatch.setenv("HOST_SECRET", "s3cret")
    declared = (("SOLVER_TOLERANCE", "4ulp"), ("OMP_NUM_THREADS", "1"))
    o = ej.run(job(src, tmp_path / "o", isolation=real, argv=("/usr/bin/env",), env=declared))
    assert o.valid, o.stderr
    seen = dict(line.split("=", 1) for line in o.stdout.splitlines() if "=" in line)
    seen.pop("PWD", None)
    assert seen == {**ej.JOB_ENV, **dict(declared)}


def test_real_stops_a_file_over_max_file_bytes(real, src, tmp_path):
    o = ej.run(job(src, tmp_path / "o", isolation=real,
                   argv=("/bin/dd", "if=/dev/zero", "of={out}/big", "bs=1024", "count=64"),
                   quotas=JobQuotas(wall_seconds=30, max_file_bytes=4096)))
    assert o.status is JobStatus.FILE_SIZE_EXCEEDED, (o.status, o.exit_code, o.stderr)


def test_real_disk_ceiling_stops_writing_at_the_ceiling(real, src, tmp_path):
    o = ej.run(job(src, tmp_path / "o", isolation=real,
                   argv=("/bin/dd", "if=/dev/zero", "of={out}/big", "bs=1M", "count=200"),
                   quotas=JobQuotas(wall_seconds=60, disk_bytes=8 << 20,
                                    memory_bytes=256 << 20)))
    assert o.status is JobStatus.DISK_QUOTA_EXCEEDED, (o.status, o.exit_code, o.stderr)
    assert o.runner_report["scratch_used"] <= 8 << 20
    assert sum(f["bytes"] for f in o.outputs.values()) <= 8 << 20


@pytest.mark.parametrize("where", ["host-output", "tmp"])
def test_real_job_writes_nowhere_but_the_scratch(real, tmp_path, where):
    exe, d = _c_program(tmp_path, real, "direct", (
        b"int main(int c,char**v){int fd=open(v[1],O_WRONLY|O_CREAT,0644);"
        b"if(fd>=0){write(fd,\"x\",1);return 0;}perror(\"open\");return 7;}"))
    target = str(tmp_path / "o" / "smuggled") if where == "host-output" else "/tmp/smuggled"
    o = _run_program(tmp_path, real, exe, d, "o", JobQuotas(wall_seconds=30), target)
    assert o.status is JobStatus.WORKLOAD_FAILED and o.exit_code == 7, (o.status, o.stderr)
    assert "smuggled" not in o.outputs


def test_real_subprocess_oom_is_memory_exceeded(real, tmp_path):
    exe, d = _c_program(tmp_path, real, "forkhog", (
        b"#include <sys/wait.h>\n"
        b"int main(void){pid_t p=fork();if(p==0){for(;;){char*m=malloc(1<<20);"
        b"if(!m)return 3;memset(m,1,1<<20);}}int s;waitpid(p,&s,0);return 1;}"))
    # gVisor's sentry lives inside the same ceiling, so TL3 gets more room.
    memory = {"tl2": 64 << 20, "tl3": 256 << 20}[real]
    o = _run_program(tmp_path, real, exe, d, "o", JobQuotas(wall_seconds=90, memory_bytes=memory))
    assert o.status is JobStatus.MEMORY_EXCEEDED, (o.status, o.exit_code, o.stderr)
    assert o.runtime_config["limit_events"]["oom_kill"] >= 1


def test_real_processes_left_running_are_killed_before_the_copy(real, tmp_path):
    exe, d = _c_program(tmp_path, real, "daemon", (
        b"int main(void){if(fork()==0){setsid();for(int i=0;;i++){"
        b"int fd=open(\"late\",O_WRONLY|O_CREAT|O_APPEND,0644);write(fd,\"x\",1);close(fd);"
        b"usleep(1000);}}FILE*f=fopen(\"result\",\"w\");fputs(\"ok\",f);fclose(f);return 0;}"))
    o = _run_program(tmp_path, real, exe, d, "o", JobQuotas(wall_seconds=30))
    assert o.status is JobStatus.OK, (o.status, o.stderr)
    assert o.runner_report["survivors_killed"] is True
    assert "result" in o.outputs
