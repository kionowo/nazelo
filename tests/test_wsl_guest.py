"""The external-job contract's linux lane on Windows: the WSL2 guest protocol.

The host side and the guest side meet only through a tar on stdin and a tar
on stdout, so the whole protocol runs on Linux too: the "guest" is then this
interpreter running nazelo.external_job_guest. The real WSL2 guest is run by
.github/workflows/windows-wsl2-guest.yml on a Windows runner.
"""
from __future__ import annotations

import hashlib
import io
import json
import platform
import shutil
import sys
import tarfile

import pytest

from nazelo import external_job as ej
from nazelo import external_job_guest as guest
from nazelo import guest_protocol, wsl_guest
from nazelo.external_job import ExternalJob, JobQuotas, JobRefusal, JobRefused, PinnedInput


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tar_of(entries) -> bytes:
    """A tar from ``(name, bytes | None | ('sym', target))`` entries."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name, body in entries:
            info = tarfile.TarInfo(name)
            if body is None:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            elif isinstance(body, tuple):
                info.type, info.linkname = tarfile.SYMTYPE, body[1]
                tar.addfile(info)
            else:
                info.size = len(body)
                tar.addfile(info, io.BytesIO(body))
    return buf.getvalue()


@pytest.fixture
def src(tmp_path):
    p = tmp_path / "f.c"
    p.write_bytes(b"double f(double x){return 2*x;}\n")
    return p


def job(src, out, **changes):
    base = ExternalJob(lane="linux", argv=("/usr/bin/gcc", "-c", "{in:src}", "-o", "{out}/f.o"),
                       inputs=(PinnedInput("src", src, sha(src.read_bytes())),),
                       output_dir=out, quotas=JobQuotas(wall_seconds=60))
    from dataclasses import replace
    return replace(base, **changes)


# -- lanes ------------------------------------------------------------------------

def test_windows_linux_lane_is_the_wsl2_guest(src, tmp_path, monkeypatch):
    lane = ej.resolve_lane("linux", "Windows")
    assert lane.guest and lane.backend == "wsl2_tl2" and not lane.runner
    assert "max_processes" not in ej.resolve_lane("linux", "Windows", "tl3").quotas
    monkeypatch.setattr(wsl_guest, "unavailable_reason", lambda distro=None: "no WSL here")
    with pytest.raises(JobRefused) as info:
        ej.plan(job(src, tmp_path / "o"), system="Windows")
    assert info.value.code is JobRefusal.LANE_UNAVAILABLE and "no WSL here" in info.value.message


def test_guest_command_runs_the_guest_module_as_root_in_the_named_distro():
    cmd = wsl_guest.guest_command("d1")
    assert cmd[1:6] == ["-d", "d1", "-u", "root", "--exec"]
    assert cmd[-2:] == ["-m", "nazelo.external_job_guest"]


# -- the guest's own isolation check ---------------------------------------------

def test_guest_refuses_host_file_systems_and_interop(tmp_path):
    clean = "none / ext4 rw 0 0\nproc /proc proc rw 0 0\n"
    assert guest.check(clean, tmp_path)["problems"] == []
    shared = clean + "C:\\134 /mnt/c 9p rw 0 0\ndrivers /usr/lib/wsl/drivers 9p ro 0 0\n"
    problems = guest.check(shared, tmp_path)["problems"]
    assert len(problems) == 2 and "/mnt/c" in problems[0]
    (tmp_path / "WSLInterop").write_text("enabled", encoding="ascii")
    assert any("interop" in p for p in guest.check(clean, tmp_path)["problems"])


# -- what crosses the boundary -----------------------------------------------------

@pytest.mark.parametrize("entries", [
    [("../escape", b"x")],
    [("/etc/passwd", b"x")],
    [("C:/Windows/x", b"x")],
    [("inputs\\..\\..\\x", b"x")],
    [("inputs/src/link", ("sym", "/etc/passwd"))],
])
def test_guest_extracts_only_relative_files_and_dirs(tmp_path, entries):
    with pytest.raises(ValueError):
        guest._safe_extract(io.BytesIO(tar_of(entries)), tmp_path, 1 << 20)


def test_guest_extraction_is_size_bounded(tmp_path):
    with pytest.raises(ValueError, match="larger"):
        guest._safe_extract(io.BytesIO(tar_of([("a", b"x" * 100)])), tmp_path, 10)


def _reply(outputs, files):
    return tar_of([("outcome.json", json.dumps({"outputs": outputs}).encode()), *files])


def test_host_writes_only_what_matches_the_guests_manifest(tmp_path):
    good = {"f.o": {"sha256": sha(b"obj"), "bytes": 3}}
    outcome, written = guest_protocol.read_reply(_reply(good, [("out/f.o", b"obj")]),
                                             tmp_path, 1 << 20)
    assert written == good and (tmp_path / "f.o").read_bytes() == b"obj"


@pytest.mark.parametrize("outputs,files,why", [
    ({"f.o": {"sha256": sha(b"obj")}}, [("out/f.o", b"tampered")], "manifest"),
    ({}, [("out/extra", b"x")], "manifest"),
    ({"f.o": {"sha256": sha(b"obj")}}, [], "differ"),
    ({}, [("out/../../escape", b"x")], "unsafe"),
    ({}, [("out//etc/x", b"x")], "unsafe"),
    ({}, [("out/C:/x", b"x")], "unsafe"),
    ({}, [("out/..\\..\\x", b"x")], "unsafe"),
    ({}, [("out/l", ("sym", "/etc/passwd"))], "not a file"),
    ({"big": {"sha256": sha(b"x" * 64)}}, [("out/big", b"x" * 64)], "ceiling"),
])
def test_host_rejects_a_reply_it_cannot_trust(tmp_path, outputs, files, why):
    with pytest.raises(ValueError, match=why):
        guest_protocol.read_reply(_reply(outputs, files), tmp_path, 32)


# -- the whole protocol, with this interpreter as the guest ------------------------

def _local_guest(p, rec):
    return [sys.executable, "-m", "nazelo.external_job_guest"]


def test_guest_refusal_comes_back_as_the_same_refusal(src, tmp_path, monkeypatch):
    if platform.system() != "Linux":
        pytest.skip("the local guest is a Linux process; Windows uses the real guest below")
    monkeypatch.setattr(wsl_guest, "unavailable_reason", lambda distro=None: None)
    bad = job(src, tmp_path / "o", quotas=JobQuotas(wall_seconds=60, max_processes=2))
    with pytest.raises(JobRefused) as info:
        ej.run(bad, system="Windows", backend_factory=_local_guest)
    # Either the host-unfit check (a WSL dev box shares its drives) or the
    # guest's own TL2 pids ceiling refuses; both arrive as named refusals.
    assert info.value.code in (JobRefusal.LANE_UNAVAILABLE, JobRefusal.QUOTA_UNENFORCEABLE)
    assert "in the wsl2 guest" in info.value.message


def test_protocol_end_to_end_with_a_local_guest(src, tmp_path, monkeypatch):
    if platform.system() != "Linux" or not shutil.which("gcc"):
        pytest.skip("the local guest needs Linux and gcc")
    if guest.check()["problems"]:
        pytest.skip(f"this machine shares host file systems: {guest.check()['problems']}")
    monkeypatch.setattr(wsl_guest, "unavailable_reason", lambda distro=None: None)
    try:
        o = ej.run(job(src, tmp_path / "o"), system="Windows", backend_factory=_local_guest)
    except JobRefused as exc:
        pytest.skip(f"the local guest cannot run TL2 here: {exc}")
    assert o.valid, (o.status, o.stderr)
    assert list(o.outputs) == ["f.o"] and o.backend == "wsl2:sandbox_tl2"
    assert (tmp_path / "o" / "f.o").read_bytes()[:4] == b"\x7fELF"
    assert o.input_digests == {"src": sha(src.read_bytes())}


# -- the real WSL2 guest (Windows, provisioned distro) ----------------------------

@pytest.fixture
def wsl2(monkeypatch):
    """A provisioned WSL2 guest, or a skip — a failure where NAZELO_REQUIRE_WSL2
    is set (the Windows CI job that exists to run these)."""
    import os

    if os.environ.get("NAZELO_REQUIRE_WSL2"):
        monkeypatch.setattr(pytest, "skip", pytest.fail)
    if platform.system() != "Windows":
        pytest.skip("the WSL2 guest runs on a Windows host")
    why = wsl_guest.unavailable_reason()
    if why:
        pytest.skip(f"no WSL2 guest: {why}")


def _in_guest(tmp_path, name, argv, inputs, quotas):
    return ej.run(ExternalJob(lane="linux", argv=argv, inputs=inputs,
                              output_dir=tmp_path / name, quotas=quotas))


def _guest_program(tmp_path, name, body):
    srcf = tmp_path / f"{name}.c"
    srcf.write_bytes(b"#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n"
                     b"#include <unistd.h>\n#include <fcntl.h>\n#include <sys/wait.h>\n" + body)
    built = _in_guest(tmp_path, f"build-{name}", ("/usr/bin/gcc", "{in:src}", "-o", "{out}/prog"),
                      (PinnedInput("src", srcf, sha(srcf.read_bytes())),),
                      JobQuotas(wall_seconds=120))
    assert built.valid, (built.status, built.stderr)
    exe = tmp_path / f"build-{name}" / "prog"
    return PinnedInput("exe", exe, built.outputs["prog"]["sha256"])


def test_wsl2_compiles_in_the_guest_and_hands_back_verified_output(wsl2, src, tmp_path):
    o = ej.run(job(src, tmp_path / "o", quotas=JobQuotas(
        wall_seconds=120, memory_bytes=512 << 20, disk_bytes=64 << 20, max_file_bytes=16 << 20)))
    assert o.valid, (o.status, o.stderr)
    assert o.backend == "wsl2:sandbox_tl2" and list(o.outputs) == ["f.o"]
    assert (tmp_path / "o" / "f.o").read_bytes()[:4] == b"\x7fELF"
    assert o.runtime_config["wsl_guest"]["problems"] == []
    assert o.runner_report["confinement"] == "landlock"


def test_wsl2_job_sees_only_the_fixed_environment(wsl2, src, tmp_path):
    o = ej.run(job(src, tmp_path / "o", argv=("/usr/bin/env",)))
    assert o.valid, (o.status, o.stderr)
    seen = dict(line.split("=", 1) for line in o.stdout.splitlines() if "=" in line)
    seen.pop("PWD", None)
    assert seen == ej.JOB_ENV


def test_wsl2_disk_ceiling_stops_writing_at_the_ceiling(wsl2, src, tmp_path):
    o = ej.run(job(src, tmp_path / "o",
                   argv=("/bin/dd", "if=/dev/zero", "of={out}/big", "bs=1M", "count=200"),
                   quotas=JobQuotas(wall_seconds=120, disk_bytes=8 << 20,
                                    memory_bytes=256 << 20)))
    assert o.status is ej.JobStatus.DISK_QUOTA_EXCEEDED, (o.status, o.stderr)
    assert sum(f["bytes"] for f in o.outputs.values()) <= 8 << 20


def test_wsl2_job_writes_nowhere_but_the_scratch(wsl2, tmp_path):
    exe = _guest_program(tmp_path, "direct", (
        b"int main(int c,char**v){int fd=open(v[1],O_WRONLY|O_CREAT,0644);"
        b"if(fd>=0){write(fd,\"x\",1);return 0;}perror(\"open\");return 7;}"))
    o = _in_guest(tmp_path, "o", ("{in:exe}", "/tmp/smuggled"), (exe,),
                  JobQuotas(wall_seconds=120))
    assert o.status is ej.JobStatus.WORKLOAD_FAILED and o.exit_code == 7, (o.status, o.stderr)


def test_wsl2_subprocess_oom_is_memory_exceeded(wsl2, tmp_path):
    exe = _guest_program(tmp_path, "forkhog", (
        b"int main(void){pid_t p=fork();if(p==0){for(;;){char*m=malloc(1<<20);"
        b"if(!m)return 3;memset(m,1,1<<20);}}int s;waitpid(p,&s,0);return 1;}"))
    o = _in_guest(tmp_path, "o", ("{in:exe}",), (exe,),
                  JobQuotas(wall_seconds=120, memory_bytes=64 << 20))
    assert o.status is ej.JobStatus.MEMORY_EXCEEDED, (o.status, o.stderr)


def test_wsl2_guest_refusal_arrives_as_a_named_refusal(wsl2, src, tmp_path):
    with pytest.raises(JobRefused) as info:
        ej.run(job(src, tmp_path / "o", quotas=JobQuotas(wall_seconds=120, max_processes=2)))
    assert info.value.code is JobRefusal.QUOTA_UNENFORCEABLE
    assert "in the wsl2 guest" in info.value.message
