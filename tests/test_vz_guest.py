"""The external-job contract's linux lane on macOS: a Virtualization.framework
guest. The protocol itself is shared with the WSL2 guest and tested there
(tests/test_wsl_guest.py); the real VZ guest is run by
.github/workflows/macos-vz-guest.yml on an Intel macOS runner.
"""
from __future__ import annotations

import hashlib
import os
import platform
from dataclasses import replace
from pathlib import Path

import pytest

from nazelo import external_job as ej
from nazelo import vz_guest
from nazelo.external_job import ExternalJob, JobQuotas, JobRefusal, JobRefused, PinnedInput


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def src(tmp_path):
    p = tmp_path / "f.c"
    p.write_bytes(b"double f(double x){return 2*x;}\n")
    return p


def job(src, out, **changes):
    base = ExternalJob(lane="linux", argv=("/usr/bin/gcc", "-c", "{in:src}", "-o", "{out}/f.o"),
                       inputs=(PinnedInput("src", src, sha(src.read_bytes())),),
                       output_dir=out, quotas=JobQuotas(wall_seconds=120))
    return replace(base, **changes)


# -- lanes and commands -------------------------------------------------------------

def test_macos_linux_lane_is_the_vz_guest(src, tmp_path, monkeypatch):
    lane = ej.resolve_lane("linux", "Darwin")
    assert lane.guest == "vz" and lane.backend == "vz_tl2" and not lane.runner
    assert ej.resolve_lane("host-native", "Darwin").backend == "sandbox_macos_seatbelt"
    monkeypatch.setattr(vz_guest, "unavailable_reason", lambda vz_dir=None: "no image here")
    with pytest.raises(JobRefused) as info:
        ej.plan(job(src, tmp_path / "o"), system="Darwin")
    assert info.value.code is JobRefusal.LANE_UNAVAILABLE and "no image here" in info.value.message


def test_vm_memory_covers_the_guest_the_job_and_its_scratch(src, tmp_path, monkeypatch):
    monkeypatch.setattr(vz_guest, "unavailable_reason", lambda vz_dir=None: None)
    p = ej.plan(job(src, tmp_path / "o", quotas=JobQuotas(
        wall_seconds=60, memory_bytes=256 << 20, disk_bytes=64 << 20)), system="Darwin")
    try:
        cmd = vz_guest.guest_command(p, Path("/vz"))
    finally:
        ej.cleanup_stage(p.stage)
    assert cmd[0] == str(Path("/vz") / vz_guest.RUNNER)
    assert cmd[1:4] == [str(Path("/vz") / f) for f in vz_guest.IMAGE_FILES]
    assert int(cmd[5]) == vz_guest.GUEST_BASE_MEMORY_MIB + 256 + 64
    assert int(cmd[6]) == 60 + 120


def test_unavailable_reasons_name_what_is_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    assert "macOS" in vz_guest.unavailable_reason(tmp_path)
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    monkeypatch.setattr(platform, "machine", lambda: "x86_64")
    assert "rootfs.img" in vz_guest.unavailable_reason(tmp_path)
    for name in (*vz_guest.IMAGE_FILES, vz_guest.RUNNER):
        (tmp_path / name).write_bytes(b"x")
    assert vz_guest.unavailable_reason(tmp_path) is None  # no ARCH file: amd64
    monkeypatch.setattr(platform, "machine", lambda: "arm64")
    assert "is amd64 and this Mac is arm64" in vz_guest.unavailable_reason(tmp_path)
    (tmp_path / "ARCH").write_text("arm64\n", encoding="ascii")
    assert vz_guest.unavailable_reason(tmp_path) is None
    monkeypatch.setattr(platform, "machine", lambda: "x86_64")
    assert "is arm64 and this Mac is amd64" in vz_guest.unavailable_reason(tmp_path)


def test_install_checks_the_images_digests(tmp_path):
    src, dst = tmp_path / "built", tmp_path / "vz"
    src.mkdir()
    for name in vz_guest.IMAGE_FILES:
        (src / name).write_bytes(name.encode())
    (src / "SHA256SUMS").write_text("".join(
        f"{sha(n.encode())}  {n}\n" for n in vz_guest.IMAGE_FILES), encoding="utf-8")
    vz_guest.install(src, dst)
    assert (dst / "kernel").read_bytes() == b"kernel" and vz_guest.image_arch(dst) == "amd64"
    # A rebuilt arm64 image replaces the installed (read-only) files and ARCH.
    (src / "ARCH").write_text("arm64\n", encoding="ascii")
    (src / "SHA256SUMS").write_text("".join(
        f"{sha((src / n).read_bytes())}  {n}\n" for n in (*vz_guest.IMAGE_FILES, "ARCH")),
        encoding="utf-8")
    vz_guest.install(src, dst)
    assert vz_guest.image_arch(dst) == "arm64"
    (src / "kernel").write_bytes(b"tampered")
    with pytest.raises(ValueError, match="SHA256SUMS"):
        vz_guest.install(src, tmp_path / "vz2")


def test_the_runner_source_ships_with_the_package():
    source = Path(vz_guest.__file__).with_name("vz") / "runner.swift"
    text = source.read_text(encoding="utf-8")
    for needed in ("networkDevices = []", "directorySharingDevices = []", "socketDevices = []",
                   "readOnly: true", 'port.name = "nazelo"'):
        assert needed in text


# -- the real guest: under VZ (macOS, installed image) or the same image under QEMU --

HARNESS = Path(__file__).resolve().parents[1] / "scripts" / "vz-guest" / "qemu_exchange.py"


class Guest:
    """How a real test runs a job: ``run(job)`` and the wall time it may ask."""

    def __init__(self, run, wall):
        self.run, self.wall = run, wall


@pytest.fixture(params=["vz", "qemu"])
def guest(request, monkeypatch):
    """``vz``: the installed image under Virtualization.framework, a failure
    instead of a skip where NAZELO_REQUIRE_VZ is set. ``qemu``: the image in
    NAZELO_VZ_QEMU_IMAGE booted under QEMU by scripts/vz-guest/qemu_exchange.py
    — the same kernel, initramfs, root file system and port protocol, where
    Virtualization.framework cannot run (CI without nested virtualization);
    a failure instead of a skip where NAZELO_REQUIRE_VZ_QEMU is set."""
    import shutil
    import sys

    if request.param == "vz":
        if os.environ.get("NAZELO_REQUIRE_VZ"):
            monkeypatch.setattr(pytest, "skip", pytest.fail)
        why = vz_guest.unavailable_reason()
        if why:
            pytest.skip(f"no VZ guest: {why}")
        return Guest(ej.run, 180)
    if os.environ.get("NAZELO_REQUIRE_VZ_QEMU"):
        monkeypatch.setattr(pytest, "skip", pytest.fail)
    image = os.environ.get("NAZELO_VZ_QEMU_IMAGE")
    if not image:
        pytest.skip("NAZELO_VZ_QEMU_IMAGE names no guest image")
    image = Path(image)
    arch = vz_guest.image_arch(image)
    if not shutil.which({"arm64": "qemu-system-aarch64"}.get(arch, "qemu-system-x86_64")):
        pytest.skip(f"no QEMU for {arch}")
    from nazelo import guest_protocol

    # Emulated, the VM takes minutes to boot, not seconds.
    monkeypatch.setattr(guest_protocol, "VM_START_SLACK_SECONDS", 900)
    monkeypatch.setattr(vz_guest, "unavailable_reason", lambda vz_dir=None: None)

    def command(plan, _recorder):
        cmd = vz_guest.guest_command(plan, image)
        return [sys.executable, str(HARNESS), arch, *cmd[1:]]

    def run(job):
        return ej.run(job, system="Darwin", backend_factory=command)

    return Guest(run, 600)


def _guest_program(guest, tmp_path, name, body):
    srcf = tmp_path / f"{name}.c"
    srcf.write_bytes(b"#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n"
                     b"#include <unistd.h>\n#include <fcntl.h>\n#include <sys/wait.h>\n" + body)
    built = guest.run(ExternalJob(
        lane="linux", argv=("/usr/bin/gcc", "{in:src}", "-o", "{out}/prog"),
        inputs=(PinnedInput("src", srcf, sha(srcf.read_bytes())),),
        output_dir=tmp_path / f"build-{name}", quotas=JobQuotas(wall_seconds=guest.wall)))
    assert built.valid, (built.status, built.stderr)
    exe = tmp_path / f"build-{name}" / "prog"
    return PinnedInput("exe", exe, built.outputs["prog"]["sha256"])


def _run_program(guest, tmp_path, exe, quotas, *args):
    return guest.run(ExternalJob(lane="linux", argv=("{in:exe}", *args), inputs=(exe,),
                                 output_dir=tmp_path / "o", quotas=quotas))


def test_vz_compiles_in_the_guest_and_hands_back_verified_output(guest, src, tmp_path):
    o = guest.run(job(src, tmp_path / "o", quotas=JobQuotas(
        wall_seconds=guest.wall, memory_bytes=512 << 20, disk_bytes=64 << 20,
        max_file_bytes=16 << 20)))
    assert o.valid, (o.status, o.stderr)
    assert o.backend == "vz:sandbox_tl2" and list(o.outputs) == ["f.o"]
    assert (tmp_path / "o" / "f.o").read_bytes()[:4] == b"\x7fELF"
    assert o.runtime_config["vz_guest"]["problems"] == []
    assert o.runner_report["confinement"] == "landlock"


def test_vz_job_sees_only_the_fixed_environment(guest, src, tmp_path):
    o = guest.run(job(src, tmp_path / "o", argv=("/usr/bin/env",),
                      quotas=JobQuotas(wall_seconds=guest.wall)))
    assert o.valid, (o.status, o.stderr)
    seen = dict(line.split("=", 1) for line in o.stdout.splitlines() if "=" in line)
    seen.pop("PWD", None)
    assert seen == ej.JOB_ENV


def test_vz_guest_runs_the_images_architecture(guest, src, tmp_path):
    o = guest.run(job(src, tmp_path / "o", argv=("/usr/bin/uname", "-m"),
                      quotas=JobQuotas(wall_seconds=guest.wall)))
    assert o.valid, (o.status, o.stderr)
    expected = os.environ.get("NAZELO_VZ_EXPECT_MACHINE")
    assert not expected or o.stdout.strip() == expected, o.stdout


def test_vz_disk_ceiling_stops_writing_at_the_ceiling(guest, src, tmp_path):
    o = guest.run(job(src, tmp_path / "o",
                      argv=("/bin/dd", "if=/dev/zero", "of={out}/big", "bs=1M", "count=200"),
                      quotas=JobQuotas(wall_seconds=guest.wall, disk_bytes=8 << 20,
                                       memory_bytes=256 << 20)))
    assert o.status is ej.JobStatus.DISK_QUOTA_EXCEEDED, (o.status, o.stderr)
    assert sum(f["bytes"] for f in o.outputs.values()) <= 8 << 20


def test_vz_job_writes_nowhere_but_the_scratch(guest, tmp_path):
    exe = _guest_program(guest, tmp_path, "direct", (
        b"int main(int c,char**v){int fd=open(v[1],O_WRONLY|O_CREAT,0644);"
        b"if(fd>=0){write(fd,\"x\",1);return 0;}perror(\"open\");return 7;}"))
    o = _run_program(guest, tmp_path, exe, JobQuotas(wall_seconds=guest.wall), "/tmp/smuggled")
    assert o.status is ej.JobStatus.WORKLOAD_FAILED and o.exit_code == 7, (o.status, o.stderr)


def test_vz_subprocess_oom_is_memory_exceeded(guest, tmp_path):
    exe = _guest_program(guest, tmp_path, "forkhog", (
        b"int main(void){pid_t p=fork();if(p==0){for(;;){char*m=malloc(1<<20);"
        b"if(!m)return 3;memset(m,1,1<<20);}}int s;waitpid(p,&s,0);return 1;}"))
    o = _run_program(guest, tmp_path, exe,
                     JobQuotas(wall_seconds=guest.wall, memory_bytes=64 << 20))
    assert o.status is ej.JobStatus.MEMORY_EXCEEDED, (o.status, o.stderr)


def test_vz_guest_refusal_arrives_as_a_named_refusal(guest, src, tmp_path):
    with pytest.raises(JobRefused) as info:
        guest.run(job(src, tmp_path / "o",
                      quotas=JobQuotas(wall_seconds=guest.wall, max_processes=2)))
    assert info.value.code is JobRefusal.QUOTA_UNENFORCEABLE
    assert "in the vz guest" in info.value.message


def test_the_guest_waits_out_a_port_the_host_has_not_connected_yet():
    import time

    from nazelo.external_job_guest import _read_exact

    r, w = os.pipe()
    os.close(w)  # reads as end-of-file, as an unconnected virtio port does
    started = time.monotonic()
    with pytest.raises(EOFError, match="0 of 8"):
        _read_exact(r, 8, wait_for_host=0.3)
    assert time.monotonic() - started >= 0.3
    os.close(r)
    r, w = os.pipe()
    os.write(w, b"abc")
    os.close(w)
    with pytest.raises(EOFError, match="3 of 8"):  # once bytes came, EOF is the end
        _read_exact(r, 8, wait_for_host=30)
    os.close(r)


# -- the arm64 boot kernel: VZ boots only an uncompressed ARM64 Image ---------------

def _boot_kernel():
    import importlib.util

    path = Path(__file__).resolve().parents[1] / "scripts" / "vz-guest" / "boot_kernel.py"
    spec = importlib.util.spec_from_file_location("boot_kernel", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _arm64_image() -> bytes:
    image = bytearray(4096)
    image[0x38:0x3C] = b"ARM\x64"
    return bytes(image)


def test_arm64_image_is_taken_raw_from_gzip_or_from_an_efi_zboot_wrapper():
    import gzip
    import struct

    bk, image = _boot_kernel(), _arm64_image()
    assert bk.arm64_image(image) == image
    assert bk.arm64_image(gzip.compress(image)) == image
    payload = gzip.compress(image)
    header = bytearray(64)
    header[0:2], header[4:8] = b"MZ", b"zimg"
    struct.pack_into("<II", header, 8, 64, len(payload))
    header[24:28] = b"gzip"
    assert bk.arm64_image(bytes(header) + payload) == image


def test_a_kernel_that_is_not_an_arm64_image_is_refused():
    import gzip

    with pytest.raises(ValueError, match="ARM64"):
        _boot_kernel().arm64_image(gzip.compress(b"\x00" * 4096))
