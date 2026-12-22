"""Host side of the external-job contract's linux lane on macOS: a Linux guest
under Virtualization.framework.

Each job boots a fresh VM from a read-only guest image (``kernel``,
``initrd.gz`` and ``rootfs.img``, built on Linux by
``scripts/vz-guest/build.sh``) in ``NAZELO_VZ_DIR``
(``~/Library/Application Support/nazelo/vz`` by default), through
``nazelo-vz-runner`` — a small Swift program in the same directory, compiled
and ad-hoc signed with the virtualization entitlement by :func:`build_runner`.
The VM has no network, no shared directory and no socket device; one
virtio-console port carries the request tar in and the answer tar out
(:mod:`nazelo.guest_protocol`), and the guest powers itself off. Inside, the
job runs under the ordinary Linux lane (TL2) of the contract.

The image is built for one architecture, recorded in its ``ARCH`` file
(``amd64`` for Intel Macs, ``arm64`` for Apple silicon; an image without one is
amd64), and the lane is refused on a Mac of the other.
"""
from __future__ import annotations

import os
import platform
import shutil
import subprocess
from pathlib import Path
from typing import Optional

VZ_DIR = Path(os.environ.get(
    "NAZELO_VZ_DIR", Path.home() / "Library" / "Application Support" / "nazelo" / "vz"))
RUNNER = "nazelo-vz-runner"
IMAGE_FILES = ("kernel", "initrd.gz", "rootfs.img")
#: What the guest's own Linux, Python and compiler need besides the job.
GUEST_BASE_MEMORY_MIB = 1024
GUEST_CPUS = 2
_ENTITLEMENTS = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>com.apple.security.virtualization</key><true/>
</dict></plist>
"""


#: Debian architecture names, by what ``platform.machine()`` says on a Mac.
_HOST_ARCH = {"x86_64": "amd64", "arm64": "arm64"}


def image_arch(vz_dir: Path = None) -> str:
    """The architecture the installed image was built for."""
    arch_file = Path(vz_dir or VZ_DIR) / "ARCH"
    return arch_file.read_text(encoding="ascii").strip() if arch_file.is_file() else "amd64"


def unavailable_reason(vz_dir: Path = None) -> Optional[str]:
    """Why the Virtualization.framework guest cannot run a job here, or ``None``."""
    vz_dir = Path(vz_dir or VZ_DIR)
    if platform.system() != "Darwin":
        return "Virtualization.framework runs on macOS"
    host = _HOST_ARCH.get(platform.machine())
    if host is None:
        return f"no guest image is built for {platform.machine()}"
    missing = [f for f in (*IMAGE_FILES, RUNNER) if not (vz_dir / f).is_file()]
    if missing:
        return (f"{vz_dir} lacks {', '.join(missing)}: build the image with "
                f"scripts/vz-guest/build.sh (ARCH {host}), then "
                "`python -m nazelo.vz_guest install` and `python -m nazelo.vz_guest build-runner`")
    if image_arch(vz_dir) != host:
        return (f"the installed guest image is {image_arch(vz_dir)} and this Mac is {host}: "
                f"build one with scripts/vz-guest/build.sh OUT WHEEL {host}")
    return None


def guest_command(plan, vz_dir: Path = None) -> list:
    """The command that runs *plan*'s job in a fresh VM."""
    from nazelo.guest_protocol import VM_START_SLACK_SECONDS

    vz_dir = Path(vz_dir or VZ_DIR)
    q = plan.job.quotas
    job_mib = (q.memory_bytes or 512 << 20) >> 20
    scratch_mib = (q.disk_bytes or 1 << 30) >> 20  # the scratch tmpfs is RAM too
    memory = GUEST_BASE_MEMORY_MIB + job_mib + scratch_mib
    return [str(vz_dir / RUNNER), str(vz_dir / "kernel"), str(vz_dir / "initrd.gz"),
            str(vz_dir / "rootfs.img"), str(GUEST_CPUS), str(memory),
            str(q.wall_seconds + VM_START_SLACK_SECONDS)]


def run_in_guest(plan, *, command: Optional[list] = None):
    """Run *plan* in a VZ guest (:func:`nazelo.guest_protocol.run_in_guest`)."""
    from nazelo.guest_protocol import run_in_guest as run

    return run(plan, command or guest_command(plan), label="vz", info_key="vz_guest",
               info={"image": str(VZ_DIR)})


def build_runner(vz_dir: Path = None) -> Path:
    """Compile ``nazelo-vz-runner`` with ``swiftc`` and sign it ad hoc with the
    virtualization entitlement (Xcode's command-line tools)."""
    vz_dir = Path(vz_dir or VZ_DIR)
    vz_dir.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).with_name("vz") / "runner.swift"
    binary = vz_dir / RUNNER
    subprocess.run(["xcrun", "swiftc", "-O", str(source), "-framework", "Virtualization",
                    "-o", str(binary)], check=True)
    entitlements = vz_dir / "nazelo-vz.entitlements"
    entitlements.write_text(_ENTITLEMENTS, encoding="utf-8")
    subprocess.run(["codesign", "--force", "--sign", "-", "--entitlements",
                    str(entitlements), str(binary)], check=True)
    return binary


def install(source: Path, vz_dir: Path = None) -> None:
    """Copy a built guest image (and its SHA256SUMS, which is checked) into
    the guest directory."""
    import hashlib

    vz_dir = Path(vz_dir or VZ_DIR)
    vz_dir.mkdir(parents=True, exist_ok=True)
    sums = {}
    sums_file = Path(source) / "SHA256SUMS"
    if sums_file.is_file():
        for line in sums_file.read_text(encoding="utf-8").splitlines():
            digest, name = line.split()
            sums[name.lstrip("*")] = digest
    # ARCH is part of the image when it was built with one; without it, the
    # image is amd64 and an earlier image's ARCH must not survive it.
    names = [*IMAGE_FILES, *(["ARCH"] if (Path(source) / "ARCH").is_file() else [])]
    if "ARCH" not in names:
        (vz_dir / "ARCH").unlink(missing_ok=True)
    for name in names:
        src = Path(source) / name
        if sums:
            h = hashlib.sha256()
            with open(src, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            if h.hexdigest() != sums.get(name):
                raise ValueError(f"{src} does not match SHA256SUMS")
        dst = vz_dir / name
        dst.unlink(missing_ok=True)  # an installed file is read-only
        shutil.copyfile(src, dst)
        os.chmod(dst, 0o444)


def main(argv=None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="python -m nazelo.vz_guest")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("install", help="install a guest image built by build.sh")
    p.add_argument("source", type=Path)
    sub.add_parser("build-runner", help="compile and sign nazelo-vz-runner")
    sub.add_parser("check", help="say whether a job could run here")
    sub.add_parser("validate", help="validate the VM configuration from the installed "
                                    "image, starting nothing")
    args = parser.parse_args(argv)
    if args.cmd == "install":
        install(args.source)
    elif args.cmd == "build-runner":
        print(build_runner())
    elif args.cmd == "validate":
        done = subprocess.run([str(VZ_DIR / RUNNER), "--validate",
                               *(str(VZ_DIR / f) for f in IMAGE_FILES),
                               str(GUEST_CPUS), str(GUEST_BASE_MEMORY_MIB + 1024), "60"],
                              stdin=subprocess.DEVNULL)
        return done.returncode
    why = unavailable_reason()
    print(why or f"ready: {VZ_DIR}")
    return 1 if (args.cmd == "check" and why) else 0


if __name__ == "__main__":
    raise SystemExit(main())
