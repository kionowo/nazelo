"""Host side of the external-job contract's linux lane on Windows: a WSL2 guest.

WSL2 runs a Linux kernel in a Hyper-V utility VM. A *dedicated* distro (named
by ``NAZELO_WSL_DISTRO``, ``nazelo-guest`` by default) is the guest: no Windows
drive is mounted in it and Windows interop is off, so nothing is shared with
the host but the stdin and stdout of the one process this module starts in
it. That process (:mod:`nazelo.external_job_guest`) receives a tar of the job
and its staged inputs, runs the job under the ordinary contract (TL2 inside the
VM, or TL3 where runsc is installed there), and answers with a tar of the
outcome and the output, which is re-verified here — every file against the
SHA-256 the guest reported, nothing but regular files and directories, within
the disk ceiling — before anything is written to the output directory.

:func:`provision` builds such a distro from an Ubuntu WSL root file system and
a naZelo wheel; the guest checks its own isolation on every run and refuses
(``lane_unavailable``) while a host file system or interop is present.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Optional

DISTRO = os.environ.get("NAZELO_WSL_DISTRO", "nazelo-guest")
GUEST_PYTHON = os.environ.get("NAZELO_WSL_PYTHON", "/opt/nazelo/bin/python")
_GUEST_MODULE = "nazelo.external_job_guest"


def wsl_exe() -> Optional[str]:
    return shutil.which("wsl.exe") or shutil.which("wsl")


def guest_command(distro: str = None) -> list:
    return [wsl_exe() or "wsl.exe", "-d", distro or DISTRO, "-u", "root",
            "--exec", GUEST_PYTHON, "-m", _GUEST_MODULE]


def unavailable_reason(distro: str = None) -> Optional[str]:
    """Why the WSL2 guest cannot run a job here, or ``None``."""
    exe = wsl_exe()
    if exe is None:
        return "wsl.exe is not installed"
    distro = distro or DISTRO
    try:
        listed = subprocess.run([exe, "--list", "--quiet"], capture_output=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"wsl.exe --list failed: {exc}"
    # wsl.exe writes UTF-16LE.
    names = {n.strip() for n in listed.stdout.decode("utf-16-le", "replace").splitlines()}
    if distro not in names:
        return (f"no WSL distro named {distro!r}: provision one with "
                f"`python -m nazelo.wsl_guest provision` (NAZELO_WSL_DISTRO names another)")
    return None


def run_in_guest(plan, *, command: Optional[list] = None):
    """Run *plan* in the WSL2 guest (:func:`nazelo.guest_protocol.run_in_guest`)."""
    from nazelo.guest_protocol import run_in_guest as run

    return run(plan, command or guest_command(), label="wsl2", info_key="wsl_guest",
               info={"distro": DISTRO})


# -- provisioning ----------------------------------------------------------------

WSL_CONF = """\
# naZelo external-job guest: nothing of Windows inside.
[automount]
enabled = false
mountFsTab = false
[interop]
enabled = false
appendWindowsPath = false
[user]
default = root
[boot]
systemd = false
"""

_SETUP = r"""
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    python3 python3-venv bubblewrap gcc gfortran libc6-dev
id -u {user} >/dev/null 2>&1 || useradd -m -s /usr/sbin/nologin {user}
python3 -m venv /opt/nazelo
/opt/nazelo/bin/pip install -q /tmp/{wheel}
rm -f /tmp/{wheel}
cat > /etc/wsl.conf <<'NAZELO_WSL_CONF'
{conf}NAZELO_WSL_CONF
"""


def provision(rootfs: Path, wheel: Path, install_dir: Path, *, distro: str = None,
              user: str = "nazelo") -> None:
    """Import *rootfs* (an Ubuntu WSL root file system) as WSL2 distro
    *distro*, install naZelo from *wheel* and the toolchain in it, harden its
    ``/etc/wsl.conf`` and restart it. Network is used while provisioning only."""
    exe = wsl_exe()
    distro = distro or DISTRO
    if exe is None:
        raise RuntimeError("wsl.exe is not installed")
    install_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run([exe, "--import", distro, str(install_dir), str(rootfs), "--version", "2"],
                   check=True)
    base = [exe, "-d", distro, "-u", "root", "--exec"]
    subprocess.run(base + ["sh", "-c", f"cat > /tmp/{wheel.name}"],
                   input=wheel.read_bytes(), check=True)
    subprocess.run(base + ["sh", "-c", _SETUP.format(user=user, wheel=wheel.name,
                                                     conf=WSL_CONF)],
                   stdin=subprocess.DEVNULL, check=True)
    subprocess.run([exe, "--terminate", distro], check=True)
    check = subprocess.run(base + [GUEST_PYTHON, "-m", _GUEST_MODULE, "--check"],
                           capture_output=True, check=True)
    report = json.loads(check.stdout)
    if report["problems"]:
        raise RuntimeError(f"the guest is not isolated after provisioning: {report['problems']}")
    print(json.dumps(report))


def main(argv=None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="python -m nazelo.wsl_guest")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("provision", help="import and harden a WSL2 guest distro")
    p.add_argument("--rootfs", type=Path, required=True)
    p.add_argument("--wheel", type=Path, required=True)
    p.add_argument("--install-dir", type=Path, required=True)
    p.add_argument("--distro", default=DISTRO)
    sub.add_parser("check", help="run the guest's own isolation check")
    args = parser.parse_args(argv)
    if args.cmd == "provision":
        provision(args.rootfs, args.wheel, args.install_dir, distro=args.distro)
        return 0
    why = unavailable_reason()
    if why:
        print(why)
        return 1
    out = subprocess.run(guest_command()[:-2] + ["-m", _GUEST_MODULE, "--check"],
                         capture_output=True)
    print(out.stdout.decode("utf-8", "replace") or out.stderr.decode("utf-8", "replace"))
    return out.returncode


if __name__ == "__main__":
    raise SystemExit(main())
