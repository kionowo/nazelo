"""Service doors at TL4: a host service reached from inside a Firecracker guest.

The guest has no network interface. Its agent listens on 127.0.0.1:<port> and
dials the host over vsock; Firecracker bridges the dial to <vsock uds>_<port>,
where the supervisor's door relays to the host's 127.0.0.1:<port>. A busybox
``nc`` in the guest therefore talks to a TCP service on the host, and to
nothing else.

Needs KVM, vsock, firecracker and the kernel and rootfs built by
firecracker/build_alpine_rootfs.sh (whose agent carries the door relay).
"""

from __future__ import annotations

import os
import shutil
import socket
import threading

import pytest

from nazelo.backends import MicroVMExecutionBackend
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, TrustLevel

_KERNEL = os.environ.get("NAZELO_FIRECRACKER_KERNEL", "")
_ROOTFS = os.environ.get("NAZELO_FIRECRACKER_ROOTFS", "")


def _ready() -> bool:
    return (
        shutil.which("firecracker") is not None
        and os.path.exists("/dev/kvm")
        and os.path.exists("/dev/vhost-vsock")
        and os.access(_KERNEL, os.R_OK)
        and os.access(_ROOTFS, os.R_OK)
    )


if os.environ.get("NAZELO_REQUIRE_KVM_COVERAGE") == "1" and not _ready():
    raise RuntimeError(
        "the TL4 service-door test cannot run here, and "
        "NAZELO_REQUIRE_KVM_COVERAGE=1 demands it"
    )

pytestmark = pytest.mark.skipif(
    not _ready(), reason="needs KVM, vsock, firecracker and the built kernel/rootfs",
)


class _Echo:
    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.sendall(b"echo:" + conn.recv(1024))

    def close(self) -> None:
        self.sock.close()


def _nc(port: int) -> list[str]:
    return ["sh", "-c", f"(printf ping; sleep 1) | nc 127.0.0.1 {port}"]


def test_the_guest_reaches_the_granted_service_and_nothing_else(tmp_path) -> None:
    echo, other = _Echo(), _Echo()
    try:
        profile = SandboxProfile(
            trust_level=TrustLevel.HARDENED,
            capabilities=frozenset({"exec", "fs:read:workspace", f"service:{echo.port}"}),
            ttl_seconds=600, owner="tl4-doors",
        )
        backend = MicroVMExecutionBackend(workspace_path=tmp_path, profile=profile)

        got = backend.execute(ExecutionRequest(
            command=_nc(echo.port), timeout=120, verify=False, services=(echo.port,),
        ))
        print("granted:", got.exit_code, repr(got.stdout), repr(got.stderr[-400:]))
        assert "echo:ping" in got.stdout

        refused = backend.execute(ExecutionRequest(
            command=_nc(other.port), timeout=120, verify=False, services=(echo.port,),
        ))
        print("other:", refused.exit_code, repr(refused.stdout), repr(refused.stderr[-400:]))
        assert "echo:" not in refused.stdout
    finally:
        echo.close()
        other.close()
