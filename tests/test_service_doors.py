"""Service doors: a granted host service reachable at 127.0.0.1:<port> inside
the sandbox, with no network and no privilege, and nothing else reachable."""

from __future__ import annotations

import platform
import shutil
import socket
import threading
from pathlib import Path

import pytest

from nazelo.backends import (
    GVisorExecutionBackend,
    MicroVMExecutionBackend,
    TrustLevel1Backend,
    TrustLevel2Backend,
    fs_launcher_available,
)
from nazelo.protocols import ExecutionRequest
from nazelo.service_doors import (
    ServiceDoorRefused,
    ServiceDoors,
    doors_for,
    granted_service_ports,
    requested_service_ports,
)
from nazelo.tokens import SandboxProfile, TrustLevel

_HAS_BWRAP = platform.system() == "Linux" and fs_launcher_available()


class _Echo:
    """A host TCP service on 127.0.0.1 that answers ``echo:<what it got>``."""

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


@pytest.fixture
def echo():
    srv = _Echo()
    yield srv
    srv.close()


def _req(command, services=()):
    return ExecutionRequest(command=command, timeout=60, verify=False, services=services)


# --- the grant ---------------------------------------------------------------


def test_only_service_capabilities_grant_a_door() -> None:
    caps = {"exec", "service:5432", "service:6379", "service:x", "service:0", "egress"}
    assert granted_service_ports(caps) == {5432, 6379}


def test_a_request_asks_with_ports_or_objects_with_a_port() -> None:
    class Svc:
        port = 8001

    assert requested_service_ports(_req("true", (5432, Svc(), 5432))) == (5432, 8001)
    assert requested_service_ports(_req("true")) == ()


def test_a_port_asked_for_and_not_granted_refuses_the_run() -> None:
    with pytest.raises(ServiceDoorRefused, match="service:6379"):
        doors_for(_req("true", (5432, 6379)), {"service:5432"})


def test_doors_need_the_relay_process_that_no_spawn_forbids() -> None:
    with pytest.raises(ServiceDoorRefused, match="allow_spawn"):
        doors_for(_req("true", (5432,)), {"service:5432"}, no_spawn=True)


def test_nothing_asked_opens_nothing() -> None:
    assert doors_for(_req("true"), {"service:5432"}) == ()


# --- the host side -----------------------------------------------------------


def test_the_host_side_relays_a_socket_to_the_service(echo) -> None:
    with ServiceDoors([echo.port]) as doors:
        client = socket.socket(socket.AF_UNIX)
        client.connect(str(doors.mount_path / f"p{echo.port}.sock"))
        client.sendall(b"hi")
        assert client.recv(64) == b"echo:hi"
        client.close()
        path = doors.mount_path
    assert not path.exists()


def test_a_deep_base_directory_falls_back_to_a_short_one(tmp_path: Path) -> None:
    deep = tmp_path / ("d" * 90)
    deep.mkdir()
    doors = ServiceDoors([5432], base_dir=deep)
    try:
        assert len(str(doors.mount_path / "p65535.sock")) < 108
    finally:
        doors.close()


# --- in a sandbox ------------------------------------------------------------

_PROBE = (
    "import socket,sys;s=socket.create_connection(('127.0.0.1',{port}),timeout=5);"
    "s.sendall(b'ping');print(s.recv(64).decode())"
)


def _profile(level: TrustLevel, *caps: str) -> SandboxProfile:
    return SandboxProfile(
        trust_level=level,
        capabilities=frozenset({"exec", "fs:read:workspace", *caps}),
        ttl_seconds=600, owner="test",
    )


@pytest.mark.skipif(not _HAS_BWRAP, reason="bwrap not runnable on this host")
@pytest.mark.parametrize(
    "backend_cls, level",
    [(TrustLevel1Backend, TrustLevel.LOCAL), (TrustLevel2Backend, TrustLevel.CONTAINED)],
)
def test_the_sandbox_reaches_the_granted_service_and_nothing_else(
    backend_cls, level, echo, tmp_path: Path,
) -> None:
    backend = backend_cls(
        workspace_path=tmp_path, profile=_profile(level, f"service:{echo.port}"),
    )
    got = backend.execute(_req(["python3", "-c", _PROBE.format(port=echo.port)], (echo.port,)))
    assert (got.exit_code, got.stdout.strip()) == (0, "echo:ping")

    other = _Echo()
    try:
        refused = backend.execute(
            _req(["python3", "-c", _PROBE.format(port=other.port)], (echo.port,))
        )
        assert refused.exit_code != 0
        assert "Connection refused" in refused.stderr
    finally:
        other.close()


@pytest.mark.skipif(not _HAS_BWRAP, reason="bwrap not runnable on this host")
def test_the_command_s_exit_status_comes_through_the_relay(echo, tmp_path: Path) -> None:
    backend = TrustLevel1Backend(
        workspace_path=tmp_path, profile=_profile(TrustLevel.LOCAL, f"service:{echo.port}"),
    )
    got = backend.execute(_req(["python3", "-c", "import sys; sys.exit(7)"], (echo.port,)))
    assert got.exit_code == 7


@pytest.mark.skipif(shutil.which("runsc") is None, reason="gVisor not installed")
def test_gvisor_reaches_the_granted_service(echo, tmp_path: Path) -> None:
    backend = GVisorExecutionBackend(
        workspace_path=tmp_path,
        profile=_profile(TrustLevel.ISOLATED, f"service:{echo.port}"),
    )
    got = backend.execute(_req(["python3", "-c", _PROBE.format(port=echo.port)], (echo.port,)))
    if got.exit_code != 0 and "runsc" in got.stderr:
        pytest.skip(f"runsc cannot start here: {got.stderr.strip()[-200:]}")
    assert (got.exit_code, got.stdout.strip()) == (0, "echo:ping")


def test_a_door_can_sit_where_the_sandbox_dictates(echo, tmp_path: Path) -> None:
    """A Firecracker guest dialling the host on vsock port P reaches
    ``<vsock uds>_<P>``: the door must listen exactly there."""
    where = tmp_path / f"v.sock_{echo.port}"
    with ServiceDoors([echo.port], socket_paths={echo.port: where}):
        client = socket.socket(socket.AF_UNIX)
        client.connect(str(where))
        client.sendall(b"hi")
        assert client.recv(64) == b"echo:hi"
        client.close()
    assert not where.exists()


def test_the_micro_vm_hands_the_ports_to_its_agent(monkeypatch) -> None:
    import json

    from nazelo import microvm_channel as mvm

    sent = {}

    class _Sock:
        def sendall(self, data):
            sent.update(json.loads(data))

        def close(self):
            pass

    class _Handle:
        api_sock = __file__
        agent_token = "t"

        def alive(self):
            return True

    monkeypatch.setattr(mvm, "wait_for_api_socket", lambda *a: None)
    monkeypatch.setattr(mvm, "_connect_to_guest", lambda *a: _Sock())
    monkeypatch.setattr(
        "nazelo.backends.read_vsock_response", lambda *a, **k: (b'{"exit_code": 0}', False),
    )
    mvm.run_command(
        _Handle(), command=["true"], env=None, cwd=None, max_output_bytes=1024,
        read_deadline=0, boot_deadline=0, services=(5432,),
    )
    assert sent["services"] == [5432]


def test_backends_advertise_what_they_expose() -> None:
    for cls in (TrustLevel1Backend, TrustLevel2Backend, GVisorExecutionBackend,
                MicroVMExecutionBackend):
        assert "exposes_services" in cls.capabilities


class _Held:
    """A host service that keeps each connection open, answering every message
    with ``ack:<it>`` until the other side goes."""

    def __init__(self) -> None:
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.ended = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        conn, _ = self.sock.accept()
        with conn:
            while True:
                try:
                    data = conn.recv(1024)
                except OSError:
                    break
                if not data:
                    break
                try:
                    conn.sendall(b"ack:" + data)
                except OSError:
                    break
        self.ended.set()

    def close(self) -> None:
        self.sock.close()


def test_closing_the_doors_ends_a_connection_already_relayed() -> None:
    """A connection opened during the run and still open at teardown: once the
    doors close, neither the sandbox side nor the host service exchanges
    anything through it, and its relay threads are gone."""
    service = _Held()
    doors = ServiceDoors([service.port]).open()
    client = socket.socket(socket.AF_UNIX)
    client.settimeout(5)
    try:
        client.connect(str(doors.mount_path / f"p{service.port}.sock"))
        client.sendall(b"one")
        assert client.recv(64) == b"ack:one"           # relayed while the run lasts

        doors.close()

        assert service.ended.wait(5), "the host service still holds the connection"
        try:
            client.sendall(b"two")
            got = client.recv(64)
        except OSError:
            got = b""
        assert got == b"", got                          # nothing comes back through it
        relays = [t for t in threading.enumerate() if t.name.endswith("-relay")]
        assert not [t for t in relays if t.is_alive()], relays
    finally:
        client.close()
        service.close()
