"""Service doors: a host service, reachable from a sandbox, and nothing else.

A workload under test often needs one thing on the host — its database, an
identity provider — and no network at all besides. Opening egress for it
would mean an eBPF filter (root or CAP_SYS_ADMIN), and even then the
sandbox's ``127.0.0.1`` is its own, not the host's.

A door needs neither. For each granted port the supervisor serves a Unix
socket in a private directory and relays every connection to the host's
``127.0.0.1:<port>``. The directory is bind-mounted into the sandbox, where
:mod:`nazelo._door_relay` listens on the sandbox's own ``127.0.0.1:<port>`` and
relays to the socket. The workload connects to ``localhost:5432`` as it would
anywhere; the sandbox keeps no network interface but loopback.

A door opens only for a port the signed profile grants (``service:<port>``)
and the request asks for. A port asked for and not granted refuses the run:
a missing door would otherwise surface as a connection error in a test.
"""

from __future__ import annotations

import logging
import os
import shutil
import socket
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Iterable

logger = logging.getLogger(__name__)

__all__ = [
    "RELAY_IN_SANDBOX",
    "DOORS_IN_SANDBOX",
    "ServiceDoorRefused",
    "ServiceDoors",
    "granted_service_ports",
    "requested_service_ports",
    "door_wrapped",
]

#: Where the in-sandbox relay and the doors directory are mounted.
RELAY_IN_SANDBOX = "/nazelo_door_relay.py"
DOORS_IN_SANDBOX = "/run/nazelo-doors"

_CAP_PREFIX = "service:"
_CHUNK = 65536
#: Room left for "/nazelo-doors-XXXXXXXX/p65535.sock" under 108 bytes.
_MAX_DOORS_DIR = 70


class ServiceDoorRefused(RuntimeError):
    """A service was asked for that the profile does not grant."""


def granted_service_ports(capabilities: Iterable[str]) -> frozenset[int]:
    """Ports the profile grants a door for: each ``service:<port>`` capability."""
    ports: set[int] = set()
    for cap in capabilities:
        if cap.startswith(_CAP_PREFIX):
            try:
                port = int(cap[len(_CAP_PREFIX):])
            except ValueError:
                continue
            if 0 < port < 65536:
                ports.add(port)
    return frozenset(ports)


def requested_service_ports(request: Any) -> tuple[int, ...]:
    """Ports a request asks for, from its ``services``: ints or objects with a
    ``port``. A request without the field asks for none."""
    out: list[int] = []
    for svc in getattr(request, "services", None) or ():
        port = svc if isinstance(svc, int) else getattr(svc, "port", None)
        if isinstance(port, int) and port not in out:
            out.append(port)
    return tuple(out)


def _end(pair) -> None:
    """Shut and close both sockets of a relayed pair: neither side can send or
    receive through it afterwards."""
    for sock in pair:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass


def _pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(_CHUNK)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s, how in ((dst, socket.SHUT_WR), (src, socket.SHUT_RD)):
            try:
                s.shutdown(how)
            except OSError:
                pass


class ServiceDoors:
    """The host side of the doors for one run. A context manager.

    ``ports`` are opened; ``mount_path`` is the directory to bind-mount at
    :data:`DOORS_IN_SANDBOX`. Closing stops every listener and removes it, and
    ends every connection already relayed: a door that only stopped accepting
    would leave an open pair carrying the sandbox's traffic to the host service
    after the run that was granted it.
    """

    #: How long :meth:`close` waits for the relay threads once their sockets
    #: are shut. They end at once on a shut socket; the bound is for a thread
    #: stuck in a send to a peer that stopped reading.
    JOIN_TIMEOUT_S = 2.0

    def __init__(
        self,
        ports: Iterable[int],
        *,
        base_dir: str | os.PathLike | None = None,
        socket_paths: dict[int, Path] | None = None,
    ) -> None:
        self.ports = tuple(ports)
        # Where a port's socket must sit when the sandbox dictates it — a
        # Firecracker guest dialling the host on vsock port P reaches
        # ``<vsock uds>_<P>``. Others go in the private directory.
        self._socket_paths = dict(socket_paths or {})
        # A Unix socket path is capped at 108 bytes; a deep state directory
        # would leave no room for the socket's name, so it falls back to the
        # system's temporary directory.
        if base_dir is not None and len(str(Path(base_dir).resolve())) > _MAX_DOORS_DIR:
            base_dir = None
        self._dir = Path(tempfile.mkdtemp(prefix="nazelo-doors-", dir=base_dir))
        os.chmod(self._dir, 0o700)
        self._listeners: list[socket.socket] = []
        # The socket paths this instance bound: close() removes those and no
        # other — a dictated path that was taken is someone else's socket.
        self._bound: list[Path] = []
        self._closed = threading.Event()
        # Every relayed pair and every thread, so close() can end them. Under
        # the lock: a connection accepted while close() runs is either seen
        # there or sees the door closed, never neither.
        self._lock = threading.Lock()
        # Each relayed pair, with how many of its two directions still run.
        self._pairs: dict[tuple[socket.socket, socket.socket], int] = {}
        self._threads: list[threading.Thread] = []

    @property
    def mount_path(self) -> Path:
        return self._dir

    def open(self) -> ServiceDoors:
        """Open every door, or none: one that cannot be opened (a socket path
        too long, a path taken) closes those already open and removes the
        private directory, before the error goes on — used as a context
        manager, a failed ``__enter__`` gets no ``__exit__``."""
        try:
            for port in self.ports:
                path = Path(self._socket_paths.get(port, self._dir / f"p{port}.sock"))
                listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self._listeners.append(listener)
                listener.bind(str(path))
                self._bound.append(path)
                # The sandbox may run as another uid (a mapped root); it only
                # needs to connect, and the directory itself stays private to us.
                os.chmod(path, 0o666)
                listener.listen(64)
                thread = threading.Thread(
                    target=self._serve, args=(listener, port), daemon=True,
                    name=f"nazelo-door-{port}",
                )
                self._threads.append(thread)
                thread.start()
        except BaseException:
            self.close()
            raise
        return self

    def _serve(self, listener: socket.socket, port: int) -> None:
        while not self._closed.is_set():
            try:
                client, _ = listener.accept()
            except OSError:
                return
            try:
                upstream = socket.create_connection(("127.0.0.1", port), timeout=10)
                upstream.settimeout(None)
            except OSError as exc:
                logger.warning("service door %d: host service unreachable: %s", port, exc)
                client.close()
                continue
            pair = (client, upstream)
            with self._lock:
                if self._closed.is_set():
                    _end(pair)
                    return
                self._pairs[pair] = 2
                # Finished relays are dropped as new ones start, so a long run
                # with many short connections does not keep every thread.
                self._threads = [t for t in self._threads if t.is_alive()]
                for a, b in (pair, pair[::-1]):
                    thread = threading.Thread(target=self._relay, args=(a, b, pair),
                                              daemon=True, name=f"nazelo-door-{port}-relay")
                    self._threads.append(thread)
                    thread.start()

    def _relay(self, src: socket.socket, dst: socket.socket, pair) -> None:
        _pump(src, dst)
        with self._lock:
            # The second direction to finish closes the pair; the first only
            # half-closed it, which is how a request/response exchange ends.
            left = self._pairs.get(pair)
            if left is None:
                return               # close() has ended it already
            if left > 1:
                self._pairs[pair] = left - 1
                return
            del self._pairs[pair]
        _end(pair)

    def close(self) -> None:
        self._closed.set()
        for listener in self._listeners:
            try:
                listener.close()
            except OSError:
                pass
        with self._lock:
            pairs, self._pairs = list(self._pairs), {}
            threads = list(self._threads)
        for pair in pairs:
            _end(pair)
        deadline = time.monotonic() + self.JOIN_TIMEOUT_S
        for thread in threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        stuck = [t.name for t in threads if t.is_alive()]
        if stuck:
            logger.warning("service doors: %d relay thread(s) still running after "
                           "close: %s", len(stuck), ", ".join(stuck))
        for path in self._bound:
            path.unlink(missing_ok=True)
        shutil.rmtree(self._dir, ignore_errors=True)

    def __enter__(self) -> ServiceDoors:
        return self.open()

    def __exit__(self, *exc: object) -> None:
        self.close()


def door_wrapped(inner: list[str], ports: Iterable[int]) -> list[str]:
    """*inner*, run behind the in-sandbox relay for *ports*."""
    return [
        "python3", RELAY_IN_SANDBOX, DOORS_IN_SANDBOX,
        *(str(p) for p in ports), "--", *inner,
    ]


def relay_module_path() -> Path:
    """The relay file on the host, to bind-mount at :data:`RELAY_IN_SANDBOX`."""
    from . import _door_relay

    return Path(_door_relay.__file__).resolve()


def doors_for(
    request: Any, capabilities: Iterable[str], *, no_spawn: bool = False,
) -> tuple[int, ...]:
    """The ports to open a door for, or ``()``.

    Raises :class:`ServiceDoorRefused` when the request asks for a port the
    profile does not grant, or when the profile forbids the one helper
    process the doors need inside the sandbox.
    """
    asked = requested_service_ports(request)
    if not asked:
        return ()
    granted = granted_service_ports(capabilities)
    missing = [p for p in asked if p not in granted]
    if missing:
        raise ServiceDoorRefused(
            "service port(s) "
            + ", ".join(str(p) for p in missing)
            + " requested but not granted by the profile (needs the "
            + ", ".join(f"'service:{p}'" for p in missing)
            + " capability) — refusing to run rather than hide the service"
        )
    if no_spawn:
        raise ServiceDoorRefused(
            "service doors need a relay process inside the sandbox, and the "
            "profile forbids spawning (process.allow_spawn=false)"
        )
    return asked
