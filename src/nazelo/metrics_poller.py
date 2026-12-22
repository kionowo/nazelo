"""Periodic poller that enriches sandbox state files with cgroup/proc metrics.

Reads ``/proc/<pid>/stat`` and cgroup v2 files (``cpu.stat``,
``memory.current``, ``io.stat``) for each active sandbox, then atomically
rewrites the state file with a ``metrics`` sub-object.  All reads are
best-effort — missing files produce ``null`` values.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import stat as _stat
import threading
import uuid
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

# Cross-platform advisory locking on the sibling ``.lock`` file. POSIX uses
# flock; Windows has no ``fcntl`` module at all, so it uses ``msvcrt.locking``
# on the first byte instead. Same protocol either way — only the syscall
# differs.
#
# This is not a Windows nicety. Importing the POSIX-only module at module scope
# made ``nazelo.metrics_poller`` — and therefore ``nazelo.backends``, which imports
# it — unimportable on Windows. Consumers catch that ImportError and fall back
# to stubs reporting "nazelo is not installed", so an INSTALLED nazelo looked
# absent and eighteen tests failed with a message naming the wrong
# problem.
_LOCK_TIMEOUT_S: float = float(os.environ.get("NAZELO_METRICS_LOCK_TIMEOUT_S", "10"))
_LOCK_POLL_S: float = float(os.environ.get("NAZELO_METRICS_LOCK_POLL_S", "0.05"))

try:
    import fcntl as _fcntl

    def _lock_exclusive(fh, *, blocking: bool = True) -> None:
        flags = _fcntl.LOCK_EX if blocking else _fcntl.LOCK_EX | _fcntl.LOCK_NB
        _fcntl.flock(fh.fileno(), flags)

    def _unlock(fh) -> None:
        _fcntl.flock(fh.fileno(), _fcntl.LOCK_UN)

except ImportError:  # Windows
    import errno as _errno
    import msvcrt as _msvcrt
    import time as _time

    # Errnos meaning "held by someone else" — transient, worth retrying.
    # Anything else is a real error and must surface at once rather than spin.
    _CONTENTION = frozenset(
        e for e in (
            getattr(_errno, "EACCES", None),
            getattr(_errno, "EDEADLK", None),
            getattr(_errno, "EDEADLOCK", None),
            36,  # Windows EDEADLOCK, if the errno alias is absent
        )
        if e is not None
    )

    def _lock_exclusive(fh, *, blocking: bool = True) -> None:
        """Lock the first byte, polling when a blocking lock is asked for.

        ``msvcrt``'s own blocking mode (``LK_LOCK``) retries on EVERY error, so
        a permanent failure becomes a permanent hang. Polling the non-blocking
        lock against a deadline keeps a stuck lock BOUNDED, and raises
        ``TimeoutError`` — an ``OSError`` subclass, so the callers that already
        handle ``OSError`` need no change.
        """
        deadline = _time.monotonic() + max(0.0, _LOCK_TIMEOUT_S)
        while True:
            try:
                fh.seek(0)
                _msvcrt.locking(fh.fileno(), _msvcrt.LK_NBLCK, 1)
                return
            except OSError as exc:
                if not blocking or exc.errno not in _CONTENTION:
                    raise
                if _time.monotonic() >= deadline:
                    raise TimeoutError(
                        f"metrics state lock not acquired within {_LOCK_TIMEOUT_S}s "
                        "(region held by another owner)"
                    ) from exc
                _time.sleep(_LOCK_POLL_S)

    def _unlock(fh) -> None:
        fh.seek(0)
        _msvcrt.locking(fh.fileno(), _msvcrt.LK_UNLCK, 1)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


DEFAULT_STATE_DIR: Optional[str] = None
"""``None``: the state directory is :func:`default_state_dir`, on the host.

It was ``.nazelo/sandboxes`` under the workspace, and the workspace is mounted
read-write into a ``dev`` or ``ci`` sandbox. The workload could therefore write
``<id>.json`` itself, and a later ``sudo nazelo recover`` acted on what it said
— ``ip link del eth0``, ``iptables -D FORWARD`` — as root. State a workload can
reach is state it can forge, so it never lives under the workspace now."""


class StateDirRefused(ValueError):
    """A state directory naZelo will not keep sandbox state in: inside the
    workspace the sandbox is given, not absolute, or open to another user."""


def default_state_dir() -> Path:
    """Where sandbox state lives when the caller names no directory.

    ``NAZELO_STATE_DIR`` when set (absolute); else ``/run/nazelo/sandboxes``
    for root, which is where the privileged sandboxes (network namespaces,
    eBPF filters) and ``sudo nazelo recover`` both look, and which a reboot
    clears together with the resources it records; else
    ``$XDG_STATE_HOME/nazelo/sandboxes`` (``~/.local/state`` by default).
    """
    forced = os.environ.get("NAZELO_STATE_DIR", "").strip()
    if forced:
        return Path(forced)
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None and geteuid() == 0:
        return Path("/run/nazelo/sandboxes")
    xdg = os.environ.get("XDG_STATE_HOME", "").strip()
    # The XDG specification ignores a relative value, and so does this.
    base = Path(xdg) if xdg and os.path.isabs(xdg) else Path.home() / ".local" / "state"
    return base / "nazelo" / "sandboxes"


def check_state_dir_trusted(path: Path) -> Optional[str]:
    """Why *path* cannot be trusted to hold state this process wrote, or
    ``None`` when it can: a real directory (not a link), owned by this user,
    and writable by no one else. Otherwise another user — or a workload — could
    have put a state file there, and recovery acts on a state file as if this
    user had written it.
    """
    try:
        st = os.lstat(path)
    except OSError as exc:
        return f"cannot inspect {path}: {exc}"
    if not _stat.S_ISDIR(st.st_mode):
        return f"{path} is not a directory (a link is refused too)"
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None and st.st_uid != geteuid():
        return f"{path} is owned by uid {st.st_uid}, not by this user ({geteuid()})"
    if geteuid is not None and st.st_mode & 0o022:
        return (f"{path} is writable by its group or by others "
                f"(mode {oct(st.st_mode & 0o777)})")
    return None


def resolve_state_dir(workspace_path: Optional[Path],
                      state_dir: "Optional[str | os.PathLike]" = DEFAULT_STATE_DIR) -> Path:
    """Return (and create, ``0700``) the sandbox state directory.

    *state_dir* ``None`` is :func:`default_state_dir`. A directory given must be
    absolute: a relative one used to be taken under the workspace, which is the
    hole :data:`DEFAULT_STATE_DIR` describes. One inside *workspace_path*, or
    containing it, is refused for the same reason, and so is one another user
    can write. Raises :class:`StateDirRefused` with the sentence to show.
    """
    path = default_state_dir() if state_dir is None else Path(state_dir)
    if not path.is_absolute():
        raise StateDirRefused(
            f"state directory {str(path)!r} is relative. It used to be taken under "
            "the workspace, which a dev or ci sandbox can write: give an absolute "
            "path outside the workspace, or none for the default "
            f"({default_state_dir()}).")
    resolved = path.resolve()
    if workspace_path is not None:
        workspace = Path(workspace_path).resolve()
        if resolved.is_relative_to(workspace) or workspace.is_relative_to(resolved):
            raise StateDirRefused(
                f"naZelo's state directory {resolved} is inside the workspace "
                f"{workspace} (or contains it), where the sandbox could forge it. "
                "Choose a narrower workspace, or set NAZELO_STATE_DIR to a directory "
                "outside it.")
    # The parents with the default mode; the directory itself private, whatever
    # the umask.
    resolved.parent.mkdir(parents=True, exist_ok=True)
    try:
        resolved.mkdir(mode=0o700)
    except FileExistsError:
        pass
    why = check_state_dir_trusted(resolved)
    if why is not None:
        raise StateDirRefused(f"refusing the state directory: {why}")
    return resolved


def check_state_file_trusted(path: Path) -> Optional[str]:
    """Why the state file *path* cannot be trusted, or ``None``: its directory
    must pass :func:`check_state_dir_trusted`, and the file itself be a regular
    file (not a link) owned by this user and writable by no one else."""
    why = check_state_dir_trusted(path.parent)
    if why is not None:
        return why
    try:
        st = os.lstat(path)
    except OSError as exc:
        return f"cannot inspect {path}: {exc}"
    if not _stat.S_ISREG(st.st_mode):
        return f"{path} is not a regular file (a link is refused too)"
    geteuid = getattr(os, "geteuid", None)
    if geteuid is not None and st.st_uid != geteuid():
        return f"{path} is owned by uid {st.st_uid}, not by this user ({geteuid()})"
    if geteuid is not None and st.st_mode & 0o022:
        return f"{path} is writable by its group or by others"
    return None

DEFAULT_CGROUP_PREFIX = "nazelo"
"""Default cgroup name prefix (produces ``/sys/fs/cgroup/{prefix}-{sandbox_id}/``)."""


def _cgroup_root() -> str:
    """As the backends make them (``NAZELO_CGROUP_ROOT``)."""
    return os.environ.get("NAZELO_CGROUP_ROOT") or "/sys/fs/cgroup"


def _read_proc_alive(pid: int) -> bool:
    """Return True if ``/proc/<pid>/stat`` exists (process alive)."""
    try:
        return Path(f"/proc/{pid}/stat").exists()
    except OSError:
        return False


def _read_cgroup_cpu(sandbox_id: str, cgroup_prefix: str = DEFAULT_CGROUP_PREFIX) -> Optional[int]:
    """Read ``usage_usec`` from cgroup v2 ``cpu.stat``."""
    path = Path(f"{_cgroup_root()}/{cgroup_prefix}-{sandbox_id}/cpu.stat")
    try:
        text = path.read_text(encoding="utf-8")
        for line in text.splitlines():
            if line.startswith("usage_usec"):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    return None


def _read_cgroup_memory(
    sandbox_id: str, cgroup_prefix: str = DEFAULT_CGROUP_PREFIX,
) -> Optional[int]:
    """Read ``memory.current`` from cgroup v2."""
    path = Path(f"{_cgroup_root()}/{cgroup_prefix}-{sandbox_id}/memory.current")
    try:
        return int(path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None


def _read_cgroup_io(
    sandbox_id: str, cgroup_prefix: str = DEFAULT_CGROUP_PREFIX,
) -> tuple[Optional[int], Optional[int]]:
    """Read ``io.stat`` and sum read/write bytes across all devices."""
    path = Path(f"{_cgroup_root()}/{cgroup_prefix}-{sandbox_id}/io.stat")
    try:
        text = path.read_text(encoding="utf-8")
        total_read = 0
        total_write = 0
        for line in text.splitlines():
            for token in line.split():
                if token.startswith("rbytes="):
                    total_read += int(token.split("=")[1])
                elif token.startswith("wbytes="):
                    total_write += int(token.split("=")[1])
        return total_read, total_write
    except (OSError, ValueError):
        return None, None


def _without_path(obj: Any, dotted_path: str) -> Any:
    """Return a deep copy of *obj* with the value at *dotted_path* removed.

    *dotted_path* is a ``.``-separated key path into nested dicts
    (``"metrics.polled_at"`` drops ``obj["metrics"]["polled_at"]``; a single
    segment like ``"polled_at"`` drops the root key). Missing intermediate keys
    are a no-op — the copy is returned unchanged.
    """
    import copy

    clone = copy.deepcopy(obj)
    parts = dotted_path.split(".")
    cur = clone
    for segment in parts[:-1]:
        if not isinstance(cur, dict) or segment not in cur:
            return clone
        cur = cur[segment]
    if isinstance(cur, dict):
        cur.pop(parts[-1], None)
    return clone


@contextlib.contextmanager
def _lock_state_file(state_file: Path) -> "Iterator[Any]":
    """Acquire an exclusive file lock for a sandbox state file.

    Context manager that opens the ``.json.lock`` companion file, takes an
    exclusive ``flock``, and yields the open handle. The handle is always
    closed (and the lock released) on exit — including when ``flock``
    itself raises, so the file handle is never leaked.
    """
    lock_path = state_file.with_suffix(".json.lock")
    fh = open(lock_path, "w", encoding="utf-8")
    try:
        _lock_exclusive(fh)
    except OSError:
        fh.close()
        raise
    try:
        yield fh
    finally:
        try:
            _unlock(fh)
        finally:
            fh.close()


def _atomic_write_json(
    path: Path, data: Any, *, allow_create: bool = True,
    skip_if_unchanged_except: Optional[str] = None,
) -> None:
    """Write JSON atomically via write-then-rename with file locking.

    *allow_create* ``False`` makes this an update-only write: if the state file
    no longer exists (the sandbox was torn down), the write is skipped rather
    than recreating it. The metrics poller passes ``False`` so an in-flight poll
    cannot resurrect a state file ``_remove_state`` just deleted — a phantom
    "running" sandbox with a dead pid. The check runs **under the lock**, and
    ``_remove_state`` takes the same lock before unlinking, so removal and write
    are serialized: the exists-check is the generation guard.

    *skip_if_unchanged_except* is a ``.``-separated DOTTED PATH into the payload
    (e.g. ``"metrics.polled_at"``): the value at that path is excluded from the
    changed-since-last-write comparison, so a write that only bumps a sampling
    timestamp is skipped. A single segment (``"polled_at"``) targets a root key.

    The ``.json.lock`` companion is intentionally *not* unlinked here. A lock
    file is tied to the lifecycle of the resource it protects, not to a single
    write: there is exactly one lock per active sandbox, reused across every
    poll, and it is removed when the sandbox's state file is removed
    (``backends._remove_state``). Unlinking it per-write would churn the inode
    and — more importantly — break mutual exclusion, since a concurrent
    acquirer that ``open()``s the same path after the unlink gets a fresh inode
    and an independent ``flock``. Crash-orphaned locks are swept by
    :meth:`SandboxMetricsPoller._cleanup_stale_locks`.
    """
    with _lock_state_file(path):
        if not allow_create and not path.exists():
            # The sandbox was torn down while this update was in flight —
            # recreating the file would resurrect a dead sandbox. Skip.
            return
        try:
            current = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            current = {}
        merged = {**current, **data}
        # Skip the write when nothing changed but the sampling timestamp: at a
        # steady state the poller would otherwise churn the inode every interval
        # (and, on many state files, do a lot of pointless I/O) writing an
        # identical payload with only a new *skip_if_unchanged_except* value.
        #
        # *skip_if_unchanged_except* is a DOTTED PATH into the payload
        # (e.g. ``"metrics.polled_at"``). Comparing at the root — as an earlier
        # version did — never excluded the nested timestamp, so the compared
        # dicts always differed on ``metrics`` and every poll rewrote the file.
        if skip_if_unchanged_except is not None:
            a = _without_path(merged, skip_if_unchanged_except)
            b = _without_path(current, skip_if_unchanged_except)
            if a == b:
                return
        suffix = uuid.uuid4().hex[:8]
        tmp_path = path.with_suffix(f".{suffix}.tmp")
        try:
            # 0600 whatever the umask: recovery refuses a state file another
            # user could have written, and Ubuntu's default umask (002) would
            # otherwise make every one of them group-writable.
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as out:
                out.write(json.dumps(merged, indent=2))
            os.replace(tmp_path, path)
        except OSError:
            logger.debug("Failed to write metrics to %s", path, exc_info=True)
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass


# ---------------------------------------------------------------------------
# Poller
# ---------------------------------------------------------------------------


class SandboxMetricsPoller:
    """Periodically enriches sandbox state files with cgroup/proc metrics."""

    def __init__(
        self,
        workspace_path: Path,
        poll_interval_seconds: float = 2.0,
        state_dir: str = DEFAULT_STATE_DIR,
        cgroup_prefix: str = DEFAULT_CGROUP_PREFIX,
    ) -> None:
        self._workspace_path = workspace_path.resolve()
        self._poll_interval = poll_interval_seconds
        self._state_dir = state_dir
        self._cgroup_prefix = cgroup_prefix
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def workspace_path(self) -> Path:
        return self._workspace_path

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._poll_loop,
            name=f"sandbox-metrics-poller-{self._workspace_path.name}",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)
            self._thread = None

    def _poll_loop(self) -> None:
        # The same directory the backends write, by the same rule: never under
        # the workspace, where a sandbox could plant the files this rewrites.
        try:
            state_dir = resolve_state_dir(self._workspace_path, self._state_dir)
        except (StateDirRefused, OSError) as exc:
            logger.warning("metrics poller for %s not started: %s",
                           self._workspace_path, exc)
            return
        while not self._stop_event.is_set():
            self._poll_once(state_dir)
            self._stop_event.wait(timeout=self._poll_interval)

    def _poll_once(self, state_dir: Path) -> None:
        if not state_dir.is_dir():
            return

        self._cleanup_stale_locks(state_dir)

        for state_file in state_dir.glob("*.json"):
            if state_file.name.endswith(".tmp") or state_file.name.endswith(".lock"):
                continue
            try:
                payload = json.loads(state_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue

            pid = payload.get("pid")
            sandbox_id = payload.get("sandbox_id")
            if not sandbox_id:
                continue

            if pid is not None and not _read_proc_alive(pid):
                continue

            cpu_usage_us = _read_cgroup_cpu(sandbox_id, self._cgroup_prefix)
            memory_bytes = _read_cgroup_memory(sandbox_id, self._cgroup_prefix)
            io_read, io_write = _read_cgroup_io(sandbox_id, self._cgroup_prefix)

            metrics_update = dict(payload)
            metrics_update["metrics"] = {
                "cpu_usage_us": cpu_usage_us,
                "memory_bytes": memory_bytes,
                "io_read_bytes": io_read,
                "io_write_bytes": io_write,
                "polled_at": datetime.now(timezone.utc).isoformat(),
            }

            # Update-only: never recreate a state file teardown just removed.
            # Skip the write entirely when only the sampling timestamp changed —
            # the timestamp lives at the NESTED path ``metrics.polled_at``.
            _atomic_write_json(
                state_file, metrics_update, allow_create=False,
                skip_if_unchanged_except="metrics.polled_at",
            )

    def _cleanup_stale_locks(self, state_dir: Path) -> None:
        """Remove orphaned ``*.json.lock`` files left behind by crashes.

        A lock is orphaned when its ``*.json`` state file is gone. But an age
        heuristic can still race a lock a writer holds *right now*, deleting it
        out from under an in-flight write. Instead, acquire the lock
        non-blocking (``flock``): a lock nobody holds is grabbed instantly and
        can be removed; a held lock fails the acquire and is skipped. The state
        file is re-checked while holding the lock, so a sandbox that reappeared
        between the glob and the acquire is not clobbered.
        """
        for lock_file in state_dir.glob("*.json.lock"):
            state_file = lock_file.with_suffix("")  # strip ".lock" → "<name>.json"
            if state_file.exists():
                continue
            try:
                fh = open(lock_file, "w", encoding="utf-8")
            except OSError:
                continue
            try:
                try:
                    _lock_exclusive(fh, blocking=False)
                except OSError:
                    continue  # a writer holds it — not orphaned, leave it
                # We own the lock. Re-check under it: only delete if the state
                # file is still absent (no sandbox reappeared).
                if not state_file.exists():
                    try:
                        lock_file.unlink(missing_ok=True)
                    except OSError:
                        logger.debug("Could not remove stale lock %s", lock_file,
                                     exc_info=True)
                _unlock(fh)
            finally:
                fh.close()


# ---------------------------------------------------------------------------
# Workspace-keyed poller registry
# ---------------------------------------------------------------------------

_poller_registry: dict[Path, SandboxMetricsPoller] = {}
_global_lock = threading.Lock()


def start_global_poller(
    workspace_path: Path,
    state_dir: str = DEFAULT_STATE_DIR,
    cgroup_prefix: str = DEFAULT_CGROUP_PREFIX,
) -> SandboxMetricsPoller:
    """Start a :class:`SandboxMetricsPoller` for *workspace_path*."""
    resolved = workspace_path.resolve()
    with _global_lock:
        existing = _poller_registry.get(resolved)
        if existing is not None:
            return existing
        poller = SandboxMetricsPoller(
            resolved, state_dir=state_dir, cgroup_prefix=cgroup_prefix,
        )
        poller.start()
        _poller_registry[resolved] = poller
        return poller


def stop_poller(workspace_path: Path) -> None:
    """Stop and remove the poller for *workspace_path*, if any."""
    resolved = workspace_path.resolve()
    with _global_lock:
        poller = _poller_registry.pop(resolved, None)
    if poller is not None:
        poller.stop()


def stop_all_pollers() -> None:
    """Stop all running pollers."""
    with _global_lock:
        pollers = list(_poller_registry.values())
        _poller_registry.clear()
    for poller in pollers:
        poller.stop()
