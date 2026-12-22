"""External-function job contract (v1): one isolated compile, link or simulation.

The contract a caller (a simulator compiling a model's external functions,
say) writes against, independent of which backend runs it:

- ``argv`` is a fixed list of strings, never given to a shell. ``{in:NAME}``
  and ``{out}`` are the only substitutions; anything else is literal.
- every input is pinned by its SHA-256 (a file's bytes, or a directory's
  :func:`tree_digest`), copied into a staging directory naZelo owns, and
  re-hashed there. The workload reads the copy, never the caller's path.
- the filesystem is read-only except where the job may write: on Linux a
  size-bounded scratch tmpfs (``{out}`` and ``TMPDIR`` live there), copied
  into the output directory when the job ends; elsewhere the output
  directory itself.
- no network; on Linux the fixed environment :data:`JOB_ENV`.
- quotas are explicit, and a quota the lane cannot enforce is refused before
  anything runs (``quota_unenforceable``) — never silently dropped.
- provenance (input digests, resolved argv, output manifest) is collected by
  the supervisor, outside the sandbox.

On Linux the job runs under :mod:`nazelo._job_runner`, a fixed in-sandbox
supervisor: Landlock confines the job's writes to the scratch tmpfs, whose
size is ``disk_bytes``, and the runner copies ``{out}`` to the host once the
job and everything it left running are dead.

Codes are published in ``docs/REFERENCE.md`` and never reworded:
:class:`JobRefusal` (nothing ran) and :class:`JobStatus` (it ran; ``valid`` is
true only for ``ok``).
"""
from __future__ import annotations

import ctypes
import enum
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

CONTRACT_VERSION = 1

_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_PLACEHOLDER = re.compile(r"\{(in:[^{}]*|out)\}")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")

#: Inside the sandbox (Linux lane). Mirrors ``nazelo.backends.SCRATCH_MOUNT``.
SCRATCH = "/nazelo-scratch"
#: Scratch size when ``disk_bytes`` is not asked; its pages are charged to the
#: memory cgroup, so the memory ceiling bounds it as well.
DEFAULT_SCRATCH_BYTES = 1 << 30
#: The ceilings a TL3 job gets when it asks for none (TL2's own defaults).
TL3_DEFAULT_MEMORY_BYTES = 512 * 1024 * 1024
TL3_DEFAULT_CPU_MILLICORES = 1000
#: How close to the scratch ceiling counts as having reached it.
_FULL_SLACK = 64 * 1024
_RUNNER_PYTHON = "/usr/bin/python3"
_REPORT = ".nazelo-job-report.json"

#: The whole environment a Linux job sees: a value for every name of the
#: backend's execution floor, so none of them is taken from the host (a host
#: PATH can point a compiler driver at another ``as`` or ``ld``).
JOB_ENV = {
    "PATH": "/usr/bin:/bin", "HOME": f"{SCRATCH}/tmp", "TMPDIR": f"{SCRATCH}/tmp",
    "LANG": "C", "LC_ALL": "C", "LC_CTYPE": "C", "TERM": "dumb", "SHELL": "/bin/false",
}
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
#: At most this many names a job may declare (``ExternalJob.env``).
MAX_JOB_ENV = 64


def native_job_env(output_dir, system: Optional[str] = None) -> dict:
    """The whole base environment of a ``host-native`` job: every name of the
    backend's execution floor given a value, so none is taken from the host.
    The job's home and temporary directory are its output directory, the only
    place it may write."""
    system = system or platform.system()
    if system == "Windows":
        root = os.environ.get("SystemRoot", r"C:\Windows")
        path = f"{root}\\System32;{root}"
    else:
        path = "/usr/bin:/bin"
    return {"PATH": path, "HOME": str(output_dir), "TMPDIR": str(output_dir),
            "LANG": "C", "LC_ALL": "C", "LC_CTYPE": "C", "TERM": "dumb",
            "SHELL": "" if system == "Windows" else "/bin/false"}


class JobRefusal(enum.Enum):
    """Why a job was refused before anything ran."""

    #: The requested lane cannot run on this host (e.g. ``linux`` on a system
    #: with no Linux guest), or what it needs is missing here (its backend or
    #: guest, Landlock, ``/usr/bin/python3``).
    LANE_UNAVAILABLE = "lane_unavailable"
    #: ``argv`` is empty, not a list of strings, holds a NUL, names an
    #: undeclared input, or ``argv[0]`` is neither absolute nor ``{in:NAME}``.
    ARGV_INVALID = "argv_invalid"
    #: An input is missing, a symlink, not a regular file or directory, has a
    #: malformed name or digest, or is declared twice.
    INPUT_INVALID = "input_invalid"
    #: An input's bytes do not match its declared SHA-256 (checked on the
    #: staged copy the workload will read).
    INPUT_DIGEST_MISMATCH = "input_digest_mismatch"
    #: The output directory exists and is not empty, or is not a directory.
    OUTPUT_DIR_NOT_EMPTY = "output_dir_not_empty"
    #: A quota is missing, not a positive integer, or out of range.
    QUOTA_INVALID = "quota_invalid"
    #: A quota was requested that this lane cannot enforce.
    QUOTA_UNENFORCEABLE = "quota_unenforceable"
    #: ``env`` declares a malformed name or value, a ``NAZELO_`` name, a name
    #: twice, or more than :data:`MAX_JOB_ENV` names.
    ENV_INVALID = "env_invalid"


class JobStatus(enum.Enum):
    """How a job that started ended. Only ``ok`` yields a valid result."""

    OK = "ok"
    #: The workload exited non-zero; ``exit_code`` is its own.
    WORKLOAD_FAILED = "workload_failed"
    #: Killed at ``wall_seconds``.
    WALL_TIME_EXCEEDED = "wall_time_exceeded"
    #: The memory ceiling's OOM killer acted on a process of the job — the
    #: workload or a subprocess of it (a compiler's ``as``).
    MEMORY_EXCEEDED = "memory_exceeded"
    #: The process ceiling refused a fork in the job.
    PROCESS_LIMIT_EXCEEDED = "process_limit_exceeded"
    #: Killed by a signal (``signal`` says which) no ceiling accounts for.
    WORKLOAD_KILLED = "workload_killed"
    #: A file exceeded ``max_file_bytes`` (SIGXFSZ).
    FILE_SIZE_EXCEEDED = "file_size_exceeded"
    #: The job reached ``disk_bytes`` (see ``enforcement``).
    DISK_QUOTA_EXCEEDED = "disk_quota_exceeded"
    #: stdout or stderr exceeded ``max_output_bytes`` and the run was killed.
    OUTPUT_CAPTURE_EXCEEDED = "output_capture_exceeded"
    #: The output holds a symlink or a special file.
    OUTPUT_INVALID = "output_invalid"
    #: The sandbox or the in-sandbox runner failed; ``run_refusal`` carries the
    #: sandbox's code when it has one, ``stderr`` says what happened.
    SANDBOX_ERROR = "sandbox_error"


class JobRefused(Exception):
    def __init__(self, code: JobRefusal, message: str) -> None:
        super().__init__(f"[{code.value}] {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class PinnedInput:
    """A file or directory the job reads, pinned by SHA-256."""

    name: str
    path: Path
    sha256: str


@dataclass(frozen=True)
class JobQuotas:
    """Ceilings for one job. ``None`` means "not requested"."""

    wall_seconds: int
    cpu_millicores: Optional[int] = None
    memory_bytes: Optional[int] = None
    #: Ceiling on simultaneously live processes/threads in the job.
    max_processes: Optional[int] = None
    #: Ceiling on any single file the job writes (RLIMIT_FSIZE).
    max_file_bytes: Optional[int] = None
    #: Ceiling on everything the job writes, enforced in flight on Linux and
    #: in the Linux guests. The native Windows and macOS lanes refuse it: a
    #: ceiling checked only after the run is no ceiling.
    disk_bytes: Optional[int] = None
    #: Cap on captured stdout and on stderr, each.
    max_output_bytes: int = 1 << 20


@dataclass(frozen=True)
class ExternalJob:
    #: ``linux``: an ELF/Linux environment (sources compiled there, or a Linux
    #: ``.so``). ``host-native``: the host's own ABI (a ``.dll``/``.dylib``).
    lane: str
    argv: tuple
    inputs: tuple
    output_dir: Path
    quotas: JobQuotas
    #: Free-form label recorded with the outcome (``compile``, ``link``,
    #: ``simulate``); not interpreted.
    phase: str = ""
    #: On a Linux host: ``tl2`` (namespaces + cgroup, Landlock confines the
    #: job's writes) or ``tl3`` (gVisor: the job meets a user-space kernel,
    #: not the host's, and runs as nobody). Asked elsewhere, ``tl3`` is
    #: refused.
    isolation: str = "tl2"
    #: What the job's environment holds besides the lane's base (``JOB_ENV``
    #: on the linux lane, :func:`native_job_env` on host-native): ``(name,
    #: value)`` pairs (a mapping is accepted). Nothing else reaches the job;
    #: no variable is ever taken from the host's environment.
    env: tuple = ()


@dataclass
class JobOutcome:
    status: JobStatus
    exit_code: int
    stdout: str
    stderr: str
    #: Signal number that ended the workload, when one did.
    signal: Optional[int]
    #: The sandbox's own refusal code (``RunRefusal`` value) for ``sandbox_error``.
    run_refusal: Optional[str]
    argv: tuple
    lane: str
    backend: str
    input_digests: dict
    #: ``{relpath: {"sha256", "bytes"}}`` for every regular file in the output.
    outputs: dict
    #: Per requested quota: ``enforced`` (the run is stopped at the ceiling)
    #: or ``checked_after_run`` (verified when the run ends; not stopped early).
    enforcement: dict
    phase: str = ""
    contract_version: int = CONTRACT_VERSION
    runtime_config: Optional[dict] = None
    #: The in-sandbox runner's report (Linux lane), as it wrote it.
    runner_report: Optional[dict] = None

    @property
    def valid(self) -> bool:
        return self.status is JobStatus.OK


# -- digests ------------------------------------------------------------------

def file_digest(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_digest(root: Path) -> str:
    """SHA-256 of a directory: over ``relpath NUL sha256 LF`` for every regular
    file, sorted by POSIX relpath. Empty directories do not count. A symlink or
    special file anywhere raises :class:`JobRefused` (``input_invalid``)."""
    lines = []
    for rel, p in _walk_regular(root, JobRefusal.INPUT_INVALID):
        lines.append(f"{rel}\0{file_digest(p)}\n")
    return hashlib.sha256("".join(sorted(lines)).encode()).hexdigest()


def digest(path: Path) -> str:
    """The pin of *path*: :func:`file_digest` or :func:`tree_digest`."""
    st = os.lstat(path)
    if stat.S_ISDIR(st.st_mode):
        return tree_digest(path)
    if stat.S_ISREG(st.st_mode):
        return file_digest(path)
    raise JobRefused(JobRefusal.INPUT_INVALID, f"{path} is neither a regular file nor a directory")


def _walk_regular(root: Path, code):
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in list(dirnames) + filenames:
            p = Path(dirpath) / name
            st = os.lstat(p)
            if stat.S_ISDIR(st.st_mode):
                continue
            if not stat.S_ISREG(st.st_mode):
                raise JobRefused(code, f"{p} is a symlink or special file")
            yield p.relative_to(root).as_posix(), p


# -- lanes --------------------------------------------------------------------

@dataclass(frozen=True)
class Lane:
    name: str
    backend: str
    #: quota field -> "enforced" | "checked_after_run"; absent = unenforceable.
    quotas: dict
    #: max_processes the lane enforces exactly (None = any value at least the
    #: backend's fixed ceiling, ``pids_ceiling``).
    fixed_max_processes: Optional[int] = None
    pids_ceiling: Optional[int] = None
    #: Run under nazelo._job_runner (Linux): scratch tmpfs + Landlock.
    runner: bool = False
    #: Run in a Linux guest VM: "wsl2" (Windows, nazelo.wsl_guest) or "vz"
    #: (macOS, nazelo.vz_guest); "" for a lane that runs on this host.
    guest: str = ""


def _guest_module(kind: str):
    if kind == "wsl2":
        from nazelo import wsl_guest as module
    else:
        from nazelo import vz_guest as module
    return module


def _landlock_abi() -> int:
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        abi = libc.syscall(444, None, ctypes.c_size_t(0), ctypes.c_uint32(1))
    except (OSError, AttributeError, TypeError):  # TypeError: CDLL(None) on Windows
        return 0
    return abi if abi > 0 else 0


def resolve_lane(lane: str, system: Optional[str] = None,
                 isolation: str = "tl2") -> Lane:
    """The lane *lane* maps to on this host, or ``lane_unavailable``."""
    system = system or platform.system()
    if lane not in ("linux", "host-native"):
        raise JobRefused(JobRefusal.LANE_UNAVAILABLE, f"unknown lane {lane!r}")
    if isolation not in ("tl2", "tl3"):
        raise JobRefused(JobRefusal.LANE_UNAVAILABLE, f"unknown isolation {isolation!r}")
    linux_guest = lane == "linux" and {"Windows": "wsl2", "Darwin": "vz"}.get(system, "")
    if isolation == "tl3" and system != "Linux" and not linux_guest:
        raise JobRefused(JobRefusal.LANE_UNAVAILABLE,
                         f"isolation tl3 (gVisor) runs on Linux, not on {system}")
    # No max_processes at TL3: the cgroup counts the gVisor sentry's threads,
    # not the job's processes, so no ceiling on them can be promised.
    tl3_quotas = {"wall_seconds": "enforced", "cpu_millicores": "enforced",
                  "memory_bytes": "enforced", "max_file_bytes": "enforced",
                  "disk_bytes": "enforced"}
    if linux_guest:
        # The job runs in a Linux guest VM under the Linux lanes below; the
        # guest checks the pids ceiling its own TL2 enforces.
        return Lane(name=lane, backend=f"{linux_guest}_{isolation}", guest=linux_guest,
                    quotas=tl3_quotas if isolation == "tl3"
                    else {**tl3_quotas, "max_processes": "enforced"})
    if system == "Linux" and isolation == "tl3":
        return Lane(name=lane, backend="sandbox_tl3", quotas=tl3_quotas, runner=True)
    if system == "Linux":
        from nazelo.backends import _CGROUP_PIDS_MAX
        return Lane(
            name=lane, backend="sandbox_tl2",
            quotas={"wall_seconds": "enforced", "cpu_millicores": "enforced",
                    "memory_bytes": "enforced", "max_processes": "enforced",
                    "max_file_bytes": "enforced", "disk_bytes": "enforced"},
            pids_ceiling=_CGROUP_PIDS_MAX, runner=True,
        )
    if lane == "linux":
        raise JobRefused(JobRefusal.LANE_UNAVAILABLE, f"no linux lane on {system}")
    # No disk_bytes on the native lanes: neither backend can stop a write at a
    # ceiling, and a ceiling checked only after the run is no ceiling (the
    # linux lane's guests enforce it in flight).
    if system == "Windows":
        return Lane(
            name=lane, backend="sandbox_windows_appcontainer",
            quotas={"wall_seconds": "enforced", "cpu_millicores": "enforced",
                    "memory_bytes": "enforced", "max_processes": "enforced"},
            fixed_max_processes=1,
        )
    if system == "Darwin":
        return Lane(
            name=lane, backend="sandbox_macos_seatbelt",
            quotas={"wall_seconds": "enforced", "max_processes": "enforced"},
            fixed_max_processes=1,
        )
    raise JobRefused(JobRefusal.LANE_UNAVAILABLE, f"no lane on {system}")


# -- validation ---------------------------------------------------------------

_QUOTA_LIMITS = {
    "wall_seconds": 2592000, "cpu_millicores": 1 << 20, "memory_bytes": 1 << 50,
    "max_processes": 1 << 22, "max_file_bytes": 1 << 50, "disk_bytes": 1 << 50,
    "max_output_bytes": 1 << 31,
}


def _check_quotas(q: JobQuotas, lane: Lane) -> dict:
    enforcement = {}
    for name, limit in _QUOTA_LIMITS.items():
        v = getattr(q, name)
        if v is None and name not in ("wall_seconds", "max_output_bytes"):
            continue
        if isinstance(v, bool) or not isinstance(v, int) or not 0 < v <= limit:
            raise JobRefused(JobRefusal.QUOTA_INVALID,
                             f"{name} must be an integer in 1..{limit}, got {v!r}")
        if name == "max_output_bytes":
            continue
        how = lane.quotas.get(name)
        if how is None:
            raise JobRefused(JobRefusal.QUOTA_UNENFORCEABLE,
                             f"{name} cannot be enforced by {lane.backend}")
        if name == "max_processes":
            if lane.fixed_max_processes is not None and v != lane.fixed_max_processes:
                raise JobRefused(JobRefusal.QUOTA_UNENFORCEABLE,
                                 f"{lane.backend} enforces max_processes="
                                 f"{lane.fixed_max_processes} only (no child processes)")
            if lane.pids_ceiling is not None and v < lane.pids_ceiling:
                raise JobRefused(JobRefusal.QUOTA_UNENFORCEABLE,
                                 f"{lane.backend} enforces a fixed pids ceiling of "
                                 f"{lane.pids_ceiling} (NAZELO_CGROUP_PIDS_MAX); asked {v}")
        enforcement[name] = how
    return enforcement


def _check_inputs(inputs) -> dict:
    by_name = {}
    for i in inputs:
        if not isinstance(i, PinnedInput) or not _NAME.match(i.name or ""):
            raise JobRefused(JobRefusal.INPUT_INVALID, f"bad input name in {i!r}")
        if i.name in by_name:
            raise JobRefused(JobRefusal.INPUT_INVALID, f"input {i.name!r} declared twice")
        if not isinstance(i.sha256, str) or not _SHA256.match(i.sha256):
            raise JobRefused(JobRefusal.INPUT_INVALID,
                             f"input {i.name!r}: sha256 must be 64 lowercase hex digits")
        try:
            st = os.lstat(i.path)
        except OSError as exc:
            raise JobRefused(JobRefusal.INPUT_INVALID, f"input {i.name!r}: {exc}") from None
        if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
            raise JobRefused(JobRefusal.INPUT_INVALID,
                             f"input {i.name!r} is a symlink or special file")
        by_name[i.name] = i
    return by_name


def job_env_pairs(env) -> tuple:
    """*env* (pairs or a mapping) validated, as ``((name, value), ...)``."""
    pairs = tuple(env.items()) if isinstance(env, dict) else tuple(env)
    if len(pairs) > MAX_JOB_ENV:
        raise JobRefused(JobRefusal.ENV_INVALID, f"more than {MAX_JOB_ENV} names in env")
    seen = set()
    for pair in pairs:
        if not (isinstance(pair, (tuple, list)) and len(pair) == 2
                and all(isinstance(x, str) for x in pair)):
            raise JobRefused(JobRefusal.ENV_INVALID, f"env entry {pair!r} is not (name, value)")
        name, value = pair
        if not _ENV_NAME.match(name) or name.upper().startswith("NAZELO_"):
            raise JobRefused(JobRefusal.ENV_INVALID, f"env name {name!r} is not allowed")
        if "\0" in value:
            raise JobRefused(JobRefusal.ENV_INVALID, f"env {name} holds a NUL byte")
        if name in seen:
            raise JobRefused(JobRefusal.ENV_INVALID, f"env {name} is declared twice")
        seen.add(name)
    return tuple((n, v) for n, v in pairs)


def _check_argv(argv, names) -> None:
    if isinstance(argv, (str, bytes)) or not argv or \
            not all(isinstance(a, str) for a in argv):
        raise JobRefused(JobRefusal.ARGV_INVALID, "argv must be a non-empty list of strings")
    for a in argv:
        if "\0" in a:
            raise JobRefused(JobRefusal.ARGV_INVALID, "argv holds a NUL byte")
        for m in _PLACEHOLDER.finditer(a):
            tok = m.group(1)
            if tok != "out" and tok[3:] not in names:
                raise JobRefused(JobRefusal.ARGV_INVALID, f"argv names undeclared input {tok!r}")
    first = argv[0]
    if not (os.path.isabs(first) or re.fullmatch(r"\{in:[^{}]+\}", first)):
        raise JobRefused(JobRefusal.ARGV_INVALID,
                         "argv[0] must be an absolute path or {in:NAME} (no PATH lookup)")


def _check_output(out: Path) -> Path:
    out = Path(out)
    if out.is_symlink() or (out.exists() and (not out.is_dir() or any(out.iterdir()))):
        raise JobRefused(JobRefusal.OUTPUT_DIR_NOT_EMPTY,
                         f"{out} must not exist or be an empty directory")
    out.mkdir(parents=True, exist_ok=True)
    return out.resolve()


# -- staging and planning -----------------------------------------------------

@dataclass
class JobPlan:
    job: ExternalJob
    lane: Lane
    stage: Path
    output_dir: Path
    argv: tuple
    input_digests: dict
    enforcement: dict
    #: The staged copy of nazelo._job_runner (Linux lane).
    runner: Optional[Path] = None


def _stage(inputs: dict, stage: Path) -> dict:
    digests = {}
    for name, i in inputs.items():
        dst = stage / name
        if Path(i.path).is_dir():
            shutil.copytree(i.path, dst, symlinks=True)
        else:
            dst.mkdir()
            dst = dst / Path(i.path).name
            # copy, not copyfile: a pinned program keeps its execute bit.
            shutil.copy(i.path, dst, follow_symlinks=False)
        got = digest(dst)
        if got != i.sha256:
            raise JobRefused(JobRefusal.INPUT_DIGEST_MISMATCH,
                             f"input {name!r}: declared {i.sha256}, staged copy is {got}")
        digests[name] = got
        _read_only(stage / name)
    return digests


def _stage_runner(stage: Path) -> Path:
    # ".nazelo" cannot be an input name (_NAME starts alphanumeric).
    d = stage / ".nazelo"
    d.mkdir()
    dst = d / "_job_runner.py"
    shutil.copyfile(Path(__file__).with_name("_job_runner.py"), dst)
    _read_only(d)
    return dst


def _read_only(root: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        for f in filenames:
            p = Path(dirpath) / f
            mode = 0o555 if os.stat(p).st_mode & 0o111 else 0o444
            os.chmod(p, mode)
        os.chmod(dirpath, 0o555)


def _staged_path(plan_stage: Path, i: PinnedInput) -> str:
    base = plan_stage / i.name
    return str(base if Path(i.path).is_dir() else base / Path(i.path).name)


def plan(job: ExternalJob, *, system: Optional[str] = None,
         stage_parent: Optional[Path] = None) -> JobPlan:
    """Validate *job*, stage and verify its inputs, and resolve its argv.
    Raises :class:`JobRefused`; nothing has run either way."""
    lane = resolve_lane(job.lane, system, job.isolation)
    inputs = _check_inputs(job.inputs)
    _check_argv(job.argv, inputs)
    job_env_pairs(job.env)
    enforcement = _check_quotas(job.quotas, lane)
    if lane.runner and system in (None, "Linux"):
        if not os.access(_RUNNER_PYTHON, os.X_OK):
            raise JobRefused(JobRefusal.LANE_UNAVAILABLE,
                             f"the linux lane runs its supervisor with {_RUNNER_PYTHON}")
        if lane.backend == "sandbox_tl2" and _landlock_abi() < 1:
            raise JobRefused(JobRefusal.LANE_UNAVAILABLE,
                             "the linux lane confines writes with Landlock, which this "
                             "kernel does not offer")
    if lane.guest and system in (None, "Windows", "Darwin"):
        why = _guest_module(lane.guest).unavailable_reason()
        if why:
            raise JobRefused(JobRefusal.LANE_UNAVAILABLE, f"the {lane.guest} guest: {why}")
    out = _check_output(job.output_dir)
    stage = Path(tempfile.mkdtemp(prefix="nazelo-job-", dir=stage_parent))
    try:
        digests = _stage(inputs, stage)
        runner = _stage_runner(stage) if lane.runner else None
        # mkdtemp's 0700 would keep out a job that runs as another user (TL3
        # starts it as nobody); its contents are read-only already.
        os.chmod(stage, 0o555)
    except BaseException:
        cleanup_stage(stage)
        raise
    resolved = {f"in:{n}": _staged_path(stage, i) for n, i in inputs.items()}
    resolved["out"] = f"{SCRATCH}/out" if lane.runner else str(out)
    argv = tuple(_PLACEHOLDER.sub(lambda m: resolved[m.group(1)], a) for a in job.argv)
    return JobPlan(job, lane, stage, out, argv, digests, enforcement, runner)


def cleanup_stage(stage: Path) -> None:
    # Files too: Windows refuses to delete a read-only one.
    for dirpath, _, filenames in os.walk(stage):
        os.chmod(dirpath, 0o755)
        for f in filenames:
            try:
                os.chmod(os.path.join(dirpath, f), 0o644)
            except OSError:
                pass
    shutil.rmtree(stage, ignore_errors=True)


# -- execution ----------------------------------------------------------------

def _profile_for(p: JobPlan):
    from nazelo.backends import SCRATCH_CAP_PREFIX
    from nazelo.tokens import SandboxProfile, TrustLevel

    q = p.job.quotas
    caps = {"exec", "fs:read:workspace", f"fs:write:{p.output_dir}", "proc:governed"}
    # Governed: the backend lets through the execution floor and these names
    # only, and job_env() gives every one of them a value of the job's own.
    caps |= {f"env:allow:{name}" for name, _ in job_env_pairs(p.job.env)}
    if p.lane.fixed_max_processes == 1:
        caps.add("proc:no-spawn")
    if p.lane.runner:
        caps.add(f"{SCRATCH_CAP_PREFIX}{q.disk_bytes or DEFAULT_SCRATCH_BYTES}")
    tl = {"sandbox_tl2": TrustLevel.CONTAINED,
          "sandbox_tl3": TrustLevel.ISOLATED}.get(p.lane.backend, TrustLevel.LOCAL)
    memory, cpu = q.memory_bytes or 0, q.cpu_millicores or 0
    if p.lane.backend == "sandbox_tl3":
        # TL3 makes a cgroup only when a ceiling is asked: without one, the
        # scratch and the sentry would answer to nothing. TL2's defaults.
        memory = memory or TL3_DEFAULT_MEMORY_BYTES
        cpu = cpu or TL3_DEFAULT_CPU_MILLICORES
    return SandboxProfile(
        trust_level=tl, capabilities=frozenset(caps),
        ttl_seconds=q.wall_seconds + 120, owner="nazelo-external-job",
        memory_max_bytes=memory, cpu_millicores=cpu,
    )


def _default_backend(p: JobPlan, recorder):
    from nazelo.backends import GVisorExecutionBackend, TrustLevel1Backend, TrustLevel2Backend
    from nazelo.tokens import issue_token, new_execution_profile

    profile = new_execution_profile(_profile_for(p))
    cls = {"sandbox_tl2": TrustLevel2Backend,
           "sandbox_tl3": GVisorExecutionBackend}.get(p.lane.backend, TrustLevel1Backend)
    backend = cls(workspace_path=p.stage, token=issue_token(profile), profile=profile,
                  evidence_recorder=recorder)
    if not backend.is_available():
        probe = backend.probe()
        raise JobRefused(JobRefusal.LANE_UNAVAILABLE,
                         f"{p.lane.backend} is not available here: {probe.reason}")
    return backend


def job_env(p: JobPlan) -> dict:
    """The whole environment *p*'s job runs with: its lane's base, every name
    of it set, then what the job declares. Nothing comes from the host."""
    base = dict(JOB_ENV) if p.lane.runner else native_job_env(p.output_dir)
    return {**base, **dict(job_env_pairs(p.job.env))}


def _request(p: JobPlan):
    from nazelo.protocols import ExecutionRequest

    q = p.job.quotas
    if not p.lane.runner:
        return ExecutionRequest(command=list(p.argv), timeout=q.wall_seconds,
                                cwd=p.output_dir, env=job_env(p),
                                max_output_bytes=q.max_output_bytes)
    cfg = json.dumps({"scratch": SCRATCH, "host_out": str(p.output_dir),
                      "max_file_bytes": q.max_file_bytes, "report_name": _REPORT})
    return ExecutionRequest(
        command=[_RUNNER_PYTHON, "-I", "-S", str(p.runner), cfg, "--", *p.argv],
        timeout=q.wall_seconds, cwd=p.stage, env=job_env(p),
        max_output_bytes=q.max_output_bytes)


def _signal_of(exit_code: int) -> Optional[int]:
    if exit_code < -1:
        return -exit_code
    if 128 < exit_code < 128 + 65:
        return exit_code - 128
    return None


def _take_report(out: Path) -> Optional[dict]:
    """Read and remove the runner's report. Only the runner can write there:
    the job's own writes are confined to the scratch tmpfs."""
    path = out / _REPORT
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    try:
        if not stat.S_ISREG(st.st_mode) or st.st_size > 1 << 16:
            return {"setup_error": "runner report is not a small regular file"}
        report = json.loads(path.read_text(encoding="utf-8"))
        return report if isinstance(report, dict) else {"setup_error": "bad runner report"}
    except (OSError, ValueError) as exc:
        return {"setup_error": f"unreadable runner report: {exc}"}
    finally:
        path.unlink(missing_ok=True)


def _manifest(out: Path):
    files, total, bad = {}, 0, None
    try:
        for rel, p in _walk_regular(out, JobRefusal.INPUT_INVALID):
            size = os.lstat(p).st_size
            total += size
            files[rel] = {"sha256": file_digest(p), "bytes": size}
    except JobRefused as exc:
        bad = exc.message
    return files, total, bad


def _status(job, result, report, events, total, bad):
    from nazelo.protocols import RunRefusal

    if result.reason is RunRefusal.TIMEOUT:
        return JobStatus.WALL_TIME_EXCEEDED, None, None
    if result.reason is not None:
        return JobStatus.SANDBOX_ERROR, None, None
    if events.get("oom_kill"):
        return JobStatus.MEMORY_EXCEEDED, _signal_of(result.exit_code), None
    if report is not None and report.get("setup_error"):
        return JobStatus.SANDBOX_ERROR, None, f"runner: {report['setup_error']}"
    if report is None and job.lane_runner:
        return (JobStatus.SANDBOX_ERROR, _signal_of(result.exit_code),
                "runner: no report (the runner itself did not finish)")
    if result.truncated:
        return JobStatus.OUTPUT_CAPTURE_EXCEEDED, None, None
    if report is not None:
        sig, code = report.get("signal"), report.get("exit")
        if report.get("survivors_killed") is False:
            return JobStatus.SANDBOX_ERROR, sig, "runner: processes left by the job survived"
        size, used = report.get("scratch_size") or 0, report.get("scratch_used") or 0
        full = size and used + _FULL_SLACK >= size
    else:
        sig = _signal_of(result.exit_code)
        code = result.exit_code
        full = bool(job.quotas.disk_bytes and total > job.quotas.disk_bytes)
    if sig == getattr(signal, "SIGXFSZ", 25):
        return JobStatus.FILE_SIZE_EXCEEDED, sig, None
    if full:
        return JobStatus.DISK_QUOTA_EXCEEDED, sig, None
    if events.get("pids_max") and (sig is not None or code != 0):
        return JobStatus.PROCESS_LIMIT_EXCEEDED, sig, None
    if sig is not None:
        return JobStatus.WORKLOAD_KILLED, sig, None
    if code != 0:
        return JobStatus.WORKLOAD_FAILED, None, None
    if bad is not None or (report or {}).get("rejected"):
        return JobStatus.OUTPUT_INVALID, None, None
    return JobStatus.OK, None, None


def run(job: ExternalJob, *, backend_factory: Optional[Callable] = None,
        evidence_recorder=None, system: Optional[str] = None) -> JobOutcome:
    """Plan and run *job*. Raises :class:`JobRefused` when nothing ran.

    *backend_factory* replaces how the job is started (tests): it returns the
    backend for a local lane, and the command that starts the guest for a
    guest lane (:mod:`nazelo.wsl_guest`, :mod:`nazelo.vz_guest`)."""
    p = plan(job, system=system)
    if p.lane.guest:
        try:
            return _guest_module(p.lane.guest).run_in_guest(
                p, **({"command": backend_factory(p, evidence_recorder)}
                      if backend_factory else {}))
        finally:
            cleanup_stage(p.stage)
    try:
        backend = (backend_factory or _default_backend)(p, evidence_recorder)
        result = backend.execute(_request(p))
    finally:
        cleanup_stage(p.stage)

    report = _take_report(p.output_dir) if p.lane.runner else None
    outputs, total, bad = _manifest(p.output_dir)
    events = (result.runtime_config or {}).get("limit_events") or {}
    job_view = _JobView(job.quotas, p.lane.runner)
    status, sig, note = _status(job_view, result, report, events, total, bad)
    stderr = result.stderr
    for extra in (note, bad and f"output rejected: {bad}",
                  (report or {}).get("rejected") and
                  f"output rejected: {report['rejected']}"):
        if extra:
            stderr += f"\n[nazelo] {extra}"
    return JobOutcome(
        status=status, exit_code=result.exit_code, stdout=result.stdout, stderr=stderr,
        signal=sig, run_refusal=result.reason.value if result.reason else None,
        argv=p.argv, lane=p.lane.name, backend=result.backend_name,
        input_digests=p.input_digests, outputs=outputs, enforcement=p.enforcement,
        phase=job.phase, runtime_config=result.runtime_config, runner_report=report,
    )


@dataclass(frozen=True)
class _JobView:
    quotas: JobQuotas
    lane_runner: bool
