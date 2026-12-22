"""TL1 native execution, sharing naZelo's token and evidence lifecycle.

Native mechanisms implement LOCAL only. Unsupported signed policy is refused
before sandbox.create, rather than silently projected onto a weaker policy.
"""
from __future__ import annotations

import math
import os
import platform
import shutil
from pathlib import Path

from nazelo.protocols import ExecutionResult, RunRefusal, VerificationStatus


def _policy_refusal(backend):
    profile = backend._profile_template
    caps = profile.capabilities
    if "proc:observe-spawn" in caps:
        return "Native TL1 cannot provide enforcer-observed spawn denial; use Linux."
    if any(c == "egress" or c.startswith(("egress:", "service:")) for c in caps) \
            or profile.network_rules:
        return ("Native TL1 currently enforces deny-all networking; "
                "requested egress/services require Linux.")
    if backend._l7_policy or backend._jaq_tick:
        return "Native TL1 cannot enforce L7 or live JAQ policy; use Linux."
    if "fs:no-default-binds" in caps:
        return "Native TL1 needs OS runtime read access and cannot enforce fs:no-default-binds."
    if platform.system() == "Darwin" and (profile.memory_max_bytes or profile.cpu_millicores):
        return ("Seatbelt cannot enforce aggregate CPU/memory quotas; "
                "use a resource-isolated backend.")
    return None


def probe_native(backend):
    """Measure a real sandbox start, including the requested job limits."""
    refusal = _policy_refusal(backend)
    if refusal:
        return False, refusal
    try:
        if platform.system() == "Darwin":
            from nazelo.platform_backends import run_seatbelt
            result = run_seatbelt(
                ["/usr/bin/true"], cwd=Path("/"), env={"PATH": "/usr/bin:/bin"},
                read_paths={Path("/usr/bin/true")}, write_paths=set(),
                timeout=5, max_output_bytes=4096,
            )
        elif platform.system() == "Windows":
            from nazelo._windows_appcontainer import run_appcontainer
            root = Path(os.environ["SystemRoot"])
            result = run_appcontainer(
                [str(root / "System32" / "cmd.exe"), "/d", "/c", "exit", "0"],
                cwd=root, env={"SystemRoot": str(root)}, read_paths=set(),
                write_paths=set(), timeout=5, max_output_bytes=4096,
                memory_max_bytes=backend._profile_template.memory_max_bytes,
                cpu_millicores=backend._profile_template.cpu_millicores,
                no_spawn=True,
            )
        else:
            return False, "Native TL1 requires macOS or Windows."
        ok = (result["exit_code"] == 0 and not result["timed_out"]
              and not result["truncated"] and not result["cleanup_errors"])
        return ok, ("Native sandbox start measured successfully." if ok else str(result))
    except Exception as exc:
        return False, f"Native sandbox could not start: {type(exc).__name__}: {exc}"


def execute_native(backend, request, timeout):
    from nazelo.backends import (
        _check_fs_access,
        _emit_evidence,
        _final_verification_status,
        _tokenize_command,
        _validate_extra_bind_paths,
        build_sandbox_env,
        new_execution_profile,
        no_spawn,
        parse_env_allow,
        token_covers_duration,
        verify_token,
    )

    if isinstance(timeout, bool) or not math.isfinite(timeout) or not 0 < timeout <= 2592000:
        raise ValueError("Native timeout must be finite and between 0 and 30 days")
    cap = request.max_output_bytes
    if cap is None:
        from nazelo.backends import _MAX_OUTPUT_BYTES
        cap = _MAX_OUTPUT_BYTES
    if isinstance(cap, bool) or not isinstance(cap, int) or cap < 1:
        raise ValueError("max_output_bytes must be a positive integer")
    refusal = _policy_refusal(backend)
    if request.services:
        refusal = "Native TL1 has no service doors; use a supported Linux backend."
    if refusal:
        raise PermissionError(refusal)
    profile = new_execution_profile(backend._profile_template)
    _, _, reads, writes = _check_fs_access(profile.capabilities, request, backend._workspace_path)
    _validate_extra_bind_paths(profile.extra_bind_paths, reads)
    cwd = Path(request.cwd or backend._workspace_path).resolve(strict=True)
    # Native backends have no implicit /tmp grant.
    if not any(cwd == p or p in cwd.parents for p in reads):
        raise PermissionError("Native cwd must be inside an explicit filesystem read grant")
    env = build_sandbox_env(request, env_allow=parse_env_allow(profile.capabilities))
    command = _tokenize_command(request)
    if not command or any(not isinstance(a, str) or "\0" in a for a in command):
        raise ValueError("command must contain non-NUL string arguments")
    program = shutil.which(command[0], path=env.get("PATH"))
    if program is None:
        candidate = cwd / command[0]
        program = str(candidate) if candidate.is_file() else None
    if program is None:
        raise FileNotFoundError(command[0])
    command[0] = str(Path(program).resolve(strict=True))
    # The executable itself must be granted or part of the OS runtime floor.
    program_path = Path(command[0])
    runtime_roots = ([Path("/usr/bin"), Path("/bin"), Path("/sbin"), Path("/System")]
                     if platform.system() == "Darwin" else [Path(os.environ["SystemRoot"])])
    if not any(program_path == p or p in program_path.parents for p in reads | set(runtime_roots)):
        raise PermissionError("Executable is outside filesystem read grants and the OS runtime")
    if platform.system() == "Windows" and isinstance(request.command, str):
        raise ValueError("Native Windows execution requires an argv list; string parsing is POSIX")
    details = {"sandbox_id": profile.sandbox_id, "trust_level": 1,
               "owner": profile.owner, "capabilities": sorted(profile.capabilities),
               "backend": backend.backend_name, "network_isolated": True,
               "read_paths": sorted(map(str, reads)), "write_paths": sorted(map(str, writes))}
    _emit_evidence(backend._verifier, "sandbox.create", details)
    reason = None

    def revalidate_authority():
        if not verify_token(backend._token) or not token_covers_duration(backend._token, timeout):
            raise PermissionError(
                "Capability token expired or cannot cover runtime after native setup")

    try:
        if platform.system() == "Darwin":
            from nazelo.platform_backends import run_seatbelt
            outcome = run_seatbelt(command, cwd=cwd, env=env, read_paths=reads,
                                   write_paths=writes, timeout=timeout, max_output_bytes=cap,
                                   before_resume=revalidate_authority)
        else:
            from nazelo._windows_appcontainer import run_appcontainer
            outcome = run_appcontainer(
                command, cwd=cwd, env=env, read_paths=reads, write_paths=writes,
                timeout=timeout, max_output_bytes=cap,
                memory_max_bytes=profile.memory_max_bytes,
                cpu_millicores=profile.cpu_millicores, no_spawn=no_spawn(profile.capabilities),
                before_resume=revalidate_authority,
            )
        code = outcome["exit_code"]
        if outcome["cleanup_errors"]:
            reason = RunRefusal.TEARDOWN_DEGRADED
        elif outcome.get("failure"):
            reason = RunRefusal.SPAWN_FAILED
        elif outcome["timed_out"]:
            reason = RunRefusal.TIMEOUT
        if reason is not None:
            code = -1
        _emit_evidence(backend._verifier, "sandbox.exec", {
            **details, "exit_code": code, "reason": reason.value if reason else None,
            "command": command, "cwd": str(cwd),
            "truncated": outcome["truncated"], "runtime": outcome["runtime"],
        })
        return ExecutionResult(
            command=str(request.command), exit_code=code, stdout=outcome["stdout"],
            stderr=outcome["stderr"] + ("\n" + "\n".join(outcome["cleanup_errors"])
                                        if outcome["cleanup_errors"] else ""),
            backend_name=backend.backend_name,
            verification_status=(VerificationStatus.ERROR if reason or outcome["truncated"]
                                 else _final_verification_status(request, code)),
            reason=reason, truncated=outcome["truncated"], runtime_config=outcome["runtime"],
        )
    except Exception as exc:
        reason = RunRefusal.SPAWN_FAILED if isinstance(exc, OSError) else RunRefusal.RUN_ERRORED
        return ExecutionResult(command=str(request.command), exit_code=-1, stdout="",
                               stderr=str(exc), backend_name=backend.backend_name,
                               verification_status=VerificationStatus.ERROR, reason=reason)
    finally:
        _emit_evidence(backend._verifier, "sandbox.destroy", {
            **details, "reason": reason.value if reason else None,
        })
