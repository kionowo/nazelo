"""The host side of an external job run in a Linux guest VM.

Shared by the WSL2 guest (:mod:`nazelo.wsl_guest`, Windows) and the
Virtualization.framework guest (:mod:`nazelo.vz_guest`, macOS): both start one
command whose stdin receives a tar of the job and its staged inputs and whose
stdout answers with a tar of the outcome and the output
(:mod:`nazelo.external_job_guest` on the other side). Nothing the guest says is
written to the output directory before it is checked here: every file against
the SHA-256 the guest reported, nothing but regular files and directories,
POSIX relative paths only, within the disk ceiling.
"""
from __future__ import annotations

import hashlib
import io
import json
import subprocess
import tarfile
import threading
from pathlib import Path

#: Starting the VM is not the job's time: added to wall_seconds for the guest.
VM_START_SLACK_SECONDS = 120


def request_writer(stdin, plan) -> None:
    from nazelo.external_job import _staged_path, job_env_pairs

    job = plan.job
    try:
        with tarfile.open(fileobj=stdin, mode="w|") as tar:
            spec = {
                "argv": list(job.argv), "phase": job.phase, "isolation": job.isolation,
                "env": [list(pair) for pair in job_env_pairs(job.env)],
                "quotas": {k: getattr(job.quotas, k) for k in (
                    "wall_seconds", "cpu_millicores", "memory_bytes", "max_processes",
                    "max_file_bytes", "disk_bytes", "max_output_bytes")},
                "inputs": [{"name": i.name, "sha256": i.sha256,
                            "kind": "dir" if Path(i.path).is_dir() else "file",
                            "basename": Path(i.path).name} for i in job.inputs],
            }
            data = json.dumps(spec).encode()
            info = tarfile.TarInfo("job.json")
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
            for i in job.inputs:
                staged = Path(_staged_path(plan.stage, i))
                tar.add(staged, arcname=f"inputs/{i.name}"
                        + ("" if staged.is_dir() else f"/{staged.name}"))
    except (BrokenPipeError, OSError):
        pass  # the guest stopped reading; its answer (or its absence) says why
    finally:
        try:
            stdin.close()
        except OSError:
            pass


def read_reply(data: bytes, out_dir: Path, limit: int):
    """``(outcome, files)``: the guest's outcome and the output written to
    *out_dir*, each file checked against the guest's manifest."""
    from nazelo.external_job_guest import safe_relpath

    outcome, written = None, {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
        members = tar.getmembers()
        for m in members:
            if m.name == "outcome.json" and m.isfile():
                outcome = json.loads(tar.extractfile(m).read())
        if outcome is None:
            raise ValueError("the guest's answer holds no outcome.json")
        manifest = outcome.get("outputs") or {}
        total = 0
        for m in members:
            if not m.name.startswith("out/"):
                continue
            try:
                rel = safe_relpath(m.name[4:])
            except ValueError:
                raise ValueError(f"unsafe path in the guest's answer: {m.name!r}") from None
            target = out_dir.joinpath(*rel.parts)
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            if not m.isfile():
                raise ValueError(f"not a file in the guest's answer: {m.name!r}")
            total += m.size
            if total > limit:
                raise ValueError("the guest's output exceeds the disk ceiling")
            body = tar.extractfile(m).read()
            digest = hashlib.sha256(body).hexdigest()
            expected = manifest.get(rel.as_posix(), {}).get("sha256")
            if digest != expected:
                raise ValueError(f"{rel.as_posix()} does not match the guest's manifest")
            target.parent.mkdir(parents=True, exist_ok=True)
            with open(target, "xb") as f:
                f.write(body)
            written[rel.as_posix()] = {"sha256": digest, "bytes": len(body)}
        if set(written) != set(manifest):
            raise ValueError("the guest's output and its manifest differ")
    return outcome, written


def run_in_guest(plan, command: list, *, label: str, info_key: str, info: dict):
    """Run *plan* (``nazelo.external_job.plan``) by starting *command* and
    return its :class:`~nazelo.external_job.JobOutcome`, its backend reported
    as ``<label>:<guest backend>`` and *info* (with the guest's own check)
    under ``runtime_config[info_key]``. Raises ``JobRefused`` when the guest
    refused the job before anything ran."""
    from nazelo import external_job as ej

    q = plan.job.quotas
    limit = (q.disk_bytes or ej.DEFAULT_SCRATCH_BYTES) + 2 * q.max_output_bytes + (4 << 20)
    proc = subprocess.Popen(command, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    writer = threading.Thread(target=request_writer, args=(proc.stdin, plan), daemon=True)
    writer.start()
    chunks, size, too_big = [], 0, False
    errs: list = []
    # The guest's console can say much; keep its end, where a failure shows.
    err_reader = threading.Thread(
        target=lambda: errs.append(proc.stderr.read()[-(1 << 16):]), daemon=True)
    err_reader.start()
    timer = threading.Timer(q.wall_seconds + VM_START_SLACK_SECONDS, proc.kill)
    timer.start()
    try:
        while chunk := proc.stdout.read(1 << 20):
            size += len(chunk)
            if size > limit + (1 << 20):
                too_big = True
                proc.kill()
                break
            chunks.append(chunk)
        proc.wait()
    finally:
        timer.cancel()
    writer.join(5)
    err_reader.join(5)
    guest_stderr = (errs[0] if errs else b"").decode("utf-8", "replace")

    def failed(why: str):
        return ej.JobOutcome(
            status=ej.JobStatus.SANDBOX_ERROR, exit_code=-1, stdout="",
            stderr=f"[nazelo] {label} guest: {why}\n{guest_stderr}".rstrip(), signal=None,
            run_refusal=None, argv=plan.argv, lane=plan.lane.name, backend=plan.lane.backend,
            input_digests=plan.input_digests, outputs={}, enforcement=plan.enforcement,
            phase=plan.job.phase)

    if too_big:
        return failed("its answer exceeded the output ceiling")
    try:
        outcome, written = read_reply(b"".join(chunks), plan.output_dir, limit)
    except (ValueError, tarfile.TarError, json.JSONDecodeError) as exc:
        return failed(f"unusable answer (exit {proc.returncode}): {exc}")
    if "refused" in outcome:
        raise ej.JobRefused(ej.JobRefusal(outcome["refused"]),
                            f"in the {label} guest: {outcome.get('message', '')}")
    if outcome.get("input_digests") != plan.input_digests:
        return failed("it ran inputs other than the ones pinned here")
    return ej.JobOutcome(
        status=ej.JobStatus(outcome["status"]), exit_code=outcome["exit_code"],
        stdout=outcome["stdout"], stderr=outcome["stderr"], signal=outcome["signal"],
        run_refusal=outcome["run_refusal"], argv=tuple(outcome["argv"]),
        lane=plan.lane.name, backend=f"{label}:{outcome['backend']}",
        input_digests=plan.input_digests, outputs=written,
        enforcement=outcome["enforcement"], phase=plan.job.phase,
        runtime_config={**(outcome.get("runtime_config") or {}),
                        info_key: {**info, **(outcome.get("guest") or {})}},
        runner_report=outcome.get("runner_report"),
    )
