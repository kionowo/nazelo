"""Standalone CLI for nazelo.

Provides direct access to multi-tier sandboxed execution, with no
orchestrator in front of it.

Usage:
    nazelo run -c exec -c fs:read:workspace "echo hello"
    nazelo run --trust-level 2 -c exec -c fs:read:workspace "ls -la"
    nazelo backends
    nazelo token issue --owner ci-bot --trust-level 3
    nazelo info
    nazelo recover --list
"""

from __future__ import annotations

import dataclasses
import json
import platform
import shutil
import sys
from datetime import datetime
from pathlib import Path

import click

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_TRUST_LEVEL_LABELS = {
    1: ("LOCAL",
        {"Darwin": "sandbox-exec", "Windows": "AppContainer"}.get(platform.system(), "bwrap"),
        "OS-native containment (bubblewrap, Seatbelt or AppContainer)"),
    2: ("CONTAINED", "unshare", "Linux namespace isolation (PID, net, mount)"),
    3: ("ISOLATED", "runsc", "User-space kernel via gVisor"),
    4: ("HARDENED", "firecracker", "Hardware microVM via Firecracker"),
}


def _parse_size(text: str) -> int:
    """Bytes from ``512M``, ``4G``, ``1.5G`` or a plain byte count.

    Returns 0 for an empty string, which means "no ceiling asked for". Raises
    ``ValueError`` with the sentence to show the operator — a size that cannot
    be read must stop the run, never quietly become no limit.
    """
    text = text.strip()
    if not text:
        return 0
    units = {"K": 1024, "M": 1024 ** 2, "G": 1024 ** 3, "T": 1024 ** 4}
    scale = 1
    if text[-1:].upper() in units:
        scale = units[text[-1].upper()]
        text = text[:-1]
    try:
        value = float(text)
    except ValueError:
        raise ValueError(
            "--memory-max takes a size such as 512M, 4G or a byte count"
        ) from None
    if value <= 0:
        raise ValueError("--memory-max must be greater than zero")
    return int(value * scale)


def _parse_cores(text: str) -> int:
    """Thousandths of a core from ``1``, ``2.5`` or ``0.5``.

    Returns 0 for an empty string. Thousandths because that is what a cgroup
    quota and an OCI spec are both derived from, and a caller should write the
    number of cores they mean.
    """
    text = text.strip()
    if not text:
        return 0
    try:
        value = float(text)
    except ValueError:
        raise ValueError("--cpu takes a number of cores such as 1 or 2.5") from None
    if value <= 0:
        raise ValueError("--cpu must be greater than zero")
    return max(1, int(round(value * 1000)))


#: What a domain in ``--allow`` may look like: labels of letters, digits and
#: hyphens, dot-separated. Anything else is not guessed at.
_DOMAIN_LABEL = "abcdefghijklmnopqrstuvwxyz0123456789-"


def _parse_allow(rule_str: str) -> list:
    """The NetworkRules one ``--allow`` stands for, or a usage error that says
    what was wrong with it.

    It raised from deep inside: ``port:abc`` was an ``int()`` traceback, and
    ``example.com/x1`` (a slash and a digit, so "a CIDR") a traceback from
    ``ipaddress``. Each form is checked here and refused in a sentence.
    """
    import ipaddress

    from nazelo.network_rules import PRESETS, NetworkRule, get_preset

    text = rule_str.strip()
    if text.startswith("preset:"):
        name = text.split(":", 1)[1]
        try:
            return list(get_preset(name))
        except KeyError:
            raise click.BadParameter(
                f"unknown network preset {name!r}; available: "
                + ", ".join(sorted(PRESETS)), param_hint="--allow") from None
    if text.startswith("port:"):
        raw = text.split(":", 1)[1]
        if not raw.isdigit() or not 1 <= int(raw) <= 65535:
            raise click.BadParameter(
                f"{rule_str!r}: port:N takes a port number from 1 to 65535",
                param_hint="--allow")
        return [NetworkRule.allow_port(int(raw))]
    try:
        ipaddress.ip_network(text, strict=False)
        return [NetworkRule.allow_cidr(text)]
    except ValueError:
        pass
    if "/" in text or ":" in text:
        raise click.BadParameter(
            f"{rule_str!r} is neither an IP address or CIDR (10.0.0.0/8) nor a "
            "domain (example.com); a port goes as port:N", param_hint="--allow")
    labels = text.lower().rstrip(".").split(".")
    if not text or not all(lbl and set(lbl) <= set(_DOMAIN_LABEL) for lbl in labels):
        raise click.BadParameter(
            f"{rule_str!r} is not a domain name, an IP address or CIDR, port:N or "
            "preset:NAME", param_hint="--allow")
    return [NetworkRule.allow_domain(text)]


def _refuse_unresolvable(rules) -> None:
    """Stop before anything starts when an ``--allow`` names a host that does
    not resolve here. The filter allows what a name resolves to when the run
    starts, so such a rule allowed nothing, and the run went on without a
    word: the command then failed to reach a host the operator had allowed."""
    from nazelo.network_rules import unresolvable_domains

    missing = unresolvable_domains(rules)
    if missing:
        names = ", ".join(missing)
        raise click.ClickException(
            f"--allow {names}: {'this name does' if len(missing) == 1 else 'these names do'} "
            "not resolve from this host. The egress filter allows the addresses a name "
            "resolves to when the run starts, so it could allow nothing for "
            f"{'it' if len(missing) == 1 else 'them'}. Nothing ran. Check the name, or "
            "allow the address or range instead (--allow 10.1.2.3, --allow 10.0.0.0/8).")


def _require_signing_key() -> None:
    """Stop with a sentence, not a traceback, when NAZELO_SIGNING_KEY is
    missing or not 64 hex characters: every run and every token needs it."""
    from nazelo.tokens import _get_signing_key

    try:
        _get_signing_key()
    except (RuntimeError, ValueError) as exc:
        raise click.ClickException(
            f"{exc}\nGenerate one with:\n  export NAZELO_SIGNING_KEY=\"$(python3 -c "
            "'import os; print(os.urandom(32).hex())')\"") from None


def _color(text: str, fg: str) -> str:
    return click.style(str(text), fg=fg)


def _check_mark(available: bool) -> str:
    return _color("OK", "green") if available else _color("--", "red")


# ---------------------------------------------------------------------------
# CLI group
# ---------------------------------------------------------------------------


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(
    package_name="nazelo",
    # naZelo is the product, the engine, and the command.
    message="naZelo %(version)s",
)
def main() -> None:
    """naZelo — critical execution platform (isolation + egress enforcement)."""


# ---------------------------------------------------------------------------
# info
# ---------------------------------------------------------------------------


@main.command()
def info() -> None:
    """Show package information and system capabilities."""
    click.echo(_color("nazelo", "cyan") + " multi-tier sandboxed execution engine\n")

    # The same measured probes as `nazelo backends`: this said OK wherever the
    # tool was on PATH — runsc refused by AppArmor, a bwrap the host forbids —
    # while `backends` said why it was not, so the two disagreed on one host.
    click.echo("Trust Levels:")
    for r in _backend_report():
        click.echo(f"  TL{r['trust_level']} {r['label']:<12} [{_check_mark(r['available'])}]"
                   f"  {r['description']}")
        if not r["available"] and r["reason"]:
            click.echo(f"       {r['reason']}")

    click.echo(f"\nPython:   {sys.version.split()[0]}")
    click.echo(f"Platform: {sys.platform}")


# ---------------------------------------------------------------------------
# backends
# ---------------------------------------------------------------------------


@main.command()
@click.option("--json", "as_json", is_flag=True, help="Output as JSON.")
def backends(as_json: bool) -> None:
    """List execution backends and their availability."""
    results = _backend_report()

    if as_json:
        click.echo(json.dumps(results, indent=2))
        return

    click.echo(f"{'TL':<4} {'Label':<12} {'Backend':<28} {'Tool':<14} {'Status':<8}")
    click.echo("-" * 70)
    for r in results:
        status = _check_mark(r["available"])
        click.echo(
            f"{r['trust_level']:<4} {r['label']:<12} {r['backend']:<28} {r['tool']:<14} {status}"
        )
        if r["reason"]:
            click.echo(f"     {r['reason']}")


def _backend_report() -> list[dict]:
    """Each trust level's backend, probed the way a run would find it."""
    import tempfile

    from nazelo.backends import (
        GVisorExecutionBackend,
        MicroVMExecutionBackend,
        TrustLevel1Backend,
        TrustLevel2Backend,
    )
    from nazelo.tokens import SandboxProfile, TrustLevel

    # A workspace of its own, not the current directory: probing from $HOME
    # would otherwise refuse every backend because the state directory is
    # under it, which says nothing about whether the backend works.
    dummy_ws = Path(tempfile.mkdtemp(prefix="nazelo-probe-ws-"))
    try:
        return [_probe_one(tl, cls, trust_level, dummy_ws, SandboxProfile)
                for tl, cls, trust_level in (
                    (1, TrustLevel1Backend, TrustLevel.LOCAL),
                    (2, TrustLevel2Backend, TrustLevel.CONTAINED),
                    (3, GVisorExecutionBackend, TrustLevel.ISOLATED),
                    (4, MicroVMExecutionBackend, TrustLevel.HARDENED),
                )]
    finally:
        shutil.rmtree(dummy_ws, ignore_errors=True)


def _probe_one(tl: int, cls, trust_level, dummy_ws: Path, SandboxProfile) -> dict:  # noqa: N803
    """One row of :func:`_backend_report`."""
    try:
        dummy_profile = SandboxProfile(
            trust_level=trust_level,
            capabilities=frozenset({"exec"}),
            ttl_seconds=60,
            owner="cli-probe",
        )
        instance = cls(workspace_path=dummy_ws, profile=dummy_profile)
        # A measured probe says why a level is unavailable, and that is
        # what an operator needs: TL3 refused by AppArmor and TL3 not
        # installed want different fixes.
        if hasattr(instance, "probe"):
            probe = instance.probe()
            available, reason = probe.ok, probe.reason
        else:
            available, reason = instance.is_available(), ""
        name = instance.backend_name
    except Exception as exc:
        # Said, not swallowed: without a signing key every backend fails
        # here, and four bare "--" sent the reader after four tools.
        available, reason = False, str(exc)
        name = cls.__name__

    label, tool, desc = _TRUST_LEVEL_LABELS[tl]
    if name == "sandbox_macos_seatbelt":
        tool, desc = "Seatbelt", "native macOS, deny-all network, no child processes"
    elif name == "sandbox_windows_appcontainer":
        tool, desc = "LPAC + WFP", "native Windows, restricted token and bounded Job Object"
    return {
        "trust_level": tl,
        "label": label,
        "backend": name,
        "tool": tool,
        "available": available,
        "description": desc,
        "reason": reason,
    }


# ---------------------------------------------------------------------------
# apparmor-profile
# ---------------------------------------------------------------------------


@main.command("apparmor-profile")
@click.option("--runsc", "runsc_path", default=None,
              help="The runsc binary the profile names (absolute); default: the runsc "
                   "on PATH. Links are resolved either way.")
def apparmor_profile_cmd(runsc_path: str | None) -> None:
    """Print the AppArmor profile TL3 needs where AppArmor restricts user
    namespaces (Ubuntu 24.04 and later), for this host's runsc.

    \b
      nazelo apparmor-profile | sudo tee /etc/apparmor.d/runsc >/dev/null
      sudo apparmor_parser -r /etc/apparmor.d/runsc

    A path a profile cannot hold literally is refused, and nothing is printed.
    """
    from nazelo.backends import ProfilePathRefused, apparmor_profile

    try:
        profile = apparmor_profile(runsc_path)
    except ProfilePathRefused as exc:
        raise click.ClickException(str(exc)) from None
    click.echo(profile, nl=False)


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------


@main.command()
@click.argument("command", nargs=-1, required=True)
@click.option("--argv", "use_argv", is_flag=True,
              help="Pass COMMAND and its arguments as separate words without parsing. "
                   "Required on native Windows.")
@click.option(
    "-t", "--trust-level",
    type=click.IntRange(1, 4),
    default=1,
    show_default=True,
    help="Sandbox trust level (1=OS-native, 2=unshare, 3=gVisor, 4=Firecracker).",
)
@click.option(
    "-w", "--workspace",
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    default=None,
    help="Workspace directory to expose inside the sandbox. Default: the "
         "current directory — except with --preset untrusted, which gets an "
         "empty temporary directory of its own, removed after the run.",
)
@click.option("--timeout", type=int, default=30, show_default=True, help="Execution timeout (s).")
@click.option("--memory-max", "memory_max", default="", metavar="SIZE",
              help="Hard memory ceiling for the sandbox, e.g. 512M, 4G, or a "
                   "byte count. The workload is killed on exceeding it. "
                   "Installed at levels 2 and 3, and Windows native level 1; refused elsewhere.")
@click.option("--cpu", "cpu_cores", default="", metavar="CORES",
              help="CPU ceiling in cores, e.g. 1, 2.5. Installed at trust "
                   "levels 2 and 3, and Windows native level 1; refused elsewhere.")
@click.option("--json", "as_json", is_flag=True, help="Output result as JSON.")
@click.option(
    "--capability", "-c", multiple=True,
    help="Capability grants (e.g. exec, fs:read:/tmp).",
)
@click.option(
    "--allow", "-a", "allow_rules", multiple=True,
    help=(
        "Network egress rules. Accepts domains, CIDRs, port numbers, or presets. "
        "Examples: --allow github.com --allow 10.0.0.0/8 --allow port:5432 "
        "--allow preset:ci-pipeline"
    ),
)
@click.option(
    "--preset", "-p",
    type=click.Choice(["dev", "ci", "untrusted"], case_sensitive=False),
    default=None,
    help=(
        "Use a predefined sandbox profile. Overrides --trust-level and "
        "--capability; --allow adds to its allow-list. Presets: dev (TL1, egress "
        "to GitHub, PyPI and the private ranges), ci (TL2 with cgroup limits, "
        "egress to GitHub, GitLab, PyPI, npm and crates.io), untrusted (TL3, no "
        "egress). dev and ci filter egress with eBPF, which needs root."
    ),
)
@click.option(
    "--run-id",
    default=None,
    help=(
        "Correlation id for this run, stamped into every evidence event so the "
        "run is traceable across naZelo, PimaTika and Litatoli by one key. Pass the "
        "same id to PimaTika for a given run; generated (and printed) if omitted."
    ),
)
@click.option(
    "--no-default-binds", "no_default_binds", is_flag=True,
    help=(
        "Mount none of the host's programs and libraries naZelo mounts by default "
        "(/usr, /lib…): the sandbox reads only what -c fs:read: grants, plus the "
        "links /lib64 -> usr/lib64 and the like a merged-/usr host has. Grant the "
        "command, its loader and its libraries. Trust levels 1 to 3."
    ),
)
@click.option(
    "--allow-nested-userns", "allow_nested_userns", is_flag=True,
    help=(
        "Let the workload create user namespaces of its own (capability "
        "proc:nested-userns, signed into the token and recorded with the run). "
        "Blocked by default: they open kernel code to an unprivileged workload. "
        "Chromium's sandbox, Flatpak, Podman inside need them. Trust levels 1 and 2."
    ),
)
@click.option(
    "--evidence-log", "evidence_log", default=None, metavar="PATH",
    envvar="NAZELO_EVIDENCE_LOG",
    type=click.Path(dir_okay=False, path_type=Path),
    help=(
        "Seal the run's lifecycle events into this Litatoli chain (also "
        "NAZELO_EVIDENCE_LOG). Needs the `litatoli` binary: LITATOLI_BINARY, else "
        "PATH. A run whose start cannot be sealed does not run; a later event "
        "that cannot be sealed fails the run. Without it nothing is sealed, and "
        "the run says so."
    ),
)
def run(
    command: tuple[str, ...],
    use_argv: bool,
    trust_level: int,
    workspace: Path,
    timeout: int,
    as_json: bool,
    capability: tuple[str, ...],
    allow_rules: tuple[str, ...],
    preset: str | None,
    memory_max: str,
    cpu_cores: str,
    run_id: str | None,
    no_default_binds: bool,
    allow_nested_userns: bool,
    evidence_log: Path | None,
) -> None:
    """Execute a command inside a sandboxed environment.

    Without --argv, COMMAND is one string split into POSIX words. With --argv,
    pass each argument separately (required on native Windows). Neither mode
    runs through a shell: write
    "sh -c 'a && b'" for one. Without --preset a run has only the
    capabilities -c names (exec alone when it names none), and every trust
    level refuses a run that cannot read its workspace: name
    -c fs:read:workspace. The dev and ci presets, and --allow, filter egress
    with eBPF, which needs root (sudo -E).

    Examples:

    \b
      nazelo run -c exec -c fs:read:workspace "echo hello world"
      nazelo run -w ./data -c exec -c fs:read:workspace "cat data.txt"
      nazelo run --preset untrusted "python3 -c 'print(6 * 7)'"
      sudo -E nazelo run --preset dev "python3 -c 'print(6 * 7)'"
      sudo -E nazelo run --preset ci "sh -c 'echo build && echo test'"
      sudo -E nazelo run -t 2 -c exec -c fs:read:workspace --allow pypi.org \\
        "python3 -c 'import urllib.request as u; u.urlopen(\\"https://pypi.org\\")'"
    """
    from nazelo.backends import (
        NESTED_USERNS,
        NO_DEFAULT_BINDS,
        GVisorExecutionBackend,
        MicroVMExecutionBackend,
        TrustLevel1Backend,
        TrustLevel2Backend,
    )
    from nazelo.protocols import ExecutionRequest, VerificationStatus
    from nazelo.tokens import SandboxProfile, TrustLevel, issue_token, new_execution_profile

    if use_argv:
        command = list(command)
    elif len(command) == 1:
        command = command[0]
    else:
        raise click.UsageError("Pass one quoted command string, or use --argv -- PROGRAM ARG...")

    _require_signing_key()

    tl_to_backend = {
        TrustLevel.LOCAL: TrustLevel1Backend,
        TrustLevel.CONTAINED: TrustLevel2Backend,
        TrustLevel.ISOLATED: GVisorExecutionBackend,
        TrustLevel.HARDENED: MicroVMExecutionBackend,
    }

    # Untrusted code gets nothing of the caller's to read. It used to get the
    # current directory, and a user following the quickstart from their home
    # directory handed an untrusted script ~/.ssh and ~/.aws (read-only, but
    # read). An empty directory of its own unless -w says otherwise; removed
    # after the run, whatever happens.
    if workspace is None:
        if preset is not None and preset.lower() == "untrusted":
            import tempfile

            scratch = Path(tempfile.mkdtemp(prefix="nazelo-untrusted-ws-"))
            click.get_current_context().call_on_close(
                lambda: shutil.rmtree(scratch, ignore_errors=True))
            workspace = scratch
        else:
            workspace = Path.cwd()

    # The ceilings, read before either branch so both get them and a bad value
    # is refused before anything is written, a token is signed or a sandbox is
    # created.
    try:
        ceiling_bytes = _parse_size(memory_max)
        ceiling_millicores = _parse_cores(cpu_cores)
    except ValueError as exc:
        click.echo(_color(f"Error: {exc}", "red"), err=True)
        raise SystemExit(1)

    def _with_ceilings(prof):
        """Put the requested ceilings on *prof*, or say they cannot be kept.

        A ceiling that the chosen backend does not install is refused rather
        than dropped: "it ran" and "it ran inside the limit you asked for" must
        not be the same outcome.
        """
        if not (ceiling_bytes or ceiling_millicores):
            return prof
        native_windows = (platform.system() == "Windows" and prof.trust_level == TrustLevel.LOCAL)
        limited_tiers = (TrustLevel.CONTAINED, TrustLevel.ISOLATED)
        if prof.trust_level not in limited_tiers and not native_windows:
            click.echo(_color(
                "Error: --memory-max and --cpu are installed at trust levels "
                "2 and 3 (also native Windows level 1), and this run is at level "
                f"{int(prof.trust_level)}. "
                "Nothing ran.", "red"), err=True)
            raise SystemExit(1)
        return dataclasses.replace(
            prof,
            memory_max_bytes=ceiling_bytes or prof.memory_max_bytes,
            cpu_millicores=ceiling_millicores or prof.cpu_millicores,
        )

    def _with_binds(prof):
        """*prof* with :data:`NO_DEFAULT_BINDS` when asked for, at the levels
        that mount the host's programs and libraries — refused elsewhere,
        rather than ignored."""
        if not (no_default_binds or NO_DEFAULT_BINDS in prof.capabilities):
            return prof
        if prof.trust_level not in (TrustLevel.LOCAL, TrustLevel.CONTAINED, TrustLevel.ISOLATED):
            click.echo(_color(
                "Error: --no-default-binds applies at trust levels 1 to 3, and this run "
                f"is at level {int(prof.trust_level)}. Nothing ran.", "red"), err=True)
            raise SystemExit(1)
        return dataclasses.replace(prof, capabilities=prof.capabilities | {NO_DEFAULT_BINDS})

    def _with_nested_userns(prof):
        """*prof* with :data:`NESTED_USERNS` when asked for, at TL1 and TL2,
        where bwrap blocks them otherwise — refused elsewhere, rather than
        ignored: gVisor and the microVM have their own kernels."""
        if not allow_nested_userns:
            return prof
        if prof.trust_level not in (TrustLevel.LOCAL, TrustLevel.CONTAINED):
            click.echo(_color(
                "Error: --allow-nested-userns applies at trust levels 1 and 2, and this "
                f"run is at level {int(prof.trust_level)}. Nothing ran.", "red"), err=True)
            raise SystemExit(1)
        return dataclasses.replace(prof, capabilities=prof.capabilities | {NESTED_USERNS})

    # ── Preset shortcut ──────────────────────────────────────────
    if preset:
        preset_methods = {
            "dev": SandboxProfile.for_dev,
            "ci": SandboxProfile.for_ci,
            "untrusted": SandboxProfile.for_untrusted_code,
        }
        # Parse any extra --allow rules for the preset
        extra_rules = [r for rule_str in allow_rules for r in _parse_allow(rule_str)]
        _refuse_unresolvable(extra_rules)

        template = preset_methods[preset](
            owner="nazelo-cli",
            ttl_seconds=timeout + 60,
            extra_network_rules=tuple(extra_rules),
        )
        profile = new_execution_profile(
            _with_nested_userns(_with_binds(_with_ceilings(template))))
        token = issue_token(profile)
        backend_cls = tl_to_backend[profile.trust_level]

    # ── Manual profile construction ──────────────────────────────
    else:
        tl = TrustLevel(trust_level)
        backend_cls = tl_to_backend[tl]

        # Build capability set
        caps = frozenset(capability) if capability else frozenset({"exec"})

        # Parse --allow rules into NetworkRule objects
        net_rules = [r for rule_str in allow_rules for r in _parse_allow(rule_str)]
        _refuse_unresolvable(net_rules)
        if allow_rules:
            caps = caps | frozenset({"egress"})

        template = SandboxProfile(
            trust_level=tl,
            capabilities=caps,
            ttl_seconds=timeout + 60,
            owner="nazelo-cli",
            network_rules=tuple(net_rules),
        )
        profile = new_execution_profile(
            _with_nested_userns(_with_binds(_with_ceilings(template))))
        token = issue_token(profile)

    # ── Egress controller ────────────────────────────────────────
    # When the resolved profile grants network egress, the backends fail
    # closed unless an EbpfEgressController is supplied (it installs the
    # eBPF filter that enforces the allow-list). Build one here, or reject
    # the command up front with an actionable message when the eBPF tooling
    # (bpftool + tc) is missing — never silently run without enforcement.
    # ── Evidence ─────────────────────────────────────────────────
    # The command line used to hand every backend a NullEvidenceRecorder: a
    # run "recorded as signed evidence" sealed nothing at all. Now it seals
    # into a Litatoli chain when one is named, and otherwise says plainly that
    # nothing was sealed.
    import uuid

    from nazelo.protocols import NullEvidenceRecorder, SealTrackingRecorder

    run_id = run_id or uuid.uuid4().hex
    if evidence_log is not None:
        import os

        from nazelo.recorders.litatoli import LitatoliEvidenceRecorder

        recorder = LitatoliEvidenceRecorder(
            evidence_log,
            profile={"trust_level": int(profile.trust_level),
                     "capabilities": sorted(profile.capabilities),
                     "owner": profile.owner, "run_id": run_id},
            binary=os.environ.get("LITATOLI_BINARY") or None,
            fail_closed=True,
        )
    else:
        recorder = NullEvidenceRecorder()

    egress_controller = None
    if "egress" in profile.capabilities:
        from nazelo.ebpf_egress import EbpfEgressController

        reason = EbpfEgressController.unavailable_reason()
        if reason is not None:
            code, detail = reason
            click.echo(
                _color(
                    "Error: this profile grants network egress and it cannot "
                    f"be enforced here [{code}]. ", "red"
                )
                + detail
                + " Or drop the egress grant (e.g. --preset untrusted / remove "
                "--allow).",
                err=True,
            )
            raise SystemExit(1)
        # Tracked, so a grant or a drop count the filter could not seal
        # reaches this run's result like the backend's own events do.
        egress_controller = EbpfEgressController(SealTrackingRecorder(recorder))

    tl_val = profile.trust_level.value
    try:
        backend = backend_cls(
            workspace_path=workspace,
            token=token,
            profile=profile,
            egress_controller=egress_controller,
            evidence_recorder=recorder,
            run_id=run_id,
        )
    except Exception as exc:
        click.echo(_color(f"Error: Failed to create backend: {exc}", "red"), err=True)
        raise SystemExit(1)

    if not backend.is_available():
        label, tool, _ = _TRUST_LEVEL_LABELS[tl_val]
        # The probe's own reason: "Ensure 'bwrap' is installed" was printed for
        # a bwrap that was installed and refused (user namespaces restricted,
        # an interpreter hidden from the probe), and sent people to reinstall.
        probe = backend.probe() if hasattr(backend, "probe") else None
        why = (probe.reason if probe is not None and probe.reason
               else f"'{tool}' is not installed or not on PATH.")
        click.echo(
            _color(f"Error: TL{tl_val} ({label}) backend not available. ", "red") + why,
            err=True,
        )
        raise SystemExit(1)

    # Execute
    request = ExecutionRequest(command=command, timeout=timeout)

    try:
        result = backend.execute(request)
    except Exception as exc:
        click.echo(_color(f"Error: Execution failed: {exc}", "red"), err=True)
        raise SystemExit(1)

    sealed = evidence_log is not None and result.evidence_sealed
    unsealed = sorted({f["event"] for f in result.evidence_failures if not f.get("tolerated")})
    if as_json:
        click.echo(json.dumps({
            "run_id": backend._run_id,
            "exit_code": result.exit_code,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "backend": result.backend_name,
            "verified": result.verified,
            "verification_status": result.verification_status.value,
            "truncated": result.truncated,
            "runtime_config": result.runtime_config,
            # The machine code for a run that has no exit status of its own.
            # `null` on a run that reached its own, so a caller branches on
            # this and never on the wording of `stderr`.
            "reason": result.reason.value if result.reason else None,
            # Whether this run is in a chain at all, and which events are not.
            "evidence": {
                "sealed": sealed,
                "log": str(evidence_log) if evidence_log is not None else None,
                "failures": list(result.evidence_failures),
            },
        }, indent=2))
    else:
        if result.stdout:
            click.echo(result.stdout, nl=False)
        if result.stderr:
            # The command's stderr as it wrote it, and the run_id below on a
            # line of its own even when that did not end with one.
            click.echo(result.stderr, nl=not result.stderr.endswith("\n"), err=True)
        # On stderr so it never pollutes captured stdout: the run_id is how the
        # caller correlates this run's evidence with PimaTika and Litatoli.
        click.echo(_color(f"run_id: {backend._run_id}", "cyan"), err=True)
        if evidence_log is None:
            click.echo("evidence: not sealed (no --evidence-log / NAZELO_EVIDENCE_LOG)",
                       err=True)
        elif unsealed:
            click.echo(_color(f"evidence: NOT sealed into {evidence_log}: "
                              + ", ".join(unsealed), "red"), err=True)
        else:
            click.echo(f"evidence: sealed into {evidence_log}", err=True)

    # A run whose evidence did not seal is not a success, whatever the command
    # returned: the exit status is the command's own only when it already
    # says failure.
    if result.exit_code == 0 and (unsealed or result.truncated or result.reason
            or result.verification_status in {VerificationStatus.ERROR, VerificationStatus.FAILED}):
        raise SystemExit(1)
    raise SystemExit(result.exit_code)


# ---------------------------------------------------------------------------
# demo: fixed first run, never a new policy for user-supplied code
# ---------------------------------------------------------------------------


@main.command()
@click.option(
    "--backend", type=click.Choice(["gvisor", "bubblewrap"]), default="gvisor",
    show_default=True, help="Choose the demo isolation explicitly. No fallback.",
)
def demo(backend: str) -> None:
    """Try a fixed, network-disabled sandbox workload on Linux or WSL2.

    No account, project files or persistent signing key are needed.
    This is not a network-egress or sealed-evidence test.
    """
    import os
    import secrets
    import subprocess
    import tempfile

    if platform.system() != "Linux":
        raise click.ClickException(
            "This demo uses Linux backends. On Windows use WSL2; on macOS "
            "use a Linux VM. See https://docs.nazelo.dev/NATIVE-EXECUTION/."
        )
    if os.geteuid() == 0:
        raise click.ClickException("Run the demo as an ordinary user, not with sudo.")

    # Use a separate interpreter: only this fixed demo gets a random key.
    # Do not replace the signing key cache in this process or relax the real
    # run/token key requirement. Do not append a demo to a production chain.
    # Do not let caller-controlled passthrough lists, credential variables,
    # Litatoli settings, or backend overrides reach even the demo's engine
    # process. Retain only the usual host execution/locale and state paths
    # needed to find the chosen backend and recover an incomplete teardown.
    safe_host_vars = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL",
                      "LC_CTYPE", "TMPDIR", "XDG_RUNTIME_DIR", "XDG_STATE_HOME")
    env = {name: os.environ[name] for name in safe_host_vars if name in os.environ}
    env.setdefault("PATH", os.defpath)
    env["NAZELO_SIGNING_KEY"] = secrets.token_hex(32)
    if backend == "gvisor":
        policy = ("--preset", "untrusted")
        label = "TL3 / gVisor"
    else:
        policy = ("--trust-level", "1", "--capability", "exec",
                  "--capability", "fs:read:workspace")
        label = "TL1 / bubblewrap (local isolation, not TL3)"

    click.echo(f"naZelo demo | {label} | no network grant")
    click.echo("Fixed workload, empty workspace, temporary capability key; no sealed evidence.")
    with tempfile.TemporaryDirectory(prefix="nazelo-demo-") as directory:
        argv = [
            sys.executable, "-I", "-c", "from nazelo.cli import main; main()",
            "run", *policy, "--workspace", directory, "--argv", "--",
            "/usr/bin/echo", "hello from the sandbox",
        ]
        try:
            result = subprocess.run(argv, cwd=directory, env=env, check=False)
        except OSError as exc:
            raise click.ClickException(f"Could not launch the demo: {exc}") from None
    if result.returncode:
        click.echo(
            "Demo did not complete. No fallback attempted. "
            "See https://docs.nazelo.dev/GETTING-STARTED/ for backend setup.",
            err=True,
        )
        raise click.exceptions.Exit(result.returncode if result.returncode > 0 else 1)
    click.echo("Demo completed. The selected backend executed the fixed command.")


# ---------------------------------------------------------------------------
# recover
# ---------------------------------------------------------------------------


@main.command()
@click.option(
    "-w", "--workspace",
    type=click.Path(file_okay=False, path_type=Path),
    default=None, hidden=True,
    help="No longer used: sandbox state is not kept in the workspace.",
)
@click.option(
    "--state-dir",
    type=click.Path(file_okay=False, path_type=Path),
    default=None,
    help="State directory, when it is not the default one (NAZELO_STATE_DIR, "
         "else /run/nazelo/sandboxes for root, else "
         "$XDG_STATE_HOME/nazelo/sandboxes).",
)
@click.option("--sandbox-id", default=None, help="Recover this sandbox only.")
@click.option("--timeout", type=float, default=5.0, show_default=True,
              help="Seconds to wait, per sandbox, for its cgroup to empty.")
@click.option("--list", "only_list", is_flag=True,
              help="List the sandboxes left degraded; touch nothing.")
@click.option("--json", "as_json", is_flag=True, help="Output as JSON.")
def recover(workspace: Path, state_dir, sandbox_id, timeout: float,
            only_list: bool, as_json: bool) -> None:
    """Finish the teardown of sandboxes left 'teardown_degraded'.

    Such a sandbox kept its cgroup, network namespace and egress filter
    because a process of its workload could not be killed. This kills what is
    left in the cgroup and, once it is seen empty, removes each resource the
    state file records — only if it is still the one recorded — and checks it
    is gone. What would not go stays in the state file with its reason, and a
    later run retries just that. Works when the process that ran the sandbox
    is gone. Needs the privileges that ran it.

    Only state this user wrote is acted on: a state file, or a directory,
    that another user (or a sandbox) could have written is refused.

    Exits 0 when every sandbox was recovered (or none was degraded), 1 when
    one is still occupied or was refused.
    """
    from nazelo.backends import degraded_teardowns, recover_from_state
    from nazelo.metrics_poller import StateDirRefused, default_state_dir

    if workspace is not None:
        # Refused rather than ignored: the state it would have pointed at, under
        # a workspace a sandbox can write, is exactly what recovery must not
        # trust — and silently reading the default instead would hide that.
        raise click.ClickException(
            "--workspace is no longer used: sandbox state is kept outside the "
            f"workspace, by default in {default_state_dir()}. Use --state-dir to "
            "name another directory.")
    directory = state_dir or default_state_dir()
    try:
        pending = [s for s in degraded_teardowns(directory)
                   if sandbox_id is None or s.get("sandbox_id") == sandbox_id]
    except StateDirRefused as exc:
        raise click.ClickException(str(exc)) from None

    if only_list:
        rows = [{"sandbox_id": s.get("sandbox_id"), "run_id": s.get("run_id"),
                 "cgroup": (s.get("cgroup") or {}).get("path"),
                 "anchors": [a.get("name") for a in s.get("anchors") or () if a],
                 "filter_attached": s.get("filter_attached"),
                 "recovery_failures": s.get("recovery_failures") or []} for s in pending]
        if as_json:
            click.echo(json.dumps(rows, indent=2))
        else:
            for r in rows:
                click.echo(f"{r['sandbox_id']}  cgroup={r['cgroup']}  "
                           f"anchors={','.join(r['anchors']) or '-'}")
                for failure in r["recovery_failures"]:
                    click.echo(f"    last attempt left: {failure['resource']}  "
                               f"reason={failure['reason']}")
            if not rows:
                click.echo("No sandbox left degraded.")
        return

    if sandbox_id is not None and not pending:
        results = [recover_from_state(directory, sandbox_id, timeout=timeout)]
    else:
        results = [recover_from_state(directory, s["sandbox_id"], timeout=timeout)
                   for s in pending if isinstance(s.get("sandbox_id"), str)]

    if as_json:
        click.echo(json.dumps(results, indent=2))
    else:
        for r in results:
            if r["recovered"]:
                click.echo(f"{r['sandbox_id']}  {_color('recovered', 'green')}")
            else:
                click.echo(f"{r['sandbox_id']}  {_color('left in place', 'red')}  "
                           f"reason={r['reason']}")
            for failure in r.get("failures") or ():
                click.echo(f"    not removed: {failure['resource']}  "
                           f"reason={failure['reason']}")
            for item in r["skipped"]:
                click.echo(f"    not touched: {item}")
        if not results:
            click.echo("No sandbox left degraded.")
    if any(not r["recovered"] for r in results):
        sys.exit(1)


# ---------------------------------------------------------------------------
# token
# ---------------------------------------------------------------------------


@main.group()
def token() -> None:
    """Manage capability tokens."""


@token.command("issue")
@click.option("-t", "--trust-level", type=click.IntRange(1, 4), default=1, show_default=True)
@click.option("--owner", default="cli-user", show_default=True, help="Token owner/principal.")
@click.option("--ttl", type=int, default=300, show_default=True, help="Token TTL in seconds.")
@click.option("--capability", "-c", multiple=True, default=("exec",), help="Capability grants.")
def token_issue(trust_level: int, owner: str, ttl: int, capability: tuple[str, ...]) -> None:
    """Issue a new capability token."""
    from nazelo.tokens import SandboxProfile, TrustLevel, issue_token, new_execution_profile

    _require_signing_key()
    template = SandboxProfile(
        trust_level=TrustLevel(trust_level),
        capabilities=frozenset(capability),
        ttl_seconds=ttl,
        owner=owner,
    )
    profile = new_execution_profile(template)
    tok = issue_token(profile)

    click.echo(json.dumps({
        "sandbox_id": tok.profile.sandbox_id,
        "trust_level": tok.profile.trust_level.value,
        "trust_level_name": tok.profile.trust_level.name,
        "capabilities": sorted(tok.profile.capabilities),
        "owner": tok.profile.owner,
        "ttl_seconds": tok.profile.ttl_seconds,
        "issued_at": tok.issued_at.isoformat(),
        "signature": tok.signature,
    }, indent=2))


@token.command("verify")
@click.argument("signature")
@click.option("-t", "--trust-level", type=click.IntRange(1, 4), required=True)
@click.option("--owner", required=True)
@click.option("--sandbox-id", required=True)
@click.option("--ttl", type=int, required=True)
@click.option("--capability", "-c", multiple=True, required=True)
@click.option(
    "--extra-bind-path",
    "extra_bind_path",
    multiple=True,
    help=(
        "Caller-supplied read-only host bind-mount path(s) carried by the "
        "token. Must be supplied (in any order) when the token was issued "
        "with extra_bind_paths, since they are part of the signed payload."
    ),
)
@click.option(
    "--issued-at",
    type=str,
    required=True,
    help="ISO-8601 issuance timestamp.",
)
def token_verify(
    signature: str,
    trust_level: int,
    owner: str,
    sandbox_id: str,
    ttl: int,
    capability: tuple[str, ...],
    extra_bind_path: tuple[str, ...],
    issued_at: str,
) -> None:
    """Verify a capability token signature and TTL.

    Reconstructs the token from its fields and checks the BLAKE3 signature.
    """
    from nazelo.tokens import (
        CapabilityToken,
        SandboxProfile,
        TrustLevel,
        verify_token,
    )

    _require_signing_key()
    profile = SandboxProfile(
        trust_level=TrustLevel(trust_level),
        capabilities=frozenset(capability),
        ttl_seconds=ttl,
        owner=owner,
        sandbox_id=sandbox_id,
        extra_bind_paths=frozenset(extra_bind_path),
    )
    try:
        parsed_at = datetime.fromisoformat(issued_at)
    except ValueError:
        raise click.BadParameter(f"{issued_at!r} is not an ISO-8601 time",
                                 param_hint="--issued-at") from None
    tok = CapabilityToken(profile=profile, issued_at=parsed_at, signature=signature)

    try:
        valid = verify_token(tok)
    except Exception as exc:
        click.echo(json.dumps({"valid": False, "error": str(exc)}, indent=2))
        raise SystemExit(1)

    click.echo(json.dumps({"valid": valid}, indent=2))
    if not valid:
        raise SystemExit(1)


# Signing in from the terminal.
#
# The whole flow comes from the optional account client — the RFC 8252
# loopback sign-in and the session file at ~/.config/nazelo/session.json in 0600 — shared
# with the operator's other products, so that a repair lands everywhere at once.
#
# The client is not declared here, not even as an extra: it is on no package
# index, and this package is published to PyPI, where an extra naming it would
# install whatever someone registered under that name.
try:  # pragma: no cover — the client is optional for an offline install
    from lisaba_saas_client import build_account_commands as _build_account

    main.add_command(
        _build_account(
            product="nazelo",
            default_gateway="https://api.nazelo.dev",
            env_var="NAZELO_SAAS_URL",
            # Nothing to buy: naZelo is free, and naZelo Critical is a
            # contract, priced per domain in a conversation. So no `buy` and
            # no `plans`, which would open a page with nothing on it.
            sells=False,
            # No `licence_env_var`, so no `activate` — deliberately. This
            # package is BUSL-1.1 and reads no licence key; the paid
            # extension is what is licensed, and it is what would name the
            # variable. Offering to store a key nothing reads would be a
            # command that appears to work.
        )
    )
except (ImportError, TypeError):
    # This command line runs offline in estates that never reach a gateway.
    # A missing client removes `account` and nothing else — and so does an
    # older one that does not know `sells` yet: `account` is optional, the
    # command line is not.
    pass
