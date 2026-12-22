"""TL3 says it is available exactly when runsc can start a sandbox here.

``GVisorExecutionBackend.is_available`` checked ``which runsc`` alone. On
Ubuntu 24.04 AppArmor restricts unprivileged user namespaces by default, and
``runsc --rootless`` runs in one, so every run failed with runsc's
"re-executing self: fork/exec /proc/self/exe: permission denied" and exit 128
— the command's exit status, as far as a caller could tell — while TL3 called
itself available. The probe starts a trial sandbox; a refusal names its cause
and its fix, and AppArmor only when AppArmor is the cause.
"""

from __future__ import annotations

import json
import os
import platform
import shutil
import stat
import textwrap
from pathlib import Path

import pytest

from nazelo import backends
from nazelo.backends import GVisorExecutionBackend, Probe, probe_tl3
from nazelo.protocols import ExecutionRequest, RunRefusal, VerificationStatus
from nazelo.tokens import SandboxProfile, TrustLevel

#: The real one: every test's fixture stands it in for the others.
_REAL_TRIAL = backends._runsc_trial

#: What runsc printed on GitHub's ubuntu-24.04, word for word.
_APPARMOR_REFUSAL = ("running container: starting container: starting root container: "
                     "Error executing inside namespace: re-executing self: "
                     "fork/exec /proc/self/exe: permission denied")

linux_only = pytest.mark.skipif(platform.system() != "Linux", reason="Linux only")


@pytest.fixture
def real_trial(monkeypatch):
    monkeypatch.setattr(backends, "_runsc_trial", _REAL_TRIAL)


def _host(monkeypatch, *, restricted=None, label="unconfined", clone=None,
          runsc="/usr/local/lib/gvisor/runsc"):
    """The host as the classification reads it."""
    files = {"/proc/sys/kernel/apparmor_restrict_unprivileged_userns": restricted,
             "/proc/sys/kernel/unprivileged_userns_clone": clone}
    monkeypatch.setattr(backends, "_read_first_line", lambda path: files.get(path))
    monkeypatch.setattr(backends, "_apparmor_label", lambda: label)
    monkeypatch.setattr(backends.shutil, "which",
                        lambda name: runsc if name == "runsc" else None)


# --- the cause, and only the cause --------------------------------------------


def test_apparmors_restriction_is_named_with_its_fix(monkeypatch):
    _host(monkeypatch, restricted="1")
    why = backends._runsc_cannot_start(_APPARMOR_REFUSAL)
    assert "AppArmor restricts unprivileged user namespaces" in why
    assert "kernel.apparmor_restrict_unprivileged_userns = 1" in why
    assert "re-executing self: fork/exec /proc/self/exe: permission denied" in why
    assert "/usr/local/lib/gvisor/runsc" in why          # the binary the profile names
    assert "nazelo apparmor-profile" in why and "apparmor_parser -r" in why
    assert "Do not set kernel.apparmor_restrict_unprivileged_userns=0" in why


def test_the_same_words_without_the_restriction_are_not_blamed_on_apparmor(monkeypatch):
    _host(monkeypatch, restricted="0")
    why = backends._runsc_cannot_start(_APPARMOR_REFUSAL)
    assert why is not None and "AppArmor" not in why
    assert "could not make the user namespace" in why


def test_a_confining_profile_is_named_for_what_it_must_allow(monkeypatch):
    _host(monkeypatch, restricted="1", label="docker-default (enforce)")
    why = backends._runsc_cannot_start(_APPARMOR_REFUSAL)
    assert "'docker-default (enforce)'" in why
    assert "`userns,`" in why and "`mount,`" in why and "`pivot_root,`" in why
    assert "--security-opt apparmor=" in why
    assert "nazelo apparmor-profile" not in why          # a host profile is no fix here


@pytest.mark.parametrize("error,clone,expected", [
    ("no space left on device", None, "user.max_user_namespaces"),
    ("operation not permitted", "0", "kernel.unprivileged_userns_clone is 0"),
    ("operation not permitted", None, "seccomp"),
], ids=["namespace-limit", "clone-disabled", "seccomp"])
def test_other_causes_get_their_own_fix(monkeypatch, error, clone, expected):
    _host(monkeypatch, restricted="1", clone=clone)
    why = backends._runsc_cannot_start(
        f"Error executing inside namespace: re-executing self: fork/exec "
        f"/proc/self/exe: {error}")
    assert expected in why and "AppArmor restricts" not in why


@pytest.mark.parametrize("stderr", [
    "",
    "creating container: cannot create sandbox: cannot read client sync file: EOF",
    "running container: invalid argument",
])
def test_a_failure_at_another_step_is_not_classified(monkeypatch, stderr):
    _host(monkeypatch, restricted="1")
    assert backends._runsc_cannot_start(stderr) is None


# --- the probe starts a sandbox, through runsc's own command line -------------


#: The start of a fake runsc: ``say`` writes a line to stderr and to the log
#: runsc is given (``--log-fd``), as the real one does with what it reports.
#: Through /proc: dash redirects only descriptors 0-9.
_FAKE_RUNSC_PRELUDE = """\
for a in "$@"; do case "$a" in --log-fd=*) LOGFD="${a#--log-fd=}";; esac; done
say() { echo "$1" >&2; [ -n "$LOGFD" ] && echo "$1" >> "/proc/self/fd/$LOGFD"; }
"""


def _fake_runsc(tmp_path: Path, monkeypatch, script: str) -> Path:
    """A runsc of the test's on PATH: *script* is its body, with ``$@`` and
    ``say``."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    runsc = bin_dir / "runsc"
    runsc.write_text("#!/bin/sh\n" + _FAKE_RUNSC_PRELUDE + textwrap.dedent(script),
                     encoding="utf-8")
    runsc.chmod(runsc.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    return runsc


def _restricted(monkeypatch):
    monkeypatch.setattr(backends, "_read_first_line",
                        lambda p: "1" if p.endswith("restrict_unprivileged_userns") else None)
    monkeypatch.setattr(backends, "_apparmor_label", lambda: "unconfined")


@linux_only
def test_a_refused_runsc_makes_tl3_unavailable_with_the_cause(tmp_path, monkeypatch,
                                                              real_trial):
    runsc = _fake_runsc(tmp_path, monkeypatch, f"""
        echo "$@" > "{tmp_path}/argv"
        say "{_APPARMOR_REFUSAL}"
        exit 128
    """)
    _restricted(monkeypatch)
    probe = probe_tl3(refresh=True)
    assert probe.ok is False
    assert "AppArmor restricts unprivileged user namespaces" in probe.reason
    assert str(runsc) in probe.reason
    argv = (tmp_path / "argv").read_text(encoding="utf-8").split()
    assert argv[0] == "--root" and argv[2] == "--log-fd=5"
    assert argv[3:5] == ["--rootless", "--network=none"]
    assert argv[5:7] == ["run", "--bundle"] and argv[8].startswith("nazelo-probe-")
    profile = SandboxProfile(trust_level=TrustLevel.ISOLATED, owner="t", ttl_seconds=60,
                             capabilities=frozenset({"exec"}))
    backend = GVisorExecutionBackend(workspace_path=tmp_path, profile=profile)
    assert backend.is_available() is False
    assert backend.probe() == probe


@linux_only
def test_a_runsc_that_runs_nothing_is_no_pass(tmp_path, monkeypatch, real_trial):
    _fake_runsc(tmp_path, monkeypatch, "exit 0\n")
    probe = probe_tl3(refresh=True)
    assert probe.ok is False and "could not run a trial sandbox" in probe.reason


@linux_only
def test_a_runsc_whose_sandbox_answers_is_a_pass_and_is_kept(tmp_path, monkeypatch,
                                                            real_trial):
    calls = tmp_path / "calls"
    _fake_runsc(tmp_path, monkeypatch, f"""
        echo x >> "{calls}"
        echo {backends._SPAWN_OK}
    """)
    assert probe_tl3(refresh=True) == Probe(True)
    assert probe_tl3() == Probe(True)                       # kept
    assert len(calls.read_text(encoding="utf-8").split()) == 1


def test_without_runsc_or_off_linux(monkeypatch):
    monkeypatch.setattr(backends.shutil, "which", lambda name: None)
    assert "not installed" in probe_tl3().reason
    monkeypatch.setattr(backends.platform, "system", lambda: "Darwin")
    assert probe_tl3() == Probe(False, "TL3 needs Linux")


def test_limits_need_the_cgroup_too(monkeypatch):
    monkeypatch.setattr(backends.platform, "system", lambda: "Linux")
    monkeypatch.setattr(backends.shutil, "which", lambda name: "/usr/bin/runsc")
    monkeypatch.setattr(backends, "probe_cgroup_limits",
                        lambda **k: Probe(False, "no cgroup"))
    assert probe_tl3(memory_max_bytes=1 << 28) == Probe(False, "no cgroup")
    assert probe_tl3() == Probe(True)


# --- a run that runsc could not start is a refusal, not an exit status ---------


def _tl3(tmp_path):
    profile = SandboxProfile(trust_level=TrustLevel.ISOLATED, owner="t", ttl_seconds=600,
                             capabilities=frozenset({"exec", "fs:read:workspace"}))
    return GVisorExecutionBackend(workspace_path=tmp_path, profile=profile)


@linux_only
def test_a_run_refused_by_apparmor_says_so_and_why(tmp_path, monkeypatch):
    _fake_runsc(tmp_path, monkeypatch, f"""
        say "{_APPARMOR_REFUSAL}"
        exit 128
    """)
    _restricted(monkeypatch)
    result = _tl3(tmp_path).execute(
        ExecutionRequest(command=["/bin/true"], timeout=30, verify=True))
    assert result.exit_code == -1
    assert result.reason is RunRefusal.ISOLATION_UNAVAILABLE
    assert result.verification_status is VerificationStatus.ERROR
    assert _APPARMOR_REFUSAL in result.stderr                # runsc's own words
    assert "nazelo apparmor-profile" in result.stderr        # and the fix


@linux_only
def test_a_command_that_prints_runscs_words_keeps_its_own_result(tmp_path, monkeypatch):
    """The workload's stderr is runsc's stderr: printing the refusal there and
    failing must not turn a run that happened into ``isolation_unavailable``.
    Only runsc's own log, which the workload cannot reach, says that."""
    _fake_runsc(tmp_path, monkeypatch, f"""
        echo "{_APPARMOR_REFUSAL}" >&2      # the workload's words, not runsc's
        echo WAS_EXECUTED
        exit 7
    """)
    _restricted(monkeypatch)
    result = _tl3(tmp_path).execute(ExecutionRequest(command=["/bin/true"], timeout=30))
    assert result.exit_code == 7 and result.reason is None
    assert result.stdout.strip() == "WAS_EXECUTED"
    assert _APPARMOR_REFUSAL in result.stderr


@pytest.mark.skipif(platform.system() != "Linux" or shutil.which("runsc") is None,
                    reason="needs gVisor's runsc")
def test_a_real_workload_printing_runscs_words_keeps_its_own_result(tmp_path, real_trial):
    if not probe_tl3(refresh=True).ok:
        pytest.skip("TL3 does not start here")
    result = _tl3(tmp_path).execute(ExecutionRequest(command=[
        "/bin/sh", "-c", f'echo "{_APPARMOR_REFUSAL}" >&2; echo WAS_EXECUTED; exit 7'],
        timeout=120))
    assert result.exit_code == 7 and result.reason is None, result.stderr
    assert result.stdout.strip() == "WAS_EXECUTED"


# --- the profile naZelo ships ------------------------------------------------------


def _executable(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def _static_profile() -> str:
    from importlib.resources import files

    return files("nazelo").joinpath("apparmor/runsc").read_text(encoding="utf-8")


def test_the_profile_exempts_runsc_and_nothing_else():
    rules = [line.strip() for line in _static_profile().splitlines()
             if line.strip() and not line.strip().startswith("#")]
    assert rules == [
        "abi <abi/4.0>,",
        "include <tunables/global>",
        "profile runsc /usr/local/lib/gvisor/runsc flags=(unconfined) {",
        "userns,",
        "include if exists <local/runsc>",
        "}",
    ]


def test_an_ordinary_path_gives_the_static_profile_with_that_path(tmp_path):
    runsc = _executable(tmp_path / "gvisor" / "runsc")
    assert backends.apparmor_profile(str(runsc)) == _static_profile().replace(
        "profile runsc /usr/local/lib/gvisor/runsc ", f"profile runsc {runsc} ")


def test_a_link_is_resolved_explicit_or_not(tmp_path, monkeypatch):
    target = _executable(tmp_path / "lib" / "gvisor" / "runsc")
    link = tmp_path / "bin" / "runsc"
    link.parent.mkdir()
    link.symlink_to(target)
    named = f"profile runsc {target} flags=(unconfined)"
    assert named in backends.apparmor_profile(str(link))      # --runsc given
    monkeypatch.setenv("PATH", str(link.parent))
    assert named in backends.apparmor_profile()               # found on PATH


@pytest.mark.parametrize("name", [
    "bin[ab]", "q\"uote", "new\nline", "a space", "com,ma", "star*", "brace{x}",
    "hat^", "back\\slash", "hash#", "quest?",
], ids=lambda n: repr(n))
def test_a_path_that_is_a_pattern_or_breaks_the_rule_is_refused(tmp_path, name):
    runsc = _executable(tmp_path / name / "runsc")
    with pytest.raises(backends.ProfilePathRefused, match="cannot be named"):
        backends.apparmor_profile(str(runsc))


@pytest.mark.parametrize("given,why", [
    ("/{bin,usr/bin}/**", "not an executable file"),
    ("relative/runsc", "must be absolute"),
], ids=["glob", "relative"])
def test_a_path_that_is_no_executable_file_is_refused(given, why):
    with pytest.raises(backends.ProfilePathRefused, match=why):
        backends.apparmor_profile(given)


def test_a_file_that_cannot_be_run_is_refused(tmp_path):
    plain = tmp_path / "runsc"
    plain.write_text("", encoding="utf-8")
    plain.chmod(0o644)
    for given in (plain, tmp_path):
        with pytest.raises(backends.ProfilePathRefused, match="not an executable file"):
            backends.apparmor_profile(str(given))


def test_no_runsc_and_no_path_is_refused(monkeypatch):
    monkeypatch.setattr(backends.shutil, "which", lambda name: None)
    with pytest.raises(backends.ProfilePathRefused, match="not on PATH"):
        backends.apparmor_profile()


def test_the_cli_prints_the_profile_or_refuses_and_lists_the_reasons(tmp_path):
    from click.testing import CliRunner

    from nazelo.cli import main

    runner = CliRunner()
    runsc = _executable(tmp_path / "x" / "runsc")
    printed = runner.invoke(main, ["apparmor-profile", "--runsc", str(runsc)])
    assert printed.exit_code == 0
    assert f"profile runsc {runsc} flags=(unconfined)" in printed.output
    refused = runner.invoke(main, ["apparmor-profile", "--runsc", "/{bin,usr/bin}/**"])
    assert refused.exit_code == 1 and "not an executable file" in refused.output
    assert "profile runsc" not in refused.output             # nothing to load
    listed = json.loads(runner.invoke(main, ["backends", "--json"]).output)
    assert all("reason" in row for row in listed)


def test_the_probe_is_public():
    from nazelo import sandbox_api

    assert sandbox_api.probe_tl3 is probe_tl3
    assert sandbox_api.apparmor_profile is backends.apparmor_profile


# --- this host, for real ------------------------------------------------------------


@pytest.mark.skipif(platform.system() != "Linux" or shutil.which("runsc") is None,
                    reason="needs gVisor's runsc")
def test_the_probe_and_a_real_run_agree_on_this_host(tmp_path, real_trial):
    """Whatever this host allows, the probe and a TL3 run give one answer —
    and a run that cannot start says ``isolation_unavailable``, never a bare
    exit status. NAZELO_TL3_EXPECT (``works`` / ``refused``) pins the answer
    where CI knows it: ubuntu-24.04 without, then with, the profile."""
    probe = probe_tl3(refresh=True)
    profile = SandboxProfile(trust_level=TrustLevel.ISOLATED, owner="t", ttl_seconds=600,
                             capabilities=frozenset({"exec", "fs:read:workspace"}))
    result = GVisorExecutionBackend(workspace_path=tmp_path, profile=profile).execute(
        ExecutionRequest(command=["/bin/sh", "-c", "echo ran-at-tl3"], timeout=120))
    ran = result.exit_code == 0 and result.stdout.strip() == "ran-at-tl3"
    print(f"\nthis host: probe={probe}; run exit={result.exit_code} "
          f"reason={result.reason} stdout={result.stdout.strip()!r}")
    assert probe.ok is ran, (probe, result.stderr)
    if not ran:
        assert result.reason is RunRefusal.ISOLATION_UNAVAILABLE, result.stderr
    expected = os.environ.get("NAZELO_TL3_EXPECT")
    if expected == "works":
        assert ran, result.stderr
    elif expected == "refused":
        assert not ran and "AppArmor restricts unprivileged user namespaces" in probe.reason
        assert "AppArmor restricts unprivileged user namespaces" in result.stderr


def test_runsc_leaves_the_cgroup_to_nazelo_when_nazelo_made_it():
    """runsc release-20261221 began making a cgroup of its own for a spec that
    names resources, and a rootless runsc cannot: every limited TL3 run was
    refused. naZelo makes that cgroup itself and starts runsc inside it."""
    from nazelo.backends import _runsc_argv

    plain = _runsc_argv("runsc", "/r", "/b", "c", network_isolated=True, host_uds=False,
                        log_fd=5)
    limited = _runsc_argv("runsc", "/r", "/b", "c", network_isolated=True, host_uds=False,
                          log_fd=5, ignore_cgroups=True)
    assert "--ignore-cgroups" not in plain
    assert "--ignore-cgroups" in limited
    assert limited.index("--ignore-cgroups") < limited.index("run")
