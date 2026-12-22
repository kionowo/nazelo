"""Two runs must not share gVisor's state directory.

For ``--network=none`` gVisor keeps a ``null-netns`` sentinel in its ``--root``
directory and binds a fresh network namespace onto it. A privileged run leaves
that file behind, owned by root, mode 444, and still mounted; every later
unprivileged run that shares the directory is then refused with an error that
names a file descriptor and neither the sentinel nor the identity that left it.

Reproduced by hand before this was fixed, in three steps on one workspace:
an unprivileged run, then a privileged one, then an unprivileged one — the
third failed with ``cannot create gofer process: error setting namespace of
type network``. The same three steps pass now.

That sequence needs two identities, so it cannot run here. What these tests
hold is the mechanism underneath it: the directory is per sandbox, so there is
nothing to share, and it is given back when the run ends.
"""

from __future__ import annotations

import pathlib
from unittest.mock import MagicMock, patch

from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, TrustLevel, issue_token, set_signing_key


def _profile() -> SandboxProfile:
    return SandboxProfile(
        trust_level=TrustLevel.ISOLATED,
        owner="test",
        capabilities=frozenset({"exec", "fs:read:workspace"}),
        ttl_seconds=3600,
    )


def _run_once(tmp_path: pathlib.Path, state_dir: pathlib.Path) -> list[str]:
    """Run one sandbox with runsc faked out, and return the argv it was given."""
    from nazelo.backends import GVisorExecutionBackend

    set_signing_key(b"\x2b" * 32)
    profile = _profile()
    proc = MagicMock(pid=4321, returncode=0)
    proc.communicate.return_value = ("ok", "")
    seen: list[list[str]] = []

    def record(argv, *a, **kw):
        seen.append(list(argv))
        return proc

    with patch("nazelo.backends.subprocess.Popen", side_effect=record), \
            patch("nazelo.backends.subprocess.run"), \
            patch("nazelo.backends.shutil.which", return_value="/usr/bin/runsc"):
        # The workspace beside the state directory, never around it: a state
        # directory inside the workspace is refused.
        workspace = tmp_path / "ws"
        workspace.mkdir(exist_ok=True)
        backend = GVisorExecutionBackend(
            workspace_path=workspace, profile=profile,
            token=issue_token(profile), state_dir=state_dir,
        )
        backend.execute(ExecutionRequest(command="true"))
    assert seen, "runsc was never launched"
    return seen[0]


def _root_of(argv: list[str]) -> str:
    return argv[argv.index("--root") + 1]


def test_two_runs_do_not_share_the_state_directory(tmp_path) -> None:
    state = tmp_path / "state"
    first = _root_of(_run_once(tmp_path, state))
    second = _root_of(_run_once(tmp_path, state))
    assert first != second, (
        "both runs were given the same gVisor --root. One directory shared "
        "between runs is one sentinel shared between the identities that ran "
        "them, which is the defect this exists to prevent."
    )


def test_the_state_directory_is_given_back_when_the_run_ends(tmp_path) -> None:
    state = tmp_path / "state"
    root = pathlib.Path(_root_of(_run_once(tmp_path, state)))
    assert not root.exists(), (
        f"{root} outlived its run. What it holds is harmless — an empty network "
        "namespace and a stopped container's registry entry — but it does not "
        "clear by itself, and one per run accumulates."
    )


def test_the_directory_is_named_after_the_sandbox_it_belongs_to(tmp_path) -> None:
    state = tmp_path / "state"
    argv = _run_once(tmp_path, state)
    root = pathlib.Path(_root_of(argv))
    # The container id carries the sandbox id, and so must the directory: a
    # leftover has to say which run left it.
    container_id = argv[-1]
    assert root.name and root.name in container_id, (
        f"the state directory {root.name!r} does not name the sandbox in "
        f"{container_id!r}, so a leftover cannot be traced to its run."
    )
