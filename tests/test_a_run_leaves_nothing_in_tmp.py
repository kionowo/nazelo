"""A test run leaves nothing in the temporary directory.

Launch gates, OCI bundles, L7 certificate directories and service doors piled
up in ``$TMPDIR`` — ~120 after a few full runs — and a root run left a
``pytest-of-root`` the next unprivileged one could not remove. The suite now
runs in a directory of its own, removed at the end, and holds every test to
leaving the temporary directory as it found it (``tests/conftest.py``). Here a
session of its own shows both.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

CONFTEST = (Path(__file__).parent / "conftest.py").read_text(encoding="utf-8")


def test_the_session_has_a_temporary_directory_of_its_own():
    tmp = Path(tempfile.gettempdir())
    assert tmp.name == "t" and tmp.parent.name.startswith("nazelo-pytest-")
    assert os.environ["TMPDIR"] == str(tmp)          # for the processes it starts


def test_a_test_that_leaves_something_fails_and_the_session_leaves_nothing(
        pytester, monkeypatch):
    import nazelo

    # The session runs elsewhere: it must import this naZelo, not another.
    monkeypatch.setenv("PYTHONPATH", str(Path(nazelo.__file__).resolve().parents[1]))
    pytester.makeconftest(CONFTEST)
    pytester.makepyfile(test_leaks="""
        import tempfile

        def test_leaves_a_directory():
            tempfile.mkdtemp(prefix="nazelo-gate-")

        def test_leaves_nothing(tmp_path):
            (tmp_path / "kept-in-tmp-path").write_text("ok")
    """)
    outer = set(os.listdir(tempfile.gettempdir()))
    result = pytester.runpytest_subprocess("-p", "no:cacheprovider")
    result.assert_outcomes(passed=2, errors=1)
    result.stdout.fnmatch_lines(["*left in the temporary directory: ['nazelo-gate-*"])
    # The inner session's own directory — its tmp_paths included — is gone.
    assert set(os.listdir(tempfile.gettempdir())) == outer


def test_a_run_that_leaves_something_where_it_started_fails(pytester, monkeypatch):
    """Written past the private TMPDIR — into the one the run was started
    with — no test's guard sees it: the session's does, and the run fails by
    its exit status, whatever it prints (``-qq`` prints no summary)."""
    import nazelo

    monkeypatch.setenv("PYTHONPATH", str(Path(nazelo.__file__).resolve().parents[1]))
    started_in = tempfile.gettempdir()  # the inner run's starting TMPDIR
    monkeypatch.setenv("STRAY_DIR", started_in)
    pytester.makeconftest(CONFTEST)
    pytester.makepyfile(test_stray="""
        import os

        def test_writes_where_the_run_started():
            open(os.path.join(os.environ["STRAY_DIR"], "nazelo-stray"), "w").close()
    """)
    try:
        result = pytester.runpytest_subprocess("-p", "no:cacheprovider", "-qq")
        assert result.ret == 1, result.stdout.str()  # the test itself passed
        result.stdout.fnmatch_lines(["*left in the temporary directory by this run:*nazelo-stray*"])
    finally:
        Path(started_in, "nazelo-stray").unlink(missing_ok=True)
