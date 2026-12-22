"""The run_id `nazelo run` prints is on a line of its own.

A command whose stderr did not end with a newline had ``run_id:`` glued to
its last word: an evidence refusal read "...could never be shown to have
happened.run_id: 4997...".
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from click.testing import CliRunner

from nazelo.cli import main
from nazelo.protocols import ExecutionResult, VerificationStatus


def _backend_saying(stderr: str):
    class _Fake:
        def __init__(self, **kw):
            self._run_id = kw["run_id"]

        def is_available(self):
            return True

        def execute(self, request):
            return ExecutionResult(command="x", exit_code=0, stdout="", stderr=stderr,
                                   verification_status=VerificationStatus.PASSED,
                                   backend_name="fake")
    return _Fake


@pytest.mark.parametrize("stderr", ["oops", "oops\n"], ids=["no-newline", "newline"])
def test_the_run_id_is_on_a_line_of_its_own(stderr):
    with patch("nazelo.backends.TrustLevel1Backend", _backend_saying(stderr)):
        result = CliRunner().invoke(main, ["run", "-c", "exec", "-c", "fs:read:workspace",
                                           "true"])
    assert result.exit_code == 0, result.output
    # One newline, never none, never a blank line.
    assert "oops\nrun_id: " in result.output
