"""Shared by the root integration tests."""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path

import pytest

from nazelo.backends import handed_base, workload_identity


def make_workspace() -> Path:
    """A workspace as a user has one: theirs.

    As root a TL1/TL2 workload runs as the invoking user (workload_identity),
    and a directory pytest made as root — under /tmp/pytest-of-root, 0700 — is
    one that user can neither reach nor write: bwrap refuses to mount it. A
    real workspace is the user's own checkout, so the tests give them one, where
    that user can pass (handed_base: this suite's TMPDIR is root's, 0700)."""
    ident = workload_identity()
    path = Path(tempfile.mkdtemp(prefix="nazelo-it-ws-", dir=handed_base(ident)))
    if ident is not None:
        os.chown(path, ident.uid, ident.gid)
    return path


@pytest.fixture
def workspace():
    path = make_workspace()
    yield path
    shutil.rmtree(path, ignore_errors=True)


@pytest.fixture(scope="module")
def module_workspace():
    path = make_workspace()
    yield path
    shutil.rmtree(path, ignore_errors=True)
