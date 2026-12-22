"""An ``--allow`` name that does not resolve is refused before anything starts.

The filter allows the addresses a name resolves to when the run starts
(network_rules.resolve_rules), and drops one that resolves to none,
fail-closed. So ``--allow private-registry.corp.com`` with a name that did not
resolve allowed nothing, and the run went on without a word: exit 0, and a
command that then could not reach the host the operator had allowed.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from click.testing import CliRunner

from nazelo import network_rules
from nazelo.cli import main


def _resolving_only(*names):
    return lambda domain: ["192.0.2.1"] if domain in names else []


def _no_backend(**_kw):
    raise AssertionError("a backend was made for a run that should have been refused")


@pytest.mark.parametrize("argv", [
    ["-c", "exec", "-c", "fs:read:workspace", "--allow", "github.com",
     "--allow", "private-registry.corp.com"],
    ["--preset", "ci", "--allow", "private-registry.corp.com"],
], ids=["manual", "preset"])
def test_an_allow_that_does_not_resolve_is_refused_before_anything_starts(monkeypatch, argv):
    monkeypatch.setattr(network_rules, "_resolve_domain", _resolving_only("github.com"))
    with patch("nazelo.backends.TrustLevel1Backend", _no_backend), \
            patch("nazelo.backends.TrustLevel2Backend", _no_backend):
        result = CliRunner().invoke(main, ["run", *argv, "true"])
    assert result.exit_code == 1, result.output
    assert "--allow private-registry.corp.com: this name does not resolve" in result.output
    assert "Nothing ran" in result.output
    assert "github.com" not in result.output.split("Nothing ran")[0]


def test_several_names_that_do_not_resolve_are_named_together(monkeypatch):
    monkeypatch.setattr(network_rules, "_resolve_domain", _resolving_only())
    with patch("nazelo.backends.TrustLevel1Backend", _no_backend):
        result = CliRunner().invoke(main, ["run", "-c", "exec", "-c", "fs:read:workspace",
                                           "-a", "a.corp.test", "-a", "b.corp.test", "true"])
    assert result.exit_code == 1
    assert "--allow a.corp.test, b.corp.test: these names do not resolve" in result.output


def test_addresses_and_ports_need_no_resolving(monkeypatch):
    monkeypatch.setattr(network_rules, "_resolve_domain", _resolving_only())
    rules = [network_rules.NetworkRule.allow_cidr("10.0.0.0/8"),
             network_rules.NetworkRule.allow_port(5432)]
    assert network_rules.unresolvable_domains(rules) == []
