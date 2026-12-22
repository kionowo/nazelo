"""Tests for nazelo.network_rules — human-readable egress rules."""

import socket
from unittest.mock import patch

import pytest

from nazelo.network_rules import (
    NetworkRule,
    RuleAction,
    RuleTarget,
    get_preset,
    resolve_rules,
)


def _ports_for_dest(clauses, cidr):
    """Union of ports permitted by clauses whose destination is *cidr*."""
    ports: set[int] = set()
    for c in clauses:
        if cidr in c.cidrs:
            ports.update(c.ports)
    return ports

# ---------------------------------------------------------------------------
# NetworkRule construction
# ---------------------------------------------------------------------------


class TestNetworkRuleConstruction:

    def test_allow_domain_defaults(self):
        rule = NetworkRule.allow_domain("github.com")
        assert rule.action == RuleAction.ALLOW
        assert rule.target == RuleTarget.DOMAIN
        assert rule.value == "github.com"
        assert rule.ports == (80, 443)

    def test_allow_domain_custom_ports(self):
        rule = NetworkRule.allow_domain("registry.npmjs.org", ports=[443])
        assert rule.ports == (443,)

    def test_allow_domain_strips_whitespace(self):
        rule = NetworkRule.allow_domain("  PyPI.org  ")
        assert rule.value == "pypi.org"

    def test_allow_cidr(self):
        rule = NetworkRule.allow_cidr("10.0.0.0/8")
        assert rule.target == RuleTarget.CIDR
        assert rule.value == "10.0.0.0/8"
        assert rule.ports == ()

    def test_allow_cidr_with_ports(self):
        rule = NetworkRule.allow_cidr("192.168.1.0/24", ports=[5432, 6379])
        assert rule.ports == (5432, 6379)

    def test_allow_cidr_validates(self):
        with pytest.raises(ValueError):
            NetworkRule.allow_cidr("not-a-cidr")

    def test_allow_port(self):
        rule = NetworkRule.allow_port(5432)
        assert rule.target == RuleTarget.PORT
        assert rule.ports == (5432,)

    def test_deny_all(self):
        rule = NetworkRule.deny_all()
        assert rule.action == RuleAction.DENY
        assert rule.target == RuleTarget.ALL


# ---------------------------------------------------------------------------
# Serialization
# ---------------------------------------------------------------------------


class TestNetworkRuleSerialization:

    def test_roundtrip(self):
        rule = NetworkRule.allow_domain("example.com", ports=[443, 8080])
        data = rule.to_dict()
        restored = NetworkRule.from_dict(data)
        assert restored == rule

    def test_to_dict_shape(self):
        rule = NetworkRule.allow_port(80)
        d = rule.to_dict()
        assert d["action"] == "allow"
        assert d["target"] == "port"
        assert d["ports"] == [80]


# ---------------------------------------------------------------------------
# Display
# ---------------------------------------------------------------------------


class TestNetworkRuleStr:

    def test_domain_str(self):
        s = str(NetworkRule.allow_domain("github.com"))
        assert "github.com" in s
        assert "443" in s

    def test_cidr_str(self):
        s = str(NetworkRule.allow_cidr("10.0.0.0/8"))
        assert "10.0.0.0/8" in s

    def test_port_str(self):
        s = str(NetworkRule.allow_port(5432))
        assert "5432" in s

    def test_deny_all_str(self):
        s = str(NetworkRule.deny_all())
        assert "deny" in s


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------


class TestResolveRules:

    @patch("nazelo.network_rules.socket.getaddrinfo")
    def test_domain_resolves_to_ips(self, mock_dns):
        mock_dns.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("1.2.3.4", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("5.6.7.8", 0)),
        ]
        rules = [NetworkRule.allow_domain("example.com")]
        clauses = resolve_rules(rules)
        assert len(clauses) == 1
        c = clauses[0]
        assert set(c.cidrs) == {"1.2.3.4", "5.6.7.8"}
        assert set(c.ports) == {80, 443}
        assert c.any_dest is False

    def test_cidr_passed_through(self):
        rules = [NetworkRule.allow_cidr("10.0.0.0/8")]
        clauses = resolve_rules(rules)
        assert len(clauses) == 1
        c = clauses[0]
        assert c.cidrs == ("10.0.0.0/8",)
        # No ports named → any port allowed to that CIDR.
        assert c.any_port is True
        assert c.ports == ()

    def test_port_only(self):
        rules = [NetworkRule.allow_port(5432)]
        clauses = resolve_rules(rules)
        assert len(clauses) == 1
        c = clauses[0]
        assert c.any_dest is True
        assert c.cidrs == ()
        assert c.ports == (5432,)

    def test_deny_all_is_noop(self):
        # A lone deny yields zero clauses — the caller must treat that as
        # drop-all, never allow-all.
        assert resolve_rules([NetworkRule.deny_all()]) == []

    def test_targeted_deny_raises_not_silently_ignored(self):
        # A specific deny (a CIDR/domain/port) cannot be honored by an
        # allow-list model — silently skipping it would leave the destination
        # the caller meant to block reachable. It must fail loud instead.
        targeted_deny = NetworkRule(
            action=RuleAction.DENY,
            target=RuleTarget.CIDR,
            value="10.1.2.3/32",
            label="deny 10.1.2.3",
        )
        with pytest.raises(ValueError, match="allow-list only"):
            resolve_rules([NetworkRule.allow_cidr("10.0.0.0/8"), targeted_deny])

    @patch("nazelo.network_rules.socket.getaddrinfo")
    def test_ports_do_not_bleed_across_destinations(self, mock_dns):
        # Comment 3 core case: a domain allowed on :443, a CIDR (any port),
        # and a bare port. 443 must belong ONLY to the domain's IP; 5432 must
        # be a separate any-destination clause; the CIDR must not inherit 443.
        mock_dns.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", ("9.9.9.9", 0)),
        ]
        rules = [
            NetworkRule.allow_domain("example.com", ports=[443]),
            NetworkRule.allow_cidr("172.16.0.0/12"),
            NetworkRule.allow_port(5432),
        ]
        clauses = resolve_rules(rules)
        # 443 is paired only with the resolved domain IP.
        assert _ports_for_dest(clauses, "9.9.9.9") == {443}
        # The CIDR clause carries no explicit ports (any-port), and certainly
        # not 443 or 5432 as a *destination-bound* port.
        cidr_clause = next(c for c in clauses if "172.16.0.0/12" in c.cidrs)
        assert cidr_clause.ports == ()
        assert cidr_clause.any_port is True
        # 5432 lives on its own any-destination clause, not attached to a host.
        port_clause = next(c for c in clauses if c.any_dest)
        assert port_clause.ports == (5432,)
        assert port_clause.cidrs == ()

    @patch("nazelo.network_rules.socket.getaddrinfo", side_effect=socket.gaierror("fail"))
    def test_dns_failure_denies_rule_fail_closed(self, mock_dns):
        rules = [NetworkRule.allow_domain("nonexistent.invalid")]
        # DNS failed — the clause is not emitted (fail closed).
        assert resolve_rules(rules) == []

    @patch("nazelo.network_rules.socket.getaddrinfo")
    def test_partial_dns_failure_only_resolved_clause(self, mock_dns):
        def dns_side_effect(domain, *args, **kwargs):
            if domain == "good.com":
                return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("1.1.1.1", 0))]
            raise socket.gaierror("fail")

        mock_dns.side_effect = dns_side_effect
        rules = [
            NetworkRule.allow_domain("good.com", ports=[443]),
            NetworkRule.allow_domain("bad.com", ports=[8080]),
        ]
        clauses = resolve_rules(rules)
        assert len(clauses) == 1
        assert clauses[0].cidrs == ("1.1.1.1",)
        assert clauses[0].ports == (443,)
        # bad.com failed → no clause, so 8080 is reachable nowhere.
        assert all(8080 not in c.ports for c in clauses)

    @patch("nazelo.network_rules.socket.getaddrinfo", side_effect=socket.gaierror("fail"))
    def test_dns_failure_logs_warning(self, mock_dns, caplog):
        import logging

        with caplog.at_level(logging.WARNING, logger="nazelo.network_rules"):
            rules = [NetworkRule.allow_domain("failing.example")]
            resolve_rules(rules)
        assert any(
            "fail closed" in r.message.lower() or "denied" in r.message.lower()
            for r in caplog.records
        )

    def test_each_domain_keeps_its_own_ports(self):
        # Two domains with different port sets stay independent — no global
        # port pool that would over-grant.
        rules = [
            NetworkRule.allow_domain("a.com", ports=[443]),
            NetworkRule.allow_domain("b.com", ports=[80]),
        ]

        def dns_side_effect(domain, *args, **kwargs):
            ip = "1.1.1.1" if domain == "a.com" else "2.2.2.2"
            return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (ip, 0))]

        with patch("nazelo.network_rules.socket.getaddrinfo", side_effect=dns_side_effect):
            clauses = resolve_rules(rules)
        assert _ports_for_dest(clauses, "1.1.1.1") == {443}
        assert _ports_for_dest(clauses, "2.2.2.2") == {80}


# ---------------------------------------------------------------------------
# Presets
# ---------------------------------------------------------------------------


class TestPresets:

    def test_ci_pipeline_preset(self):
        rules = get_preset("ci-pipeline")
        domains = [r.value for r in rules]
        assert "github.com" in domains
        assert "pypi.org" in domains

    def test_internal_only_preset(self):
        rules = get_preset("internal-only")
        cidrs = [r.value for r in rules]
        assert "10.0.0.0/8" in cidrs
        assert "192.168.0.0/16" in cidrs

    def test_no_egress_preset(self):
        rules = get_preset("no-egress")
        assert len(rules) == 1
        assert rules[0].action == RuleAction.DENY

    def test_unknown_preset_raises(self):
        with pytest.raises(KeyError):
            get_preset("nonexistent")


# ---------------------------------------------------------------------------
# Transport-only resolution (protocol without ports)
# ---------------------------------------------------------------------------


class TestTransportOnlyResolution:

    def test_udp_only_transport_no_ports(self):
        """CIDR rule with transport=udp and no ports → udp any-port clause."""
        rules = [NetworkRule.allow_cidr("10.0.0.0/8", transport="udp")]
        clauses = resolve_rules(rules)
        assert len(clauses) == 1
        c = clauses[0]
        assert c.transport == "udp"
        assert c.any_port is True
        assert c.cidrs == ("10.0.0.0/8",)

    def test_tcp_only_transport_no_ports(self):
        """CIDR rule with transport=tcp and no ports → tcp any-port clause."""
        rules = [NetworkRule.allow_cidr("10.0.0.0/8", transport="tcp")]
        clauses = resolve_rules(rules)
        assert len(clauses) == 1
        assert clauses[0].transport == "tcp"
        assert clauses[0].any_port is True

    def test_transport_with_ports_keeps_port_bound(self):
        """When ports are specified, the clause stays port-bound (not any-port)."""
        rules = [NetworkRule.allow_cidr("10.0.0.0/8", ports=[502], transport="tcp")]
        clauses = resolve_rules(rules)
        assert len(clauses) == 1
        c = clauses[0]
        assert c.transport == "tcp"
        assert c.any_port is False
        assert c.ports == (502,)


# ---------------------------------------------------------------------------
# Integration with SandboxProfile
# ---------------------------------------------------------------------------


class TestSandboxProfileIntegration:

    def test_profile_with_network_rules(self):
        from nazelo.tokens import SandboxProfile, TrustLevel

        rules = (
            NetworkRule.allow_domain("github.com"),
            NetworkRule.allow_port(5432),
        )
        profile = SandboxProfile(
            trust_level=TrustLevel.CONTAINED,
            capabilities=frozenset({"exec", "egress"}),
            ttl_seconds=300,
            owner="test",
            network_rules=rules,
        )
        assert len(profile.network_rules) == 2
        assert profile.network_rules[0].value == "github.com"

    def test_profile_without_network_rules_backward_compat(self):
        from nazelo.tokens import SandboxProfile, TrustLevel

        profile = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=60,
            owner="test",
        )
        assert profile.network_rules == ()

    def test_new_execution_profile_preserves_rules(self):
        from nazelo.tokens import SandboxProfile, TrustLevel, new_execution_profile

        rules = (NetworkRule.allow_domain("pypi.org"),)
        template = SandboxProfile(
            trust_level=TrustLevel.ISOLATED,
            capabilities=frozenset({"exec", "egress"}),
            ttl_seconds=120,
            owner="ci",
            network_rules=rules,
        )
        profile = new_execution_profile(template)
        assert profile.network_rules == rules
        assert profile.sandbox_id != template.sandbox_id

    def test_token_includes_network_rules_in_signature(self):
        from nazelo.tokens import SandboxProfile, TrustLevel, issue_token

        rules = (NetworkRule.allow_domain("example.com"),)
        profile_with = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=60,
            owner="test",
            sandbox_id="fixed",
            network_rules=rules,
        )
        profile_without = SandboxProfile(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({"exec"}),
            ttl_seconds=60,
            owner="test",
            sandbox_id="fixed",
        )
        sig_with = issue_token(profile_with).signature
        sig_without = issue_token(profile_without).signature
        # Different rules -> different signature
        assert sig_with != sig_without


# ---------------------------------------------------------------------------
# transport / port validation (Traycer C3)
# ---------------------------------------------------------------------------


class TestTransportAndPortValidation:
    """A typo'd transport ('tpc') is compiled as 'any' by the eBPF generator,
    silently widening a signed rule. Reject at construction and at resolve."""

    def test_invalid_transport_rejected_at_construction(self):
        import pytest

        from nazelo.network_rules import NetworkRule
        with pytest.raises(ValueError, match="transport"):
            NetworkRule.allow_domain("pypi.org", ports=[443], transport="tpc")

    def test_invalid_transport_via_from_dict_rejected(self):
        import pytest

        from nazelo.network_rules import NetworkRule
        with pytest.raises(ValueError, match="transport"):
            NetworkRule.from_dict({
                "action": "allow", "target": "domain", "value": "x",
                "ports": [443], "transport": "sctp",
            })

    def test_out_of_range_port_rejected(self):
        import pytest

        from nazelo.network_rules import NetworkRule
        with pytest.raises(ValueError, match="port"):
            NetworkRule.allow_cidr("10.0.0.0/8", ports=[70000])

    def test_valid_transports_accepted(self):
        from nazelo.network_rules import NetworkRule
        for t in ("tcp", "udp", "any"):
            NetworkRule.allow_domain("pypi.org", ports=[443], transport=t)

    def test_resolve_rejects_a_bypassed_invalid_transport(self):
        import pytest

        from nazelo.network_rules import NetworkRule, RuleAction, RuleTarget, resolve_rules
        # object.__new__ bypasses __post_init__ — resolve must still catch it.
        rule = object.__new__(NetworkRule)
        object.__setattr__(rule, "action", RuleAction.ALLOW)
        object.__setattr__(rule, "target", RuleTarget.CIDR)
        object.__setattr__(rule, "value", "10.0.0.0/8")
        object.__setattr__(rule, "ports", (443,))
        object.__setattr__(rule, "label", "")
        object.__setattr__(rule, "transport", "tpc")
        with pytest.raises(ValueError, match="transport"):
            resolve_rules([rule])
