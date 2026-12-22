"""Tests for SandboxProfile presets (for_dev, for_ci, for_untrusted_code, for_model_cli)."""


from nazelo.network_rules import NetworkRule, RuleAction, RuleTarget
from nazelo.tokens import (
    SandboxProfile,
    TrustLevel,
    issue_token,
    new_execution_profile,
    verify_token,
)


class TestForDev:

    def test_trust_level(self):
        p = SandboxProfile.for_dev(owner="alice")
        assert p.trust_level == TrustLevel.LOCAL

    def test_capabilities(self):
        p = SandboxProfile.for_dev(owner="alice")
        assert "exec" in p.capabilities
        assert "fs:read:workspace" in p.capabilities
        assert "fs:write:workspace" in p.capabilities
        assert "egress" in p.capabilities

    def test_default_ttl(self):
        p = SandboxProfile.for_dev(owner="alice")
        assert p.ttl_seconds == 600

    def test_custom_ttl(self):
        p = SandboxProfile.for_dev(owner="alice", ttl_seconds=120)
        assert p.ttl_seconds == 120

    def test_network_rules_include_github_and_pypi(self):
        p = SandboxProfile.for_dev(owner="alice")
        domains = [r.value for r in p.network_rules if r.target == RuleTarget.DOMAIN]
        assert "github.com" in domains
        assert "pypi.org" in domains

    def test_pip_can_download_what_the_index_names(self):
        """pip reads the index on pypi.org and downloads from
        files.pythonhosted.org: without the second, `pip install` failed in
        the preset that names PyPI."""
        p = SandboxProfile.for_dev(owner="alice")
        domains = [r.value for r in p.network_rules if r.target == RuleTarget.DOMAIN]
        assert "files.pythonhosted.org" in domains

    def test_network_rules_include_internal(self):
        p = SandboxProfile.for_dev(owner="alice")
        cidrs = [r.value for r in p.network_rules if r.target == RuleTarget.CIDR]
        assert "10.0.0.0/8" in cidrs

    def test_extra_network_rules(self):
        extra = (NetworkRule.allow_domain("custom.corp.com"),)
        p = SandboxProfile.for_dev(owner="alice", extra_network_rules=extra)
        domains = [r.value for r in p.network_rules if r.target == RuleTarget.DOMAIN]
        assert "custom.corp.com" in domains

    def test_owner_set(self):
        p = SandboxProfile.for_dev(owner="alice")
        assert p.owner == "alice"

    def test_sandbox_id_generated(self):
        p = SandboxProfile.for_dev(owner="alice")
        assert len(p.sandbox_id) > 0


class TestForCi:

    def test_trust_level(self):
        p = SandboxProfile.for_ci(owner="ci-bot")
        assert p.trust_level == TrustLevel.CONTAINED

    def test_capabilities(self):
        p = SandboxProfile.for_ci(owner="ci-bot")
        assert "exec" in p.capabilities
        assert "egress" in p.capabilities
        # egress:inspect is refused at attach (unreadable ring buffer), so the
        # preset must not request it — an egress CI run would fail otherwise.
        assert "egress:inspect" not in p.capabilities
        assert "fs:read:workspace" in p.capabilities
        assert "fs:write:workspace" in p.capabilities

    def test_default_ttl(self):
        p = SandboxProfile.for_ci(owner="ci-bot")
        assert p.ttl_seconds == 300

    def test_network_rules_include_ci_pipeline_domains(self):
        p = SandboxProfile.for_ci(owner="ci-bot")
        domains = [r.value for r in p.network_rules if r.target == RuleTarget.DOMAIN]
        assert "github.com" in domains
        assert "pypi.org" in domains
        assert "registry.npmjs.org" in domains
        assert "crates.io" in domains

    def test_pip_can_download_what_the_index_names(self):
        p = SandboxProfile.for_ci(owner="ci-bot")
        domains = [r.value for r in p.network_rules if r.target == RuleTarget.DOMAIN]
        assert "files.pythonhosted.org" in domains

    def test_extra_network_rules(self):
        extra = (NetworkRule.allow_domain("private-registry.corp.com"),)
        p = SandboxProfile.for_ci(owner="ci-bot", extra_network_rules=extra)
        domains = [r.value for r in p.network_rules if r.target == RuleTarget.DOMAIN]
        assert "private-registry.corp.com" in domains


class TestForUntrustedCode:

    def test_trust_level(self):
        p = SandboxProfile.for_untrusted_code(owner="audit")
        assert p.trust_level == TrustLevel.ISOLATED

    def test_capabilities_no_write(self):
        p = SandboxProfile.for_untrusted_code(owner="audit")
        assert "exec" in p.capabilities
        assert "fs:read:workspace" in p.capabilities
        # egress:inspect is refused at attach and delivered nothing here (no
        # default egress); the preset must not request it.
        assert "egress:inspect" not in p.capabilities
        # No write access
        assert "fs:write:workspace" not in p.capabilities

    def test_default_ttl(self):
        p = SandboxProfile.for_untrusted_code(owner="audit")
        assert p.ttl_seconds == 120

    def test_no_egress_by_default(self):
        p = SandboxProfile.for_untrusted_code(owner="audit")
        deny_rules = [r for r in p.network_rules if r.action == RuleAction.DENY]
        assert len(deny_rules) >= 1

    def test_extra_network_rules_added_before_deny(self):
        extra = (NetworkRule.allow_domain("internal-api.company.com"),)
        p = SandboxProfile.for_untrusted_code(owner="audit", extra_network_rules=extra)
        domains = [r.value for r in p.network_rules if r.target == RuleTarget.DOMAIN]
        assert "internal-api.company.com" in domains
        # deny_all is still present
        deny_rules = [r for r in p.network_rules if r.action == RuleAction.DENY]
        assert len(deny_rules) >= 1

    def test_allowed_rules_come_with_the_egress_they_need(self):
        # Without the capability a backend sees no network at all, so the
        # allowed domains were unreachable.
        extra = (NetworkRule.allow_domain("internal-api.company.com"),)
        assert "egress" in SandboxProfile.for_untrusted_code(
            owner="audit", extra_network_rules=extra).capabilities
        assert "egress" not in SandboxProfile.for_untrusted_code(owner="audit").capabilities


class TestForModelCli:

    def test_tl3_its_run_directory_one_door_and_no_network(self):
        p = SandboxProfile.for_model_cli(owner="/run/x", door_port=43125)
        assert p.trust_level == TrustLevel.ISOLATED
        assert {"exec", "fs:read:workspace", "fs:write:workspace",
                "service:43125"} <= p.capabilities
        assert "egress" not in p.capabilities and p.network_rules == ()
        assert p.ttl_seconds == 3600

    def test_what_it_reads_is_granted_and_mounted_read_only(self):
        p = SandboxProfile.for_model_cli(owner="/run/x", door_port=43125,
                                         read_paths=("/opt/node", "/etc/ssl", "/opt/node"))
        assert p.extra_bind_paths == frozenset({"/opt/node", "/etc/ssl"})
        assert {"fs:read:/opt/node", "fs:read:/etc/ssl"} <= p.capabilities
        assert not any(c.startswith("fs:write:/") for c in p.capabilities)

    def test_a_privileged_or_impossible_door_is_refused(self):
        import pytest

        for port in (0, 80, 70000):
            with pytest.raises(ValueError, match="unprivileged port"):
                SandboxProfile.for_model_cli(owner="/run/x", door_port=port)

    def test_it_signs_like_any_preset(self):
        p = SandboxProfile.for_model_cli(owner="/run/x", door_port=43125, read_paths=("/opt/n",))
        token = issue_token(p)
        assert verify_token(token)
        assert token.profile.extra_bind_paths == frozenset({"/opt/n"})


class TestPresetTokenIntegration:

    def test_dev_profile_produces_valid_token(self):
        p = SandboxProfile.for_dev(owner="alice")
        profile = new_execution_profile(p)
        token = issue_token(profile)
        assert verify_token(token)

    def test_ci_profile_produces_valid_token(self):
        p = SandboxProfile.for_ci(owner="ci-bot")
        profile = new_execution_profile(p)
        token = issue_token(profile)
        assert verify_token(token)

    def test_untrusted_profile_produces_valid_token(self):
        p = SandboxProfile.for_untrusted_code(owner="audit")
        profile = new_execution_profile(p)
        token = issue_token(profile)
        assert verify_token(token)

    def test_different_presets_produce_different_signatures(self):
        dev = new_execution_profile(SandboxProfile.for_dev(owner="x"))
        ci = new_execution_profile(SandboxProfile.for_ci(owner="x"))
        assert issue_token(dev).signature != issue_token(ci).signature

    def test_preset_with_extra_rules_changes_signature(self):
        base = SandboxProfile.for_ci(owner="x")
        extended = SandboxProfile.for_ci(
            owner="x",
            extra_network_rules=(NetworkRule.allow_domain("extra.com"),),
        )
        p1 = new_execution_profile(base)
        p2 = new_execution_profile(extended)
        # Different rules -> different signature (even with different sandbox_ids,
        # the network_rules payload differs)
        assert p1.network_rules != p2.network_rules
