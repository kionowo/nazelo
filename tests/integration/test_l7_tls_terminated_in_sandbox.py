"""--l7 with TLS terminated at the proxy, in a real sandbox.

The sandbox is told to trust a CA made for this run, and only for this run. The
proxy then reads each HTTPS request and decides it on its method, which SNI
alone could not see. Real namespaces, real eBPF, and a real upstream reached
over the network with its own certificate checked.

    sudo env PATH="$PATH" python -m pytest tests/integration/test_l7_tls_terminated_in_sandbox.py
"""

from __future__ import annotations

import os
import shutil
import socket

import pytest

from nazelo.backends import TrustLevel1Backend
from nazelo.ebpf_egress import EbpfEgressController
from nazelo.l7_proxy import HostPolicy, TlsMode
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, TrustLevel, set_signing_key

HOST = "example.com"


def _resolves(host: str) -> bool:
    try:
        socket.gethostbyname(host)
        return True
    except OSError:
        return False


_WHY = []
if os.geteuid() != 0:
    _WHY.append("not root")
if not shutil.which("bwrap"):
    _WHY.append("bwrap is not on PATH")
_r = EbpfEgressController.unavailable_reason()
if _r is not None:
    _WHY.append(f"the eBPF egress filter cannot attach here ({_r[0]})")
if not _resolves(HOST):
    _WHY.append(f"{HOST} does not resolve (no outbound DNS)")
_UNVERIFIED = "UNVERIFIED here: " + "; ".join(_WHY)
if _WHY and os.environ.get("NAZELO_REQUIRE_NETNS_COVERAGE") == "1":
    raise RuntimeError(_UNVERIFIED + " NAZELO_REQUIRE_NETNS_COVERAGE=1 demands it run here.")
pytestmark = pytest.mark.skipif(bool(_WHY), reason=_UNVERIFIED)


class _Rec:
    def __init__(self):
        self.events = []

    def record_sandbox_event(self, event, details):
        self.events.append((event, details))
        return True

    def record(self, *a, **k):
        return True


# The client trusts what the sandbox gives it: the default context, which reads
# SSL_CERT_FILE. Nothing in the workload knows a proxy is there.
_PROBE = r"""
import os, ssl, sys, urllib.request, urllib.error
def call(method):
    req = urllib.request.Request("https://example.com/", method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return "OPEN-%d" % r.status
    except urllib.error.HTTPError as e:
        return "OPEN-%d" % e.code
    except Exception as e:
        # The reason too: "BLOCKED-URLError" alone hid a certificate refusal.
        return "BLOCKED-%s %s" % (type(e).__name__, str(e)[:160])
print("runtime", sys.version.split()[0], ssl.OPENSSL_VERSION)
print("get", call("GET"))
print("delete", call("DELETE"))
print("bundle", os.environ.get("SSL_CERT_FILE", "-"))
"""


@pytest.fixture(scope="module")
def outcome(tmp_path_factory, module_workspace):
    set_signing_key(os.urandom(32))
    rec = _Rec()
    policy = {HOST: (HostPolicy(host=HOST, protocol="tls", port=443,
                                tls_mode=TlsMode.TERMINATE,
                                allowed_methods=("GET",)),)}
    profile = SandboxProfile(trust_level=TrustLevel.LOCAL, owner="t", ttl_seconds=600,
                             capabilities=frozenset({"exec", "fs:read:workspace", "egress"}))
    state = tmp_path_factory.mktemp("state")
    backend = TrustLevel1Backend(
        # The invoking user's (conftest.make_workspace): as root the workload
        # runs as that user, not as root.
        workspace_path=module_workspace, profile=profile,
        egress_controller=EbpfEgressController(rec), evidence_recorder=rec,
        l7_policy=policy, state_dir=str(state))
    result = backend.execute(ExecutionRequest(
        command=["python3", "-c", _PROBE], timeout=120))
    lines = dict(ln.split(None, 1) for ln in result.stdout.splitlines() if ln.strip())
    # What the sandbox ran on decides how strictly it verifies (Python 3.13+
    # is strict by default): shown on every CI run, not only a failing one.
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        try:
            with open(summary, "a", encoding="utf-8") as f:
                f.write(f"L7 TLS sandbox runtime: `{lines.get('runtime', '?')}`\n")
        except OSError:
            pass  # a report, never a reason for the test to fail
    decisions = [d for ev, det in rec.events if ev == "sandbox.l7.decision"
                 for d in det["decisions"]]
    return result, lines, decisions, state


def test_an_allowed_https_get_goes_through_decrypted(outcome):
    result, lines, decisions, _ = outcome
    assert lines.get("get", "").startswith("OPEN-"), (lines, result.stderr)
    get = [d for d in decisions if d.get("method") == "GET"]
    assert get and get[0]["action"] == "allow", decisions
    # The method was seen: no 'unavailable' on a terminated host.
    assert get[0]["observation"] == "complete", decisions


def test_a_forbidden_https_method_is_refused_on_its_plaintext(outcome):
    result, lines, decisions, _ = outcome
    assert lines.get("delete", "").startswith("BLOCKED"), (lines, result.stderr)
    assert any(d["action"] == "block" and "DELETE" in d["reason"]
               for d in decisions), decisions


def test_the_sandbox_trusted_the_run_ca_and_the_bundle_is_gone_after(outcome):
    _result, lines, _decisions, state = outcome
    assert lines.get("bundle") == "/etc/ssl/nazelo-run-ca-bundle.crt", lines
    assert not list(state.glob("*.ca-bundle.crt"))
