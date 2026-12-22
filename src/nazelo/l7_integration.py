"""Wiring the L7 stream proxy into a sandbox — the pieces a backend needs.

Three mechanical parts, all pure/unit-testable so the in-sandbox run (which needs
a privileged host) is the only thing left to validate:

- the **bypass lock**: the eBPF allow-list is reduced to the proxy address ALONE,
  so the workload can reach the proxy and nothing else — it cannot skip it;
- the **destinations**: one listener per signed port, each policy pinned to
  its port and to the addresses its name resolved to before the run;
- the **lifecycle + sealing**: :class:`L7ProxyManager` runs the proxy for the
  run, collects every decision, and seals them as ``sandbox.l7.decision`` so the
  attestation can lift them (``nazelo_trust.run._l7_decisions_from_chain``).

What still needs a privileged host: attaching that eBPF lock and running a real
workload behind the proxy end-to-end — the same class of validation as the KVM
attested run. The logic here is complete and tested.
"""

from __future__ import annotations

import dataclasses
import socket
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

from .l7_proxy import OT_PROTOCOLS, HostPolicy, L7Decision, TlsMode
from .l7_proxy_server import L7ProxyServer, default_dest_from_first_bytes


def proxy_egress_rules(proxy_host: str, proxy_port: Union[int, Iterable[int]]):
    """The eBPF allow-list under L7: allow ONLY the proxy, on the ports it
    listens on. Everything else is dropped by the kernel, so the workload's
    sole egress path is the proxy."""
    from .network_rules import NetworkRule

    ports = [proxy_port] if isinstance(proxy_port, int) else sorted(set(proxy_port))
    # A literal proxy address is a /32 (or exact host) on its ports, TCP only.
    if _is_ipish(proxy_host):
        cidr = proxy_host if "/" in proxy_host else f"{proxy_host}/32"
        return [NetworkRule.allow_cidr(cidr, ports=ports, transport="tcp")]
    return [NetworkRule.allow_domain(proxy_host, ports=ports, transport="tcp")]


def resolve_approved_addresses(host: str, port: int) -> Tuple[str, ...]:
    """What *host* resolves to now, for TCP on *port* — the addresses a run
    approves once and the proxy then connects to, and nothing else. A literal
    address is itself. Empty when the name does not resolve: the proxy then
    reaches nothing for it, which is the fail-closed answer."""
    import ipaddress

    try:
        ipaddress.ip_address(host)
        return (host,)
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError:
        return ()
    seen: list = []
    for info in infos:
        addr = info[4][0]
        if addr not in seen:
            seen.append(addr)
    return tuple(seen)


def proxy_env(proxy_host: str, proxy_port: int) -> Dict[str, str]:
    """The environment that points a workload's HTTP client at the proxy, for a
    caller that runs its own client against :meth:`L7ProxyManager.start`.

    The sandbox backends do NOT set it: they point every governed name at the
    proxy through the hosts file, one listener per signed port. An HTTPS client
    honouring ``HTTPS_PROXY`` would open a ``CONNECT`` tunnel, which the proxy
    refuses — it cannot decide on what travels inside one."""
    url = f"http://{proxy_host}:{proxy_port}"
    return {"HTTP_PROXY": url, "HTTPS_PROXY": url,
            "http_proxy": url, "https_proxy": url}


def _is_ipish(host: str) -> bool:
    import ipaddress
    try:
        ipaddress.ip_address(host.split("/")[0])
        return True
    except ValueError:
        return "/" in host


# A host with no policy is denied by default (deny-all is the safe default when a
# workload reaches a destination the permit never named).
_DENY_ALL = HostPolicy(host="", allowed_methods=("__none__",), protocol="http")


class L7ProxyManager:
    """Runs the L7 proxy for one run, seals its decisions. ``policy_map`` is the
    per-host :class:`HostPolicy` built from the permit; an unlisted host gets a
    deny-all policy (fail-closed).

    A policy in ``terminate`` mode needs the run's CA: pass ``ca`` (a
    :class:`nazelo.l7_tls.RunCA` the sandbox was told to trust), or one is made
    here and :attr:`ca_cert_pem` hands it to whoever builds the sandbox.
    ``upstream_ssl`` verifies the real hosts; None is the system trust store.

    A policy with ``opcua_terminate`` needs the same two things for OPC UA:
    :attr:`opcua_certificate_der` is the proxy's own certificate, which the
    workload's client must hold where it would hold the server's, and the
    server's own reaches the proxy one of two ways — ``opcua_server_certificates``
    maps a target (``host`` or ``host:port``) to its DER certificate, or the
    policy's ``server_thumbprints`` pins it and the proxy reads it off the
    server. A target with neither is refused, never relayed unseen."""

    def __init__(
        self,
        *,
        policy_map: Dict[str, Union[HostPolicy, Sequence[HostPolicy]]],
        recorder=None,
        default_policy: Optional[HostPolicy] = None,
        dest_target=None,
        resolve=resolve_approved_addresses,
        ca=None,
        upstream_ssl=None,
        opcua_identity=None,
        opcua_server_certificates=None,
    ):
        # One host may carry several contracts — http on 80 and https on 443 —
        # so each host maps to every policy it has, told apart by port.
        self._policy_map: Dict[str, Tuple[HostPolicy, ...]] = {
            host.lower(): ((pols,) if isinstance(pols, HostPolicy) else tuple(pols))
            for host, pols in policy_map.items()
        }
        self._resolve = resolve
        self._recorder = recorder
        self._default = default_policy or _DENY_ALL
        self._decisions: List[dict] = []
        self._proxy: Optional[L7ProxyServer] = None
        # Per-host request timestamps (monotonic seconds) for the rate ceiling.
        self._rate_hits: Dict[str, list] = {}
        # The known (host, port) for a connection whose bytes do NOT carry the
        # destination — OT protocols (Modbus/S7) on raw TCP. Under the in-sandbox
        # bypass lock the connection can only be destined for the one governed
        # target, so naming it here is safe. None → HTTP/TLS only (dest from bytes).
        self._dest_target = tuple(dest_target) if dest_target else None
        self._terminator = None
        if ca is not None or any(p.tls_mode is TlsMode.TERMINATE
                                 for pols in self._policy_map.values() for p in pols):
            from .l7_tls import RunCA, TlsTerminator

            self._terminator = TlsTerminator(ca or RunCA())
        self._opcua_terminator = None
        if opcua_identity is not None or any(
                p.opcua_terminate for pols in self._policy_map.values()
                for p in pols):
            from .opcua_terminator import OpcUaTerminator

            self._opcua_terminator = OpcUaTerminator(
                opcua_identity, opcua_server_certificates)
        self._upstream_ssl = upstream_ssl

    @property
    def ca_cert_pem(self) -> Optional[bytes]:
        """The CA the sandbox must trust, or None when nothing is terminated."""
        return self._terminator.ca_cert_pem() if self._terminator else None

    @property
    def opcua_certificate_der(self) -> Optional[bytes]:
        """The certificate the workload's OPC UA client must trust as the
        server's, or None when no contract asks for a terminated channel."""
        return (self._opcua_terminator.certificate_der
                if self._opcua_terminator else None)

    def ports(self) -> Tuple[int, ...]:
        """Every port a signed contract names — the proxy listens on each."""
        return tuple(sorted({p.port for pols in self._policy_map.values()
                             for p in pols if p.port is not None}))

    def _resolve_dest(self, first: bytes, listener_port: Optional[int] = None):
        """Destination from the opening bytes (HTTP Host / TLS SNI), falling back
        — for a protocol whose bytes name no host — to the one contract that
        speaks it on the port the workload dialled, then to the configured OT
        target."""
        dest = default_dest_from_first_bytes(first)
        if dest is not None:
            return dest
        if listener_port is not None:
            nameless = [(host, p.port) for host, pols in self._policy_map.items()
                        for p in pols
                        if p.port == listener_port and p.protocol in OT_PROTOCOLS]
            if len(nameless) == 1:
                return nameless[0]
        return self._dest_target

    def _rate_gate(self, host: str, max_rate_per_min: int) -> bool:
        """Sliding-60s-window rate ceiling. Returns False (deny) when admitting
        this request would exceed ``max_rate_per_min`` for ``host``; otherwise
        records the hit and returns True."""
        import time

        now = time.monotonic()
        window = self._rate_hits.setdefault(host, [])
        cutoff = now - 60.0
        window[:] = [t for t in window if t > cutoff]
        if len(window) >= max_rate_per_min:
            return False
        window.append(now)
        return True

    def _policy_for(self, host: str, port: Optional[int] = None) -> HostPolicy:
        """The policy for this destination: same host AND same port. A policy
        with no port (built by hand) matches any. Anything else is deny-all."""
        for pol in self._policy_map.get(host.lower(), ()):
            if pol.port is None or port is None or pol.port == port:
                return pol
        # deny-all, but named for the host so the sealed decision is legible
        return HostPolicy(host=host, allowed_methods=("__none__",))

    def _pin_addresses(self) -> None:
        """Resolve each signed destination ONCE, before the workload runs, and
        keep the answer: the proxy connects to these addresses and no others."""
        for host, pols in self._policy_map.items():
            self._policy_map[host] = tuple(
                dataclasses.replace(p, addresses=self._resolve(host, p.port))
                if p.port is not None and not p.addresses else p
                for p in pols)

    def _record(self, decision: L7Decision, host: str, port: int) -> None:
        self._decisions.append(decision.as_dict())

    async def start(self, host: str = "127.0.0.1", port: int = 0) -> int:
        """One listener; the destination port is read from the request. For a
        caller that points its client at the proxy by hand."""
        self._pin_addresses()
        self._proxy = L7ProxyServer(policy_for=self._policy_for,
                                    on_decision=self._record,
                                    rate_gate=self._rate_gate,
                                    dest_resolver=self._resolve_dest,
                                    terminator=self._terminator,
                                    opcua_terminator=self._opcua_terminator,
                                    upstream_ssl=self._upstream_ssl)
        return await self._proxy.start(host, port)

    async def start_listeners(self, host: str) -> Tuple[int, ...]:
        """A listener on every signed port, on *host*. The workload's hosts file
        points each governed name at *host*, so the port it dials IS the
        destination port — which is how HTTP on 80 and Modbus on 502 reach the
        proxy, and how a request naming another port is caught."""
        ports = self.ports()
        if not ports:
            raise ValueError("no signed port to listen on")
        self._pin_addresses()
        self._proxy = L7ProxyServer(policy_for=self._policy_for,
                                    on_decision=self._record,
                                    rate_gate=self._rate_gate,
                                    dest_resolver=self._resolve_dest,
                                    listener_is_destination=True,
                                    terminator=self._terminator,
                                    opcua_terminator=self._opcua_terminator,
                                    upstream_ssl=self._upstream_ssl)
        for port in ports:
            await self._proxy.start(host, port)
        return ports

    async def stop(self) -> None:
        if self._proxy:
            await self._proxy.stop()
        if self._terminator is not None:
            self._terminator.close()
        if self._opcua_terminator is not None:
            self._opcua_terminator.close()
        self._seal()

    def _seal(self) -> None:
        if self._recorder is not None and self._decisions:
            self._recorder.record_sandbox_event(
                "sandbox.l7.decision", {"decisions": self._decisions})

    @property
    def decisions(self) -> List[dict]:
        return list(self._decisions)

    @property
    def address(self):
        return (self._proxy.host, self._proxy.port) if self._proxy else (None, None)
