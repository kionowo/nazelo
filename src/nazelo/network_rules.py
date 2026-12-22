"""
Human-readable network rules for sandbox egress control.

Provides :class:`NetworkRule` — a declarative way to define what a
sandboxed process is allowed to reach, without knowing port numbers
or CIDR notation.

Rules are resolved into concrete IP addresses and ports at attach time
by the :class:`EbpfEgressController`.

Example::

    from nazelo import NetworkRule

    rules = [
        NetworkRule.allow_domain("github.com"),
        NetworkRule.allow_domain("pypi.org", ports=[443]),
        NetworkRule.allow_cidr("10.0.0.0/8"),
        NetworkRule.allow_port(5432),  # PostgreSQL
    ]

    profile = SandboxProfile(
        trust_level=TrustLevel.CONTAINED,
        capabilities=frozenset({"exec"}),
        ttl_seconds=300,
        owner="my-agent",
        network_rules=tuple(rules),
    )
"""

from __future__ import annotations

import dataclasses
import ipaddress
import logging
import socket
from dataclasses import dataclass
from enum import Enum
from typing import Iterable, List, Optional, Sequence

logger = logging.getLogger(__name__)

# The only transports the eBPF classifier can express. Anything else would be
# compiled as "any" (match all), silently widening a signed rule.
_VALID_TRANSPORTS = frozenset({"tcp", "udp", "any"})


class RuleAction(Enum):
    """Whether the rule allows or denies traffic."""
    ALLOW = "allow"
    DENY = "deny"


class RuleTarget(Enum):
    """What the rule targets."""
    DOMAIN = "domain"
    CIDR = "cidr"
    PORT = "port"
    ALL = "all"


@dataclass(frozen=True)
class NetworkRule:
    """A single network egress rule.

    Use the class methods to create rules — don't construct directly.
    """

    action: RuleAction
    target: RuleTarget
    value: str = ""
    ports: tuple[int, ...] = ()
    label: str = ""
    transport: str = "any"  # "tcp", "udp", or "any"

    def __post_init__(self) -> None:
        # Validate on EVERY construction path (constructors, from_dict, and a
        # raw dataclass instance): an invalid transport must fail here, not
        # silently widen the compiled filter. The eBPF generator treats any
        # transport that is not "tcp"/"udp" as "any" (match all), so a typo like
        # "tpc" would turn a TCP-only signed rule into an all-transport rule —
        # a policy widening. Same for an out-of-range port.
        if self.transport not in _VALID_TRANSPORTS:
            raise ValueError(
                f"NetworkRule.transport {self.transport!r} is invalid — must be "
                f"one of {sorted(_VALID_TRANSPORTS)}. Refusing a rule that would "
                f"silently widen to all transports."
            )
        for port in self.ports:
            if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                raise ValueError(
                    f"NetworkRule port {port!r} is out of range 1-65535."
                )

    # -- constructors -------------------------------------------------------

    @classmethod
    def allow_domain(
        cls,
        domain: str,
        ports: Optional[Sequence[int]] = None,
        transport: str = "any",
    ) -> NetworkRule:
        """Allow outbound traffic to *domain*.

        If *ports* is omitted, allows 80 (HTTP) and 443 (HTTPS) by default.
        *transport* can be ``"tcp"``, ``"udp"``, or ``"any"`` (default).

        Example::

            NetworkRule.allow_domain("github.com")
            NetworkRule.allow_domain("registry.npmjs.org", ports=[443])
        """
        resolved_ports = tuple(ports) if ports else (80, 443)
        return cls(
            action=RuleAction.ALLOW,
            target=RuleTarget.DOMAIN,
            value=domain.lower().strip(),
            ports=resolved_ports,
            label=f"allow {domain}",
            transport=transport,
        )

    @classmethod
    def allow_cidr(
        cls, cidr: str, ports: Optional[Sequence[int]] = None, transport: str = "any",
    ) -> NetworkRule:
        """Allow outbound traffic to an IP range in CIDR notation.

        *transport* can be ``"tcp"``, ``"udp"``, or ``"any"`` (default).

        Example::

            NetworkRule.allow_cidr("10.0.0.0/8")
            NetworkRule.allow_cidr("192.168.1.0/24", ports=[5432, 6379])
        """
        # Validate CIDR
        ipaddress.ip_network(cidr, strict=False)
        resolved_ports = tuple(ports) if ports else ()
        return cls(
            action=RuleAction.ALLOW,
            target=RuleTarget.CIDR,
            value=cidr,
            ports=resolved_ports,
            label=f"allow {cidr}",
            transport=transport,
        )

    @classmethod
    def allow_port(cls, port: int, transport: str = "any") -> NetworkRule:
        """Allow outbound traffic to any destination on *port*.

        *transport* can be ``"tcp"``, ``"udp"``, or ``"any"`` (default).

        Example::

            NetworkRule.allow_port(443)   # HTTPS anywhere
            NetworkRule.allow_port(5432)  # PostgreSQL anywhere
        """
        return cls(
            action=RuleAction.ALLOW,
            target=RuleTarget.PORT,
            value=str(port),
            ports=(port,),
            label=f"allow port {port}",
            transport=transport,
        )

    @classmethod
    def deny_all(cls) -> NetworkRule:
        """Explicit deny-all rule (this is already the default behavior).

        Useful for documentation / readability in rule lists.
        """
        return cls(
            action=RuleAction.DENY,
            target=RuleTarget.ALL,
            label="deny all egress",
        )

    # -- serialization ------------------------------------------------------

    def to_dict(self) -> dict:
        d = {
            "action": self.action.value,
            "target": self.target.value,
            "value": self.value,
            "ports": list(self.ports),
            "label": self.label,
        }
        if self.transport != "any":
            d["transport"] = self.transport
        return d

    @classmethod
    def from_dict(cls, data: dict) -> NetworkRule:
        return cls(
            action=RuleAction(data["action"]),
            target=RuleTarget(data["target"]),
            value=data.get("value", ""),
            ports=tuple(data.get("ports", ())),
            label=data.get("label", ""),
            transport=data.get("transport", "any"),
        )

    # -- display ------------------------------------------------------------

    def __str__(self) -> str:
        if self.target == RuleTarget.DOMAIN:
            ports_str = ",".join(str(p) for p in self.ports)
            return f"{self.action.value} {self.value} [{ports_str}]"
        if self.target == RuleTarget.CIDR:
            if self.ports:
                ports_str = ",".join(str(p) for p in self.ports)
                return f"{self.action.value} {self.value} [{ports_str}]"
            return f"{self.action.value} {self.value}"
        if self.target == RuleTarget.PORT:
            return f"{self.action.value} port {self.value}"
        return f"{self.action.value} all"


# ---------------------------------------------------------------------------
# Resolution: rules -> structured allow clauses for eBPF
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EgressClause:
    """One resolved allow clause — a *destination* AND a *port/transport*
    constraint that must both hold for a packet to match.

    Clauses are ORed together in the generated eBPF policy: a packet is
    permitted iff it matches **at least one** clause.  Keeping the
    destination and its ports paired inside a single clause is what
    prevents ports from bleeding across destinations — the flaw of the old
    flattened ``(allowed_ips, allowed_ports, ...)`` representation, where a
    port allowed for one host became allowed for every host.

    Fields:
        cidrs: destination IPs/CIDRs this clause applies to (empty when
            *any_dest*). IPv4 and IPv6 entries may be mixed (a domain can
            resolve to both).
        ports: TCP/UDP destination ports this clause permits (ignored when
            *any_port*).
        transport: ``"tcp"``, ``"udp"``, or ``"any"``.
        any_dest: ``True`` for a port-only rule (``allow_port``) — matches
            every destination on the listed ports.
        any_port: ``True`` for a destination-only rule (``allow_cidr`` /
            ``allow_domain`` with no explicit ports and no default) —
            matches every port for that destination.
    """

    cidrs: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()
    transport: str = "any"
    any_dest: bool = False
    any_port: bool = False
    # The hostname this clause was resolved FROM, when it came from an
    # allow_domain rule. Carried so the sandbox can be told the same mapping the
    # filter enforces — see resolve_rules. Empty for CIDR and port rules, which
    # name no host.
    source_host: str = ""


def resolve_rules(rules: Sequence[NetworkRule]) -> List[EgressClause]:
    """Resolve a list of :class:`NetworkRule` into structured allow clauses.

    Each *allow* rule becomes exactly one :class:`EgressClause` that keeps
    its destination paired with its ports and transport, so the generated
    eBPF policy can OR the clauses without letting a port granted for one
    destination leak to another.  *deny* rules are skipped (deny-all is the
    implicit default; an explicit deny is documentation-only).

    Domain names are resolved via DNS at call time. Resolution failures are
    logged and the rule is skipped entirely (fail-closed) — the clause is
    not emitted, so neither its destination nor its ports are permitted.

    A non-empty rule list that yields **no** allow clauses (e.g. a lone
    ``deny_all()``, or every domain failing DNS) returns an empty list; the
    caller must treat that as *drop-all*, never *allow-all*.
    """
    clauses: list[EgressClause] = []

    for rule in rules:
        # Defensive re-validation: a rule that reached here with an invalid
        # transport/port (e.g. built via object.__new__, or a dataclass.replace
        # that bypassed __post_init__) must not be compiled into an eBPF filter.
        if rule.transport not in _VALID_TRANSPORTS:
            raise ValueError(
                f"NetworkRule.transport {rule.transport!r} is invalid at "
                f"resolve time — refusing to compile a policy that would widen "
                f"to all transports."
            )
        for port in rule.ports:
            if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
                raise ValueError(
                    f"NetworkRule port {port!r} out of range 1-65535 at resolve time."
                )
        if rule.action == RuleAction.DENY:
            # This is a pure allow-list: a bare deny-all is just the implicit
            # default made explicit, so it is safely skipped. But a *targeted*
            # deny (a specific CIDR/domain/port) cannot be honored here — there
            # is no subtract-from-allow step — and silently dropping it would
            # leave the destination the caller meant to block fully reachable.
            # Fail loud instead of pretending it took effect.
            if rule.target != RuleTarget.ALL:
                raise ValueError(
                    f"Targeted deny rule {rule.label!r} is not supported: "
                    f"network policy is allow-list only, so a specific deny "
                    f"has no effect and would silently leave "
                    f"{rule.value!r} reachable. Express the intent as the "
                    f"set of allow rules you DO want instead."
                )
            continue

        transport = getattr(rule, "transport", "any")

        if rule.target == RuleTarget.DOMAIN:
            ips = _resolve_domain(rule.value)
            if not ips:
                logger.warning(
                    "Domain rule for %s denied: DNS resolution failed — "
                    "fail closed (clause not emitted)",
                    rule.value,
                )
                continue
            clauses.append(EgressClause(
                cidrs=tuple(ips),
                ports=tuple(rule.ports),
                transport=transport,
                any_dest=False,
                any_port=not rule.ports,
                # Carried so the sandbox can be handed the SAME mapping the
                # filter enforces, from this single resolution. Resolving twice
                # — once here, once by the workload — is how a sandbox ends up
                # connecting to an address its own filter does not allow.
                source_host=rule.value,
            ))

        elif rule.target == RuleTarget.CIDR:
            clauses.append(EgressClause(
                cidrs=(rule.value,),
                ports=tuple(rule.ports),
                transport=transport,
                any_dest=False,
                any_port=not rule.ports,
            ))

        elif rule.target == RuleTarget.PORT:
            clauses.append(EgressClause(
                cidrs=(),
                ports=tuple(rule.ports),
                transport=transport,
                any_dest=True,
                any_port=not rule.ports,
            ))

    return clauses


#: The private range naZelo's local anchors take their /30 links from. Every
#: sandbox's link — its host end and its peer — lives here.
ANCHOR_POOL = "10.83.0.0/16"


def exclude_host_reach(clauses: Sequence[EgressClause],
                       excluded: Iterable) -> List[EgressClause]:
    """*clauses* with the *excluded* networks carved out of every RANGE they
    allow.

    The ``dev`` preset allows ``10.0.0.0/8``, and naZelo's own anchor pool
    (``10.83.0.0/16``) is inside it: the host end of the sandbox's veth, and
    every other sandbox's link. ``192.168.0.0/16`` held the host's own LAN
    address; a port-only rule held every address there is. So a range — or a
    port-only clause, which is the range of everything — no longer covers the
    host's own addresses or the pool. A single address named on purpose (a
    ``/32`` or ``/128``: a domain's resolved address, the L7 proxy's own) is
    kept: that is an explicit grant, not a range that happened to contain it.
    """
    nets = [ipaddress.ip_network(e, strict=False) for e in excluded]
    out: List[EgressClause] = []
    for clause in clauses:
        cidrs = (("0.0.0.0/0", "::/0") if clause.any_dest else clause.cidrs)
        kept: list[str] = []
        for raw in cidrs:
            try:
                network = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                kept.append(raw)          # the generator skips it, as before
                continue
            if network.num_addresses == 1:
                kept.append(raw)
                continue
            pieces = [network]
            for ex in nets:
                if ex.version != network.version:
                    continue
                next_pieces = []
                for piece in pieces:
                    if piece.subnet_of(ex):
                        continue                          # wholly excluded
                    if ex.subnet_of(piece):
                        next_pieces.extend(piece.address_exclude(ex))
                    else:
                        next_pieces.append(piece)
                pieces = next_pieces
            # One family per network, so the pieces always collapse together.
            kept.extend(str(p) for p in ipaddress.collapse_addresses(pieces))
        if clause.any_dest:
            out.append(dataclasses.replace(clause, cidrs=tuple(kept), any_dest=False))
        elif kept:
            out.append(dataclasses.replace(clause, cidrs=tuple(kept)))
        # else: everything it allowed was excluded — the clause goes, fail-closed.
    return out


def _resolve_domain(domain: str) -> list[str]:
    """Resolve *domain* to a list of IP addresses via DNS.

    Returns an empty list on resolution failure (logged, not raised).
    """
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
        ips = list({info[4][0] for info in infos})
        logger.debug("Resolved %s -> %s", domain, ips)
        return ips
    except socket.gaierror as exc:
        logger.warning("DNS resolution failed for %s: %s", domain, exc)
        return []


# ---------------------------------------------------------------------------
# Presets — named rule sets for common generic scenarios
#
# Critical-systems / OT protocol presets (Modbus, OPC UA, AFDX, FHIR, FIX,
# nuclear_diode, etc.) and the OT bridge topology constants live in the
# ``nazelo-critical`` package — they are not part of the OSS Apache surface.
# ---------------------------------------------------------------------------

PRESETS: dict[str, tuple[NetworkRule, ...]] = {
    "no-egress": (
        NetworkRule.deny_all(),
    ),
    "ci-pipeline": (
        NetworkRule.allow_domain("github.com"),
        NetworkRule.allow_domain("gitlab.com"),
        NetworkRule.allow_domain("pypi.org"),
        # Where pip downloads what the index names: pypi.org alone lets
        # `pip install` read the index and fail on the download.
        NetworkRule.allow_domain("files.pythonhosted.org"),
        NetworkRule.allow_domain("registry.npmjs.org"),
        NetworkRule.allow_domain("crates.io"),
    ),
    "internal-only": (
        NetworkRule.allow_cidr("10.0.0.0/8"),
        NetworkRule.allow_cidr("172.16.0.0/12"),
        NetworkRule.allow_cidr("192.168.0.0/16"),
    ),
}


def unresolvable_domains(rules) -> list[str]:
    """The names among *rules*' domain allows that resolve to no address
    here, in order.

    The filter allows the addresses a name resolves to when the run starts
    (:func:`resolve_rules`): a name that resolves to none is dropped there,
    fail-closed, and the run went on as if it had been allowed. A caller
    that names one refuses before anything starts instead.
    """
    return [rule.value for rule in rules
            if rule.action == RuleAction.ALLOW and rule.target == RuleTarget.DOMAIN
            and not _resolve_domain(rule.value)]


def get_preset(name: str) -> tuple[NetworkRule, ...]:
    """Return a named preset rule set.

    Raises ``KeyError`` if *name* is not a known preset.

    Available generic presets: ``no-egress``, ``ci-pipeline``,
    ``internal-only``. Domain-specific presets ship from
    ``nazelo_critical.presets``.
    """
    return PRESETS[name]
