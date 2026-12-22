"""
Capability-based sandbox tokens with BLAKE3 attestation.

Provides :class:`SandboxProfile` (isolation configuration),
:class:`CapabilityToken` (signed capability grant), and helpers to
issue and verify tokens using keyed BLAKE3 hashing.
"""

from __future__ import annotations

import dataclasses
import hmac
import json
import logging
import os
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import IntEnum

import blake3

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Signing key management
# ---------------------------------------------------------------------------

_SIGNING_KEY: bytes | None = None

# Guards every read/mutation of ``_SIGNING_KEY`` so concurrent issuers do not
# race on the lazy environment-derived initialisation (and so tests that swap
# the key in/out via :func:`set_signing_key` / :func:`reset_signing_key` see a
# consistent value).
_SIGNING_KEY_LOCK = threading.Lock()


def _get_signing_key() -> bytes:
    """Return the 32-byte signing key.

    The key is resolved from (in priority order):

    1. An explicit call to :func:`set_signing_key` (intended for tests).
    2. The ``NAZELO_SIGNING_KEY`` environment variable (64 hex chars).

    Raises :class:`RuntimeError` if no key is configured.  There is
    **no random fallback** — a stable key is required so that tokens
    issued by one process can be verified by another.

    The check-and-set is performed under :data:`_SIGNING_KEY_LOCK` so the
    lazy initialisation is thread-safe.
    """
    global _SIGNING_KEY
    with _SIGNING_KEY_LOCK:
        if _SIGNING_KEY is not None:
            return _SIGNING_KEY
        env_key = os.environ.get("NAZELO_SIGNING_KEY")
        if env_key:
            try:
                raw = bytes.fromhex(env_key.strip())
            except ValueError:
                # bytes.fromhex's own message ("non-hexadecimal number found in
                # fromhex() arg at position 0") names neither the variable nor
                # the fix.
                raise ValueError(
                    "NAZELO_SIGNING_KEY is not hexadecimal: it must be 64 hex "
                    "characters (32 bytes)") from None
            if len(raw) != 32:
                raise ValueError("NAZELO_SIGNING_KEY must be exactly 32 bytes (64 hex chars)")
            _SIGNING_KEY = raw
            return _SIGNING_KEY
        raise RuntimeError(
            "No signing key configured. Set the NAZELO_SIGNING_KEY environment "
            "variable (64 hex chars / 32 bytes) or call set_signing_key() in tests."
        )


def set_signing_key(key: bytes) -> None:
    """Set the signing key explicitly.

    Intended for **tests only**.  Production deployments must use the
    ``NAZELO_SIGNING_KEY`` environment variable so that all
    processes share the same stable key.
    """
    global _SIGNING_KEY
    if len(key) != 32:
        raise ValueError("Signing key must be exactly 32 bytes")
    with _SIGNING_KEY_LOCK:
        _SIGNING_KEY = key


def reset_signing_key() -> None:
    """Clear the cached signing key.

    **Test-only.**  Resets the process-wide :data:`_SIGNING_KEY` cache to
    ``None`` so that the next :func:`_get_signing_key` call re-resolves from
    the environment (or from a subsequent :func:`set_signing_key`).  Use this
    in test teardown to avoid cross-test key bleed-through.  Production code
    must never call it — a stable key is required for cross-process
    verification.
    """
    global _SIGNING_KEY
    with _SIGNING_KEY_LOCK:
        _SIGNING_KEY = None


class TrustLevel(IntEnum):
    """Sandbox isolation tier.

    ``LOCAL`` and ``CONTAINED`` are used in Phase 1; the higher tiers are
    declared for forward-compatibility with Phase 4.
    """

    LOCAL = 1
    CONTAINED = 2
    ISOLATED = 3
    HARDENED = 4


@dataclass(frozen=True)
class SandboxProfile:
    """Describes the isolation contract for a sandbox instance.

    The ``network_rules`` field accepts :class:`NetworkRule` instances
    that describe which hosts/ports/CIDRs the sandbox may reach.
    When present, they take precedence over raw ``"egress:<port>"``
    capability strings and are resolved to concrete IPs at attach time.

    For most users, the class methods :meth:`for_dev`, :meth:`for_ci`,
    and :meth:`for_untrusted_code` provide sensible defaults::

        profile = SandboxProfile.for_ci(owner="ci-bot")
        profile = SandboxProfile.for_dev(owner="alice")
        profile = SandboxProfile.for_untrusted_code(owner="audit")
    """

    trust_level: TrustLevel
    capabilities: frozenset[str]
    ttl_seconds: int
    owner: str
    sandbox_id: str = ""
    network_rules: tuple = ()  # tuple[NetworkRule, ...] — default empty
    ghost_plc_image_hash: str = ""
    ghost_chip_image_hash: str = ""
    ghost_ecu_image_hash: str = ""
    ghost_http_image_hash: str = ""
    ghost_hl7_image_hash: str = ""
    ghost_dicom_image_hash: str = ""
    ghost_fix_image_hash: str = ""
    ghost_nmea_image_hash: str = ""
    ghost_signalk_image_hash: str = ""
    ot_preset: str = ""
    target_arch: str = "amd64"
    custom_l7_port: int = 0
    custom_l7_blocked_fcs: tuple[int, ...] = ()
    #: Topics an MQTT policy refuses. Function codes cannot express an MQTT
    #: policy — it is written against topic strings — so without this field the
    #: MQTT filter could be configured nowhere and refused nothing, whatever
    #: the issuer intended.
    custom_l7_blocked_topics: tuple[str, ...] = ()
    blocked_can_ids: tuple[int, ...] = ()

    # Caller-supplied extra paths to bind read-only into the sandbox
    # rootfs in addition to the backend's built-in runtime-dir list
    # (``/bin``, ``/usr``, ``/lib`` etc.). Use case: the caller knows
    # the workspace's Python interpreter is at
    # ``/usr/local/python/3.12.13/bin`` and the venv at
    # ``<ws>/.venv/bin`` — adding both here lets pytest run inside
    # the sandbox without expanding naZelo's default mount list.
    # Each entry is mounted at the same path inside the sandbox.
    # Order is irrelevant; duplicates and non-existent paths are
    # silently dropped at mount-construction time.
    extra_bind_paths: frozenset[str] = frozenset()

    # Resource ceilings for this sandbox, read by the backends that can
    # install them. **Per profile, not per process**: the `NAZELO_CGROUP_*`
    # environment variables TL2 falls back to are read once at import, so a
    # host running several sandboxes could give them only one ceiling between
    # them — which is no ceiling at all when the point is to keep one tenant's
    # workload off another's memory.
    #
    # ``0`` means "whatever the backend does by default", which is the
    # behaviour every caller had before these existed: TL2 installs its
    # environment-wide cgroup limits, and TL3 and TL4 install none. Set them
    # on any profile that runs work for more than one owner.
    #: Hard memory ceiling in bytes. The workload is killed on exceeding it.
    memory_max_bytes: int = 0
    #: CPU ceiling in thousandths of a core: ``1000`` is one core, ``2500`` is
    #: two and a half. Thousandths rather than a quota/period pair because the
    #: pair is a cgroup spelling, and this value has to reach an OCI spec and
    #: a VMM too.
    cpu_millicores: int = 0

    def __post_init__(self) -> None:
        if not self.sandbox_id:
            object.__setattr__(self, "sandbox_id", uuid.uuid4().hex)

    # -- presets ------------------------------------------------------------

    @classmethod
    def for_dev(
        cls,
        owner: str,
        *,
        ttl_seconds: int = 600,
        extra_network_rules: tuple = (),
    ) -> SandboxProfile:
        """Preset for local development and manual experiments.

        - **TL1** (bwrap) — fast, <10ms overhead
        - Read + write workspace access
        - Network: GitHub + PyPI (``pypi.org`` and ``files.pythonhosted.org``,
          where pip downloads the packages the index names) + private ranges
          (RFC 1918)
        - TTL: 10 minutes (default)

        Example::

            profile = SandboxProfile.for_dev(owner="alice")
        """
        from nazelo.network_rules import NetworkRule, get_preset

        rules = (
            NetworkRule.allow_domain("github.com"),
            NetworkRule.allow_domain("pypi.org"),
            NetworkRule.allow_domain("files.pythonhosted.org"),
            *get_preset("internal-only"),
            *extra_network_rules,
        )
        return cls(
            trust_level=TrustLevel.LOCAL,
            capabilities=frozenset({
                "exec",
                "fs:read:workspace",
                "fs:write:workspace",
                "egress",
            }),
            ttl_seconds=ttl_seconds,
            owner=owner,
            network_rules=rules,
        )

    @classmethod
    def for_ci(
        cls,
        owner: str,
        *,
        ttl_seconds: int = 300,
        extra_network_rules: tuple = (),
    ) -> SandboxProfile:
        """Preset for CI pipelines, builds, and automated tests.

        - **TL2** (unshare) — PID/net/mount namespace isolation + cgroup v2
        - Read + write workspace access
        - Network: CI pipeline preset (GitHub/GitLab/PyPI and its
          files.pythonhosted.org/npm/crates.io)
        - TTL: 5 minutes (default)

        Does NOT request ``egress:inspect``: content inspection lands in a BPF
        ring buffer the kernel will not expose to this reader, so ``attach()``
        refuses it (see ``ebpf_egress._refuse_unreadable_inspection``). Granting
        it here made every egress-enabled CI run fail at attach — the profile
        must not request a capability that can never be delivered.

        Example::

            profile = SandboxProfile.for_ci(owner="ci-bot")
        """
        from nazelo.network_rules import get_preset

        rules = (
            *get_preset("ci-pipeline"),
            *extra_network_rules,
        )
        return cls(
            trust_level=TrustLevel.CONTAINED,
            capabilities=frozenset({
                "exec",
                "fs:read:workspace",
                "fs:write:workspace",
                "egress",
            }),
            ttl_seconds=ttl_seconds,
            owner=owner,
            network_rules=rules,
        )

    @classmethod
    def for_untrusted_code(
        cls,
        owner: str,
        *,
        ttl_seconds: int = 120,
        extra_network_rules: tuple = (),
    ) -> SandboxProfile:
        """Preset for running untrusted code, security audits, and risky POCs.

        - **TL3** (gVisor) — user-space kernel, maximum software isolation
        - Read-only workspace access (no writes except to temp artifacts)
        - Network: **no egress by default** (add specific domains via
          *extra_network_rules* if needed)
        - TTL: 2 minutes (default)

        Does NOT request ``egress:inspect``: it lands in a BPF ring buffer this
        reader cannot consume, so ``attach()`` refuses it. It delivered nothing
        here anyway (no default egress, hence no filter to inspect); requesting
        an undeliverable capability is removed rather than kept inert.

        Example::

            profile = SandboxProfile.for_untrusted_code(owner="audit")

            # With limited network access:
            from nazelo import NetworkRule
            profile = SandboxProfile.for_untrusted_code(
                owner="audit",
                extra_network_rules=(
                    NetworkRule.allow_domain("internal-api.company.com"),
                ),
            )
        """
        from nazelo.network_rules import get_preset

        rules = (
            *extra_network_rules,
            *get_preset("no-egress"),
        )
        # Rules without the capability were dropped on the floor: a backend
        # reads "egress" to decide there is a network at all, so the domains
        # the caller allowed stayed unreachable and nothing said why.
        caps = {"exec", "fs:read:workspace"}
        if extra_network_rules:
            caps.add("egress")
        return cls(
            trust_level=TrustLevel.ISOLATED,
            capabilities=frozenset(caps),
            ttl_seconds=ttl_seconds,
            owner=owner,
            network_rules=rules,
        )

    @classmethod
    def for_model_cli(
        cls,
        owner: str,
        *,
        door_port: int,
        read_paths: tuple[str, ...] = (),
        ttl_seconds: int = 3600,
    ) -> SandboxProfile:
        """Preset for a model's CLI — an agent that talks to its vendor's API.

        - **TL3** (gVisor)
        - The workspace is the run's own empty directory, read + write; no
          other is mounted — the caller hands the work in through it
        - Network: **none**. One service door (``service:<door_port>``)
          leads to the caller's egress proxy on the host's loopback, the
          only way out: the proxy decides which hosts the CLI reaches
        - *read_paths* — the CLI's installation, the CA certificates, its
          credential copied for the call — mounted read-only, each granted
          ``fs:read``
        - TTL: one hour (default), a long generation

        Example::

            profile = SandboxProfile.for_model_cli(
                owner="/home/u/.cache/run", door_port=43125,
                read_paths=("/opt/node", "/etc/ssl"))
        """
        if not 1024 <= int(door_port) <= 65535:
            raise ValueError(f"door_port {door_port}: an unprivileged port")
        reads = tuple(sorted(set(read_paths)))
        return cls(
            trust_level=TrustLevel.ISOLATED,
            capabilities=frozenset(
                {"exec", "fs:read:workspace", "fs:write:workspace", f"service:{door_port}"}
                | {f"fs:read:{p}" for p in reads}),
            ttl_seconds=ttl_seconds,
            owner=owner,
            extra_bind_paths=frozenset(reads),
        )


@dataclass(frozen=True)
class CapabilityToken:
    """BLAKE3-signed capability grant for a :class:`SandboxProfile`."""

    profile: SandboxProfile
    issued_at: datetime
    signature: str



def new_execution_profile(template: SandboxProfile) -> SandboxProfile:
    """Create a fresh :class:`SandboxProfile` with a new ``sandbox_id``.

    Derived with ``dataclasses.replace`` rather than copied field by field.
    The transcribed version named twenty-four fields, so every field added to
    the profile after it was written was dropped here — silently, and only on
    the path that actually runs a sandbox. A profile carrying a memory ceiling
    would have been executed with none, and nothing would have said so.
    """
    return dataclasses.replace(template, sandbox_id=uuid.uuid4().hex)


def _canonical_payload(profile: SandboxProfile, issued_at: datetime, *,
                       legacy: bool = False) -> str:
    """Build a deterministic JSON payload from *profile* and *issued_at* for signing.

    The token's ``sandbox_id`` is signed. It used to be left out — each
    execute() mints its own id, so the token's named no run — while the docs
    said every field of ``nazelo token verify`` was signed: a token verified
    with any ``--sandbox-id`` at all, and anything that keyed a record or a
    decision on the token's id was keyed on a value its holder chose. The id
    is the grant's identity now, the way ``issued_at`` is.

    *legacy* builds the payload as naZelo signed it before, without the id:
    :func:`verify_token` uses it only to say such a token must be re-issued.
    """
    payload: dict = {
        "capabilities": sorted(profile.capabilities),
        "issued_at": issued_at.isoformat(),
        "owner": profile.owner,
        "trust_level": int(profile.trust_level),
        "ttl_seconds": profile.ttl_seconds,
    }
    if not legacy:
        payload["sandbox_id"] = profile.sandbox_id
    if profile.network_rules:
        payload["network_rules"] = [
            r.to_dict() if hasattr(r, "to_dict") else str(r)
            for r in profile.network_rules
        ]
    if profile.target_arch != "amd64":
        payload["target_arch"] = profile.target_arch
    # The resource ceilings bound what the token authorises, so they are
    # signed: an issuer that caps a tenant at 2 GiB has capped them, and the
    # cap cannot be raised by editing a local profile. Appended only when set,
    # like every field below, so a token issued for a profile with no ceiling
    # has exactly the payload it had before these fields existed and still
    # verifies.
    if profile.memory_max_bytes:
        payload["memory_max_bytes"] = profile.memory_max_bytes
    if profile.cpu_millicores:
        payload["cpu_millicores"] = profile.cpu_millicores
    if profile.ghost_plc_image_hash:
        payload["ghost_plc_image_hash"] = profile.ghost_plc_image_hash
    if profile.ghost_chip_image_hash:
        payload["ghost_chip_image_hash"] = profile.ghost_chip_image_hash
    if profile.ghost_ecu_image_hash:
        payload["ghost_ecu_image_hash"] = profile.ghost_ecu_image_hash
    if profile.ghost_http_image_hash:
        payload["ghost_http_image_hash"] = profile.ghost_http_image_hash
    if profile.ghost_hl7_image_hash:
        payload["ghost_hl7_image_hash"] = profile.ghost_hl7_image_hash
    if profile.ghost_dicom_image_hash:
        payload["ghost_dicom_image_hash"] = profile.ghost_dicom_image_hash
    if profile.ghost_fix_image_hash:
        payload["ghost_fix_image_hash"] = profile.ghost_fix_image_hash
    if profile.ghost_nmea_image_hash:
        payload["ghost_nmea_image_hash"] = profile.ghost_nmea_image_hash
    if profile.ghost_signalk_image_hash:
        payload["ghost_signalk_image_hash"] = profile.ghost_signalk_image_hash
    if profile.ot_preset:
        payload["ot_preset"] = profile.ot_preset
    if profile.custom_l7_port:
        payload["custom_l7_port"] = profile.custom_l7_port
    if profile.custom_l7_blocked_fcs:
        payload["custom_l7_blocked_fcs"] = list(profile.custom_l7_blocked_fcs)
    if profile.custom_l7_blocked_topics:
        # Signed like every other policy field: an unsigned topic list could be
        # emptied by a holder, which is the whole policy for MQTT.
        payload["custom_l7_blocked_topics"] = list(profile.custom_l7_blocked_topics)
    if profile.blocked_can_ids:
        payload["blocked_can_ids"] = list(profile.blocked_can_ids)
    if profile.extra_bind_paths:
        # Sign the caller-supplied host bind-mounts. These resolve to
        # read-only mounts inside the sandbox (see the backends'
        # ``extra_bind_paths`` handling), so an unsigned value would let a
        # mutated token expose arbitrary host paths the issuer never
        # granted. Sorted for a deterministic, order-independent payload.
        payload["extra_bind_paths"] = sorted(profile.extra_bind_paths)
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def issue_token(profile: SandboxProfile) -> CapabilityToken:
    """Issue a :class:`CapabilityToken` for *profile*."""
    issued_at = datetime.now(tz=timezone.utc)
    payload = _canonical_payload(profile, issued_at)
    key = _get_signing_key()
    sig = blake3.blake3(payload.encode(), key=key).hexdigest()
    return CapabilityToken(
        profile=profile,
        issued_at=issued_at,
        signature=sig,
    )


def verify_token(token: CapabilityToken) -> bool:
    """Verify that *token* is authentic and not expired."""
    issued = token.issued_at
    if issued.tzinfo is None:
        issued = issued.replace(tzinfo=timezone.utc)
    payload = _canonical_payload(token.profile, issued)
    key = _get_signing_key()
    expected = blake3.blake3(payload.encode(), key=key).hexdigest()
    # Constant-time compare: the signature is a keyed-BLAKE3 MAC, so a plain
    # ``!=`` would leak, via its early-exit timing, how many leading hex chars
    # a forged signature got right — an oracle for guessing the MAC byte by
    # byte. ``token.signature`` may be any string, so coerce to str first.
    if not hmac.compare_digest(expected, str(token.signature)):
        # Said, not silently refused: a token signed before the sandbox id was
        # part of the payload is genuine and still refused, because its id was
        # never bound to it. Tokens live minutes; re-issuing is the answer.
        legacy = blake3.blake3(
            _canonical_payload(token.profile, issued, legacy=True).encode(),
            key=key).hexdigest()
        if hmac.compare_digest(legacy, str(token.signature)):
            logger.warning(
                "capability token for %s was signed without its sandbox_id (naZelo "
                "before 0.1.0); refused — re-issue it", token.profile.owner)
        return False

    now = datetime.now(tz=timezone.utc)
    return now < issued + timedelta(seconds=token.profile.ttl_seconds)


def token_covers_duration(
    token: CapabilityToken,
    duration_seconds: float,
    *,
    now: datetime | None = None,
) -> bool:
    """Return ``True`` if *token* will still be valid *duration_seconds* from now.

    Execution backends call this after :func:`verify_token` to ensure a
    capability grant outlasts the command it authorises: a long-running
    command must not continue past the token's expiry.  Concretely it
    checks ``issued_at + ttl_seconds > now + duration_seconds``.
    """
    issued = token.issued_at
    if issued.tzinfo is None:
        issued = issued.replace(tzinfo=timezone.utc)
    if now is None:
        now = datetime.now(tz=timezone.utc)
    expiry = issued + timedelta(seconds=token.profile.ttl_seconds)
    return expiry > now + timedelta(seconds=duration_seconds)


def token_remaining_seconds(
    token: CapabilityToken,
    *,
    now: datetime | None = None,
) -> float:
    """Seconds of validity left on *token* (negative if already expired).

    ``token_covers_duration`` checks the token at the START of execute(), but a
    slow setup (anchor start, DNS, clang compile, attach) can burn much of the
    grant before the command even runs. Backends cap the command timeout to
    this remaining budget just before running, so a command can never continue
    past its token's expiry — the authorization must hold at the moment of the
    effect, not only at the check.
    """
    issued = token.issued_at
    if issued.tzinfo is None:
        issued = issued.replace(tzinfo=timezone.utc)
    if now is None:
        now = datetime.now(tz=timezone.utc)
    expiry = issued + timedelta(seconds=token.profile.ttl_seconds)
    return (expiry - now).total_seconds()


def authorized_read_deadline(
    token: CapabilityToken,
    timeout: float,
    *,
    now_monotonic: float | None = None,
) -> float:
    """Monotonic deadline for reading a guest command's result that respects
    BOTH the command budget and the token's REMAINING lifetime.

    Call this immediately BEFORE dispatching the guest command — after all
    API/socket setup — so the token budget is recomputed at the moment of the
    effect, not at the start of ``execute()``. A slow setup (VM boot, vsock
    plumbing) can burn most of the grant; without this recompute the command
    would get a fresh ``now + timeout`` deadline and could run past the token's
    expiry.

    Returns ``time.monotonic() + min(timeout, token_remaining_seconds(token))``.
    Raises ``TimeoutError`` when no authorized time remains
    (``remaining <= 0``): the command must NOT be dispatched at all, since it
    could only run past the grant.
    """
    remaining = token_remaining_seconds(token)
    if remaining <= 0:
        raise TimeoutError(
            "no authorized token time remains before command dispatch — "
            "refusing to send the guest command (the grant would expire first)"
        )
    base = time.monotonic() if now_monotonic is None else now_monotonic
    return base + min(timeout, remaining)
