"""Public sandbox-helper API for out-of-tree backend plugins.

The functions exposed here are the contract that plugin backends
(:mod:`nazelo_critical`) rely on to plug into naZelo's lifecycle:

* ``emit_evidence`` — record a lifecycle event through the
  caller-supplied :class:`~nazelo.protocols.EvidenceRecorder`.
* ``write_state`` / ``remove_state`` — persist or clean up the
  per-sandbox JSON state file naZelo's poller and the audit
  pipeline read from.
* ``resolve_state_dir`` — expand the workspace-relative state
  directory.
* ``tokenize_command`` — normalize the ``ExecutionRequest``
  command field the same way the in-tree backends do.
* ``build_sandbox_env`` — the environment a sandboxed process may
  see: a fail-closed name allowlist, so the signing key and every
  host credential are dropped. A plugin backend MUST build its
  ``env`` from this and add only its own vars on top; passing
  ``os.environ`` (or ``env=None``, which makes the child inherit
  it) hands the workload the key that signs its own evidence.
* ``setup_cgroup`` / ``attach_to_cgroup`` / ``cleanup_cgroup`` —
  cgroup v2 subtree helpers, mirroring the in-tree TL2 backend's
  resource-limit lifecycle.
* ``probe_tl2`` / ``probe_tl3`` / ``probe_cgroup_limits`` →
  ``Probe(ok, reason)`` — whether TL2, TL3 (gVisor), or a cgroup with
  CPU and memory limits, will work on this host, measured by a trial
  that leaves nothing behind. An orchestrator choosing a trust level
  calls these rather than re-deriving the cgroup and AppArmor rules.
* ``apparmor_profile`` — the AppArmor profile that lets runsc make
  the user namespace TL3 needs where AppArmor restricts them
  (Ubuntu 24.04 and later), for this host's runsc.
* ``deny_real_serial_devices`` — cgroup v2 device-deny rule that
  blocks physical serial devices, used by the serial sandbox.
* ``workload_identity`` / ``open_to_workload`` / ``handed_base`` — who
  the workload is when naZelo runs as root (the invoking user, or
  nobody — never uid 0, which owned every root-owned file it could see),
  and how to hand it something it must reach: ``build_fs_restricted_argv``
  then starts with ``setpriv`` and bwrap gives the workload a user
  namespace, so a path it is given — a scratch directory, a PTY, a CA —
  must be reachable by that user. ``bwrap_index`` finds bwrap behind it.
* ``start_network_anchor`` / ``stop_network_anchor`` /
  ``anchor_confined_argv`` / ``network_anchor_available`` — the
  network namespace a sandbox owns. The egress classifier matches
  on packet headers and cannot tell one sandbox's traffic from
  another's, so a filter only means "this sandbox" if the
  interface belongs to a namespace only this sandbox uses. The
  anchor is a container that exists to own that namespace and
  outlives the workload, which is also what gives teardown a live
  namespace to detach from. ``connected=False`` = loopback only
  (the critical-systems sandboxes reach their simulated device
  over it); ``connected=True`` = the runtime's bridge network,
  which supplies address, route, NAT and DNS.

All re-exports of helpers in :mod:`nazelo.backends`. This module
exists so plugins don't have to reach into private symbols from
another package — it documents the surface AND keeps both halves
of naZelo evolving together.

The cgroup helpers (``setup_cgroup`` / ``attach_to_cgroup`` /
``cleanup_cgroup``) are standalone module-level functions in
:mod:`nazelo.backends` — ``setup_cgroup`` takes ``cgroup_prefix``
explicitly so plugins don't need a TL2 instance.
"""

from __future__ import annotations

from nazelo.backends import (
    NESTED_USERNS as NESTED_USERNS,
)
from nazelo.backends import (
    TEARDOWN_DEGRADED as TEARDOWN_DEGRADED,
)
from nazelo.backends import (
    Probe as Probe,
)
from nazelo.backends import (
    WorkloadIdentity as WorkloadIdentity,
)
from nazelo.backends import (
    WorkloadIdentityRefused as WorkloadIdentityRefused,
)
from nazelo.backends import (
    _bind_and_check_profile as bind_and_check_profile,
)
from nazelo.backends import (
    _check_fs_access as check_fs_access,
)
from nazelo.backends import (
    _deny_real_serial_devices as deny_real_serial_devices,
)
from nazelo.backends import (
    _emit_evidence as emit_evidence,
)
from nazelo.backends import (
    _final_verification_status as final_verification_status,
)
from nazelo.backends import (
    _remove_state as remove_state,
)
from nazelo.backends import (
    _resolve_state_dir as resolve_state_dir,
)
from nazelo.backends import (
    _tokenize_command as tokenize_command,
)
from nazelo.backends import (
    _validate_extra_bind_paths as validate_extra_bind_paths,
)
from nazelo.backends import (
    _verified_teardown as verified_teardown,
)
from nazelo.backends import (
    _write_state as write_state,
)
from nazelo.backends import (
    anchor_confined_argv as anchor_confined_argv,
)
from nazelo.backends import (
    anchor_record as anchor_record,
)
from nazelo.backends import (
    apparmor_profile as apparmor_profile,
)
from nazelo.backends import (
    attach_to_cgroup as attach_to_cgroup,
)
from nazelo.backends import (
    build_fs_restricted_argv as build_fs_restricted_argv,
)
from nazelo.backends import (
    build_sandbox_env as build_sandbox_env,
)
from nazelo.backends import (
    bwrap_index as bwrap_index,
)
from nazelo.backends import (
    cgroup_record as cgroup_record,
)
from nazelo.backends import (
    cleanup_cgroup as cleanup_cgroup,
)
from nazelo.backends import (
    communicate_bounded as communicate_bounded,
)
from nazelo.backends import (
    container_record as container_record,
)
from nazelo.backends import (
    degraded_teardowns as degraded_teardowns,
)
from nazelo.backends import (
    fs_launcher_available as fs_launcher_available,
)
from nazelo.backends import (
    fs_launcher_status as fs_launcher_status,
)
from nazelo.backends import (
    handed_base as handed_base,
)
from nazelo.backends import (
    kill_cgroup as kill_cgroup,
)
from nazelo.backends import (
    launch_fds as launch_fds,
)
from nazelo.backends import (
    launch_in_cgroup as launch_in_cgroup,
)
from nazelo.backends import (
    nested_userns as nested_userns,
)
from nazelo.backends import (
    network_anchor_available as network_anchor_available,
)
from nazelo.backends import (
    open_to_workload as open_to_workload,
)
from nazelo.backends import (
    probe_cgroup_limits as probe_cgroup_limits,
)
from nazelo.backends import (
    probe_tl2 as probe_tl2,
)
from nazelo.backends import (
    probe_tl3 as probe_tl3,
)
from nazelo.backends import (
    read_vsock_response as read_vsock_response,
)
from nazelo.backends import (
    recover_from_state as recover_from_state,
)
from nazelo.backends import (
    release_launch_fds as release_launch_fds,
)
from nazelo.backends import (
    setup_cgroup as setup_cgroup,
)
from nazelo.backends import (
    setup_limited_cgroup as setup_limited_cgroup,
)
from nazelo.backends import (
    start_network_anchor as start_network_anchor,
)
from nazelo.backends import (
    stop_network_anchor as stop_network_anchor,
)
from nazelo.backends import (
    user_namespace_refusal as user_namespace_refusal,
)
from nazelo.backends import (
    workload_identity as workload_identity,
)

__all__ = [
    "emit_evidence",
    "build_sandbox_env",
    "bind_and_check_profile",
    "final_verification_status",
    "communicate_bounded",
    "read_vsock_response",
    # Network namespace ownership (the anchor pattern)
    "network_anchor_available",
    "start_network_anchor",
    "stop_network_anchor",
    "anchor_confined_argv",
    "remove_state",
    "resolve_state_dir",
    "tokenize_command",
    "write_state",
    "setup_cgroup",
    "setup_limited_cgroup",
    "kill_cgroup",
    "attach_to_cgroup",
    "launch_in_cgroup",
    "cleanup_cgroup",
    # Measured availability: will TL2, TL3 (or a cgroup with limits) run here?
    "Probe",
    "probe_tl2",
    "probe_tl3",
    "probe_cgroup_limits",
    "apparmor_profile",
    "TEARDOWN_DEGRADED",
    "degraded_teardowns",
    "recover_from_state",
    "verified_teardown",
    "anchor_record",
    "cgroup_record",
    "container_record",
    "deny_real_serial_devices",
    # Filesystem capability enforcement (shared launcher)
    "check_fs_access",
    "validate_extra_bind_paths",
    "build_fs_restricted_argv",
    "fs_launcher_available",
    "fs_launcher_status",
    "user_namespace_refusal",
    # Whether the workload may make user namespaces of its own (no by default)
    "NESTED_USERNS",
    "nested_userns",
    # The descriptors a built command line needs passed (launch_in_cgroup does)
    "launch_fds",
    "release_launch_fds",
    # Who the workload is as root, and what it can be handed
    "WorkloadIdentity",
    "WorkloadIdentityRefused",
    "workload_identity",
    "open_to_workload",
    "handed_base",
    "bwrap_index",
]
