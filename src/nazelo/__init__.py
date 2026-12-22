"""naZelo - Secure execution sandbox for AI agents.

Public API re-exports for convenient access.

Critical-systems / OT extensions (Ghost PLC, ICS protocols, Serial, CAN,
Firecracker OT, domain presets, ``for_*_simulation`` factories) ship in
the separate ``nazelo-critical`` package.
"""

from __future__ import annotations

# Core types
from nazelo._types import VerificationResult

# Backends
from nazelo.backends import (
    GVisorExecutionBackend,
    MicroVMExecutionBackend,
    TrustLevel1Backend,
    TrustLevel2Backend,
)

# eBPF egress
from nazelo.ebpf_egress import EbpfEgressController, L7InspectionRule

# Network rules
from nazelo.network_rules import EgressClause, NetworkRule, get_preset, resolve_rules

# OT protocol
# Protocols and data contracts
from nazelo.protocols import (
    EvidenceRecorder,
    ExecutionBackend,
    ExecutionRequest,
    ExecutionResult,
    NullEvidenceRecorder,
    OTInspectableBackend,
)

# Evidence destinations. Both pull in nothing beyond the standard library — the
# `litatoli` binary is resolved from PATH at call time — so `import nazelo` stays
# free of any dependency on Litatoli or on anything else. See
# `nazelo.recorders` for how to write another.
from nazelo.recorders import (  # noqa: E402
    LitatoliEvidenceRecorder,
    PlainEvidenceRecorder,
)

# Tokens and trust levels
from nazelo.tokens import (
    CapabilityToken,
    SandboxProfile,
    TrustLevel,
    issue_token,
    new_execution_profile,
    set_signing_key,
    verify_token,
)

__all__ = [
    # Types
    "VerificationResult",
    # Protocols
    "EvidenceRecorder",
    "NullEvidenceRecorder",
    "LitatoliEvidenceRecorder",
    "PlainEvidenceRecorder",
    "ExecutionBackend",
    "ExecutionRequest",
    "ExecutionResult",
    "OTInspectableBackend",
    # Tokens
    "SandboxProfile",
    "CapabilityToken",
    "TrustLevel",
    "issue_token",
    "verify_token",
    "new_execution_profile",
    "set_signing_key",
    # Network rules
    "NetworkRule",
    "EgressClause",
    "get_preset",
    "resolve_rules",
    # Backends
    "TrustLevel1Backend",
    "TrustLevel2Backend",
    "GVisorExecutionBackend",
    "MicroVMExecutionBackend",
    # eBPF
    "EbpfEgressController",
    "L7InspectionRule",
]
