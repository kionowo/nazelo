# Native execution integration

`TrustLevel1Backend` selects bubblewrap on Linux, Seatbelt on macOS, and a
restricted-token LPAC AppContainer plus Job Object and WFP rules on Windows.
Only `TrustLevel.LOCAL` is accepted; native mechanisms do not provide the
gVisor or microVM boundary promised by higher levels.

These native implementations are under integration. They must not yet be used
as a production boundary for unverified native author code. The resource
and filesystem gaps below remain acceptance gaps even after a smoke run passes.

## Public execution API

```python
from pathlib import Path
from nazelo.backends import TrustLevel1Backend
from nazelo.protocols import ExecutionRequest
from nazelo.tokens import SandboxProfile, TrustLevel

inputs, output = Path("input").resolve(), Path("output").resolve()
profile = SandboxProfile(
    trust_level=TrustLevel.LOCAL,
    capabilities=frozenset({"exec", "fs:read:workspace",
                            f"fs:write:{output}", "proc:no-spawn"}),
    ttl_seconds=180, owner="simulator",
)
backend = TrustLevel1Backend(workspace_path=inputs, profile=profile)
probe = backend.probe()
if not probe.ok:
    raise RuntimeError(probe.reason)
result = backend.execute(ExecutionRequest(
    command=[str(inputs / "simulation"), str(output)],
    timeout=120, max_output_bytes=65536,
))
```

Configure the host `NAZELO_SIGNING_KEY` as for Linux; it is not inherited by
the workload. On Windows use a native absolute `.exe` path and an argv list;
POSIX command-string splitting is refused. Grant roots must already exist.
The cwd must be under a read grant; host temporary storage is not implicit.

The direct CLI accepts an argv vector without POSIX quoting or splitting:

```powershell
nazelo run --argv -w C:\work\input -c exec -c fs:read:workspace -c fs:write:C:\work\output --memory-max 512M --cpu 1 -- C:\work\input\simulation.exe C:\work\output
```

On Windows native TL1, `--memory-max` and `--cpu` reach the Job Object. The
output directory must be fresh and empty. Without `--argv`, the existing
single POSIX command-string interface remains available on Linux/macOS.
CLI JSON preserves `truncated`, `verification_status`, refusal `reason` and
the actual `runtime_config`. A zero exit with truncated/error execution is
not a successful CLI run, even when no evidence seal was requested.

Signature, expiry, tier binding and timeout checks apply. Authority is checked
again after setup and before starting the workload. `sandbox.create`,
`sandbox.exec` and `sandbox.destroy` use the injected recorder. The exec event
includes resolved argv, cwd and runtime configuration. `NullEvidenceRecorder`
produces no seal.

## Current boundaries and acceptance gaps

macOS uses deny-default SBPL, no network grant, OS runtime read access,
explicit input/output grants and denied `process-fork`. Capture and pipe
draining have bounded deadlines. Profile CPU/memory ceilings are refused:
Seatbelt cannot enforce the aggregate resource contract. Compilation requiring
child processes is unsupported. `sandbox-exec` is deprecated.

Windows LPAC opts out of ordinary `ALL APPLICATION PACKAGES` access, but still
inherits resources ACLed to `ALL RESTRICTED APPLICATION PACKAGES`. This ambient
read floor is **not** a strict allowlist of signed paths. AppContainer-private
storage is writable too. Four SID-scoped WFP BLOCK filters cover IPv4/IPv6
connect/send and receive/accept. WFP administration permission is required;
without it the run refuses before workload launch. Zero network capabilities
alone do not isolate LPAC networking. The runtime receives the `registryRead`
capability so Winsock can load its system catalog. This also exposes the
registry resources granted to that capability; it is part of the ambient
runtime floor, not a signed registry allowlist.
`internetClient` permits Winsock socket creation; the committed WFP blocks,
not capability omission, are the network boundary throughout execution.

Windows assigns a Job Object during process creation, with aggregate
memory/CPU limits and kill-on-close. `proc:no-spawn` adds an active-process
limit of one. Write grants require fresh empty output directories: existing
input objects remain pinned and read-only, while files created in output can
be replaced normally. ACL changes serialize per host user; original
DACLs are restored and package SID grants are removed from created descendants
without following reparse points. Cleanup errors invalidate success.

Neither native implementation supplies a hard aggregate disk quota. Persistent
WFP rules remain if job shutdown cannot be established. A supervisor crash may
leave ACL/rule state requiring operator recovery; automated crash recovery is
not implemented.

Both implementations refuse governed egress, service doors, L7 interposition,
live JAQ, `fs:no-default-binds` and enforcer-observed spawn denial. Requirements
are never silently dropped or translated to unrestricted execution.

## Trust and downstream callers

Trust's `native` preset uses the same TL1 backend and defaults to no network
and a read-only workspace. `dev` explicitly grants workspace writes. PimaTika
remains within Trust: it verifies the permit and projects policy before the
backend executes. Unsupported native egress causes refusal. Litatoli sealing
is enabled by default; `seal_litatoli=False` / `--no-seal` explicitly skips it
without reporting evidence verification.

A caller must check the probe, effective backend name, `reason`, `truncated`,
verification status and cleanup/evidence failures. Exit zero does not prove
numerical correctness. Native author code remains unverified; collect provenance
on the host. Compilation/linking need isolated runs with the same resource and
secret policy. Until these gaps close, unverified native-code server runs need
the supported Linux isolation path.

## Reproducible checks

GitHub-hosted virtualization was measured separately, by the
`native-virtualization-probe.yml` workflow (December 2026):

| Runner | Measured result |
| --- | --- |
| macOS 15 ARM | `hv_vm_create=0xfae9400f`; `VZVirtualMachine.isSupported=false` |
| macOS 15 Intel | Hypervisor VM create/destroy succeeded; VZ reports supported |
| Windows 2025 | A private diskless, disconnected Hyper-V VM started and was removed |

These are platform capability checks, not guest-workload or quota validation.
In particular, Intel VZ availability does not establish support for macOS
guests: Apple's macOS guest API requires Apple silicon. The existing Seatbelt
and Trust fixture suites run independently on both macOS architectures.

`tests/test_native_execution.py` compiles and loads a DLL/dylib through the public
API, checks output, denied writes, a live host TCP listener, lifecycle events and
Windows SID cleanup. `native-backends.yml` runs on macOS 15 and Windows 2025.
Trust's `test_native_composition.py` builds a signed PimaTika permit and exercises
the native fixture with and without a real Litatoli seal. These fixture checks
do not prove all filesystem, network or resource limits.

Native engine validation (`native-backends.yml`) passes on both matrix runners
for the 0.1.0 release. The Windows matrix includes real socket creation and live IPv4/IPv6 TCP/UDP
listeners behind the installed WFP blocks. This is runtime evidence for those
fixtures, not closure of the production acceptance gaps listed above.

Creation-time Job Object assignment and pre-resume refusal cleanup pass in the
same workflow. A separate Windows test force-kills the host supervisor
before it resumes its trusted child and checks the retained child handle is
signaled. That test intentionally substitutes WFP to avoid leaving persistent
firewall state; it verifies Job Object lifetime, not crash recovery of ACLs or
network filters.

Trust composition also passes on both runners against the same engine, in
naZelo Trust's `native-composition.yml`, two cases per OS (signed PimaTika permit, with and without a real Litatoli seal).
