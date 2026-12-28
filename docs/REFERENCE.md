# naZelo Reference

For native macOS/Windows integration, effective boundaries and current acceptance
gaps, see [Native execution](NATIVE-EXECUTION.md). The Linux guarantees below
must not be inferred for a native backend merely from its TL1 number.

The complete technical reference for naZelo: trust levels, network and L7
enforcement, process governance, capability tokens, evidence events,
configuration, and the full CLI and Python API. For a guided first run, see
[Getting Started](GETTING-STARTED.md). For TL4 Firecracker artifacts, see
[`firecracker/README.md`](https://github.com/kionowo/nazelo/blob/main/firecracker/README.md).

## Why naZelo?

### Designed for dev workflows

Trust levels TL1-TL4 map directly to development stages: rapid prototyping (bwrap), staging (Linux namespaces + cgroups), pre-production (gVisor), and hardened deployment (Firecracker microVMs). Each level uses real, named tools — not abstract "security levels".

### Evidence-first

Every sandbox lifecycle event — create, exec, destroy — is captured as structured, verifiable evidence. BLAKE3-signed capability tokens provide tamper-evident audit trails. Plug the evidence API into any compliance engine (EU AI Act, IEC 62443, ISO 27001, DORA, SOC2) — naZelo emits the events, your compliance layer interprets them.

### Egress content inspection

> **Status: not yet delivered.** `egress:inspect` is currently **refused** at
> attach time — the sampled events land in a BPF ring buffer this reader cannot
> consume (`ringbuf_map_get_next_key`/`lookup_elem` return `-ENOTSUPP`), so no
> inspection event could ever be recorded. See the egress callout under
> [Presets](#presets) for the full explanation. The design below describes the
> intended feature; lifting the refusal needs a real ring-buffer reader
> (libbpf). L7 protocol rules are enforced by the userspace stream proxy
> regardless (see [L7 enforcement](#l7-enforcement-the-userspace-stream-proxy)).
>
> This limit is about content sampling only. Per-protocol L7 enforcement no
> longer runs in the kernel: the core enforces HTTP/TLS/Modbus/S7/MQTT in a
> userspace **stream proxy** (see
> [L7 enforcement](#l7-enforcement-the-userspace-stream-proxy)), which seals
> each allow/block as a `sandbox.l7.decision` evidence event. The older
> in-kernel L7 block-event consumers stay off (no polling thread, no
> `bpftool map dump`, block maps unpinned) until a real ring-buffer reader
> exists.

When `egress:inspect` is enabled, naZelo samples outbound TCP payloads (1-in-1000 packets, up to 1024 bytes each) via an eBPF ring buffer. Sampled data is scanned for credential leaks and injection patterns:

| Pattern | What it catches |
|---------|----------------|
| `aws_access_key` | AWS access key IDs (`AKIA...`) |
| `pem_private_key` | PEM-encoded private keys (`-----BEGIN ... PRIVATE KEY-----`) |
| `jwt_token` | JSON Web Tokens (`eyJ...`) |
| `generic_high_entropy_b64` | Long base64 blobs (potential secrets) |
| `sql_injection` | Common SQL injection patterns (`UNION SELECT`, `'; DROP TABLE`) |

Only pattern **names** are recorded in evidence — never the matched secret itself.

### Standalone & self-hosted

No cloud dependency. Install with `pip`, run with `nazelo`. Integrates into orchestrators, IDEs, CI/CD pipelines, or agent frameworks.

## Trust Levels

| Level | Name | Tool | Isolation | Use case | Status |
|-------|------|------|-----------|----------|--------|
| TL1 | LOCAL | `bwrap` (bubblewrap) | Filesystem + read-only mounts | Fast dev iteration, <10ms overhead | Stable |
| TL2 | CONTAINED | `unshare` | PID/net/mount namespaces + cgroup v2 | Staging, resource-limited execution | Stable |
| TL3 | ISOLATED | `runsc` (gVisor) | User-space kernel, OCI bundles | Pre-production, untrusted code | Stable |
| TL4 | HARDENED | `firecracker` | Hardware microVM + vsock + guest agent | Production, regulatory workloads, cross-arch IoT/Edge | Requires Firecracker + rootfs |

## Presets

Presets bundle trust level, capabilities, network rules, and TTL into a single call.

### CLI

```bash
# Dev: fast sandbox (TL1), GitHub + PyPI + private networks allowed
nazelo run --preset dev "python3 script.py"

# CI: namespace-isolated (TL2), only CI registries allowed. The command is NOT
# run through a shell (below): `&&` needs one, so ask for it.
nazelo run --preset ci "sh -c 'make build && make test'"

# Untrusted code: gVisor-isolated (TL3), no network, its own empty workspace
nazelo run --preset untrusted -w ./sketch "python3 untrusted_sketch.py"

# Add to a preset's network rules with --allow (the name must resolve from this
# host: one that does not is refused before anything starts)
nazelo run --preset ci --allow private-registry.corp.com "pip install internal-pkg"
```

> **The command is not run through a shell.** `nazelo run "…"` splits the string
> the way a shell splits words (`shlex`) and executes the first word with the
> rest as its arguments. Nothing else a shell does happens: no `&&`, `|`, `;`,
> redirections, globbing or `$VAR` expansion — `nazelo run "echo a && echo b"`
> prints `a && echo b`. When you want a shell, run one:
> `nazelo run "sh -c 'echo a && echo b'"` (the sandbox's `/bin/sh`, inside the
> sandbox). In Python, `ExecutionRequest(command=[...])` takes the argument list
> as is, and `unsafe_shell=True` wraps a string in `sh -c`.

> **Egress: the sandbox gets a network namespace of its own.**
> The egress classifier matches on packet headers and has no notion of *which*
> sandbox a packet came from (no cgroup id, no pid, no uid), so a `tc` filter
> governs every packet leaving the interface it is attached to. It only means
> "this sandbox" if that interface belongs to a namespace only this sandbox
> uses — inside the host's namespace the same filter would govern the **whole
> machine's** traffic, and host-local services on `lo` would stay reachable
> anyway. TL1, TL2 and TL3 therefore run an egress-granted workload inside an
> *anchor* namespace and attach the filter there: built with `unshare`, a veth
> pair, a `/30` from `10.83.0.0/16` and one NAT rule when `unshare`, `nsenter`,
> `ip` and `iptables` are present, else as a Docker container
> (`NAZELO_NETWORK_ANCHOR=local|docker` forces one). Without either, egress is
> **refused** rather than silently downgraded to the host's namespace. TL4 in
> this package gives its guest no network interface at all — the microVM is
> reached over vsock — so it refuses egress, and says that rather than naming a
> namespace or a missing tool. `--preset untrusted` (no egress) needs none of
> this.
>
> **On a tap, the sandbox's outbound traffic is the tap's INGRESS.** A tier that
> does give its guest a network (the microVM OT backend in `nazelo-critical`)
> reaches it through a tap, and the guest is the far side: a frame it sends is
> written into the tap by the VMM, so the kernel sees it arrive. The filter goes
> on the ingress hook there. On an interface inside the sandbox's own namespace
> it stays on egress, which is every other tier.
>
> **eBPF tooling and privilege.** Egress additionally needs `bpftool`, `tc`
> (iproute2), `clang` and `nsenter` on a Linux host, and CAP_SYS_ADMIN to enter
> the sandbox's network namespace. Without either, attach fails closed rather
> than running with unfiltered networking.
>
> **L7 function-code filtering runs in a userspace stream proxy, not in the
> kernel.** The eBPF allow-list forces every governed host through the proxy
> (the bypass lock); the proxy parses HTTP, TLS, Modbus, S7 and MQTT and applies
> the per-host policy, blocking anything it cannot classify (fail-closed). A
> Modbus segment that is not a clean MBAP PDU boundary is blocked. See
> [L7 enforcement](#l7-enforcement-the-userspace-stream-proxy).
>
> **`egress:inspect` is refused.** Its events land in a BPF ring buffer that
> the kernel will not expose through the map-iteration API this reader polls
> (`ringbuf_map_get_next_key`/`lookup_elem` return `-ENOTSUPP`), so no
> content-inspection event could ever be recorded. This is about content
> sampling only; L7 protocol enforcement is done by the stream proxy, which
> seals its allow/block decisions as `sandbox.l7.decision`. Lifting the
> content-inspection refusal needs a real ring-buffer reader (libbpf), not a
> polling loop.

### Python API

```python
from nazelo import (
    SandboxProfile, ExecutionRequest, issue_token, new_execution_profile,
    TrustLevel1Backend, TrustLevel2Backend, GVisorExecutionBackend,
    EbpfEgressController, NullEvidenceRecorder,
)
from pathlib import Path

# Dev preset — one line
profile = SandboxProfile.for_dev(owner="alice")

# CI preset — one line
profile = SandboxProfile.for_ci(owner="ci-bot")

# Untrusted code — one line
profile = SandboxProfile.for_untrusted_code(owner="security-audit")

# For critical-systems presets (Modbus, MQTT, S7, FHIR, CAN, ICAO 9303,
# FIX Protocol, Open Banking, nuclear_diode, ...) install the
# `nazelo-critical` package — see its README for usage.

# Execute — `for_ci` grants egress, so this runs as root (CAP_SYS_ADMIN) and
# needs an egress controller: without one, execute() raises RuntimeError
# rather than run with the host's network.
profile = SandboxProfile.for_ci(owner="ci-bot")
exec_profile = new_execution_profile(profile)
token = issue_token(exec_profile)
recorder = NullEvidenceRecorder()      # seals nothing; see "Evidence & audit"
backend = TrustLevel2Backend(
    workspace_path=Path.cwd(), token=token, profile=exec_profile,
    egress_controller=EbpfEgressController(recorder), evidence_recorder=recorder,
)
result = backend.execute(ExecutionRequest(command="make test", timeout=60))
print(result.exit_code, result.verified)
```

`for_untrusted_code` grants no egress and needs neither root nor a controller
(Getting Started, section 8, runs one from Python).

### Preset details

| Preset | Trust level | Capabilities | Network rules | Default TTL |
|--------|-------------|-------------|---------------|-------------|
| `for_dev` | TL1 (bwrap) | exec, fs:read+write, egress | `github.com`, `pypi.org`, `files.pythonhosted.org`, RFC 1918 ranges | 10 min |
| `for_ci` | TL2 (unshare) | exec, fs:read+write, egress | `github.com`, `gitlab.com`, `pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org`, `crates.io` | 5 min |
| `for_untrusted_code` | TL3 (gVisor) | exec, fs:read:workspace | **No egress** (deny all) | 2 min |

None of these presets request `egress:inspect`: it is **refused at attach time** (see the egress callout above) because its events land in a BPF ring buffer this reader cannot consume. Requesting it made an egress run fail at attach while delivering no inspection, so it was dropped from the presets rather than kept inert.

`for_dev` and `for_ci` name `files.pythonhosted.org` beside `pypi.org`: `pip` reads the index on the one and downloads from the other, so `pip install` works in either with nothing added. A domain that `nazelo run --allow` adds must resolve from the host: the filter allows the addresses a name resolves to when the run starts, and a name that resolves to none is refused before anything starts, rather than allowed nothing in silence. `nazelo run --preset` does not use the default TTLs above: it signs the token for `--timeout` plus 60 seconds.

The `for_dev`, `for_ci`, and `for_untrusted_code` presets accept `extra_network_rules` for overrides and custom `ttl_seconds`. Critical-systems presets (`for_ot_simulation`, `for_serial_simulation`, `for_automotive_simulation`, `for_identity_simulation`) ship in the `nazelo-critical` package.

## Network rules

Control what a sandbox can reach — using domain names, not port numbers.

### CLI

```bash
# Allow specific domains. pip downloads from files.pythonhosted.org, not
# from pypi.org: an allow-list that names pypi.org alone lets pip read the
# index and refuses the download.
nazelo run -t 2 -c exec -c fs:read:workspace \
  --allow pypi.org --allow files.pythonhosted.org "pip download --no-deps -d /tmp requests"

# Allow a private CIDR range
nazelo run -t 2 -c exec -c fs:read:workspace \
  --allow 10.0.0.0/8 --allow port:5432 "psql -h db.internal ..."

# Use a network preset
nazelo run -t 2 -c exec -c fs:read:workspace -c fs:write:workspace \
  --allow preset:ci-pipeline "npm install"

# Available network presets: no-egress, ci-pipeline, internal-only
```

Without `--preset`, a run has only the capabilities `-c` names (`exec` alone
when none is named) and no filesystem read grant, which every trust level from
1 to 3 refuses ("No filesystem read capability granted"): name
`-c fs:read:workspace` for the workspace, and `-c exec` with it, since `-c`
replaces the default. `--allow` adds `egress`, so each of these runs as root
with the eBPF tooling, as the `dev` and `ci` presets do (Getting Started,
section 10).

### Python API

```python
from nazelo import SandboxProfile, NetworkRule, TrustLevel

profile = SandboxProfile(
    trust_level=TrustLevel.CONTAINED,
    capabilities=frozenset({"exec", "egress"}),
    ttl_seconds=300,
    owner="my-agent",
    network_rules=(
        NetworkRule.allow_domain("github.com"),
        NetworkRule.allow_domain("pypi.org", ports=[443]),
        NetworkRule.allow_cidr("10.0.0.0/8"),
        NetworkRule.allow_port(5432),
    ),
)
```

### How it works

```
User Command
    │
    ▼
┌─────────────────────────────┐
│  CLI / Python API           │
│  Profile + Token + Rules    │
└──────────┬──────────────────┘
           │
           ▼
┌─────────────────────────────┐
│  Backend (bwrap/unshare/    │
│  gVisor)                    │
│  Namespace isolation        │
└──────────┬──────────────────┘
           │
           ▼
┌─────────────────────────────┐
│  eBPF Egress Controller     │
│  TC classifier on egress    │
│  IPv4 + IPv6 CIDR masks     │
│  Content inspection (opt)   │
└──────────┬──────────────────┘
           │
           ▼
┌─────────────────────────────┐
│  Evidence Recorder          │
│  Every decision logged      │
│  Pluggable (your recorder)  │
└─────────────────────────────┘
```

1. `NetworkRule.allow_domain("github.com")` resolves via DNS to concrete IP addresses at attach time
2. naZelo generates an eBPF TC classifier (compiled with `clang -O2 -target bpf`)
3. Both IPv4 and IPv6 are enforced — CIDR ranges use proper mask-based checks (`daddr & mask == network`), and IPv6 destinations are filtered via 32-bit word comparisons against `in6_addr`
4. When IP constraints are configured for one protocol family only, the other family is dropped (fail-closed)
5. Everything not explicitly allowed is dropped (fail-closed) — and so is
   every packet the classifier cannot read: a truncated Ethernet, IP, TCP or
   UDP header, an IPv4 header with `ihl < 5`, and every IPv4 fragment (MF set
   or a non-zero offset; a later fragment carries no transport header, so
   there is nothing honest to match). They are counted as drop reason
   `truncated_or_fragmented`. IPv6 fragment headers are dropped with the
   other unparsed extension headers. Headers in a paged part of the packet
   are pulled into the linear area first, so a well-formed packet is read,
   not dropped
6. Every allow/deny decision is recorded via `EvidenceRecorder`
7. Layer-7 semantics the kernel allow-list cannot see (HTTP method, payload size, Modbus/S7 function codes, MQTT topics, and — under TLS — even the host) are enforced by a **userspace stream proxy**, not in-kernel. The eBPF allow-list is reduced to the proxy's own address (the "bypass lock"), so every governed host resolves to the proxy and the workload has no other egress path. The proxy parses the protocol, allows or blocks per the host's policy, and seals each decision as a `sandbox.l7.decision` evidence event. See [L7 enforcement](#l7-enforcement-the-userspace-stream-proxy)

**No pre-filter window.** When a profile grants `egress`, the workload is held behind a launch gate — a tiny `sh` prologue blocking on a sentinel in a dedicated private gate directory that each backend bind-mounts into the sandbox — and is released only **after** `EbpfEgressController.attach()` succeeds. If attach fails, the sentinel is never created and the command never runs (fail-closed). No user command can perform network I/O before enforcement is live, regardless of which `fs:read` capabilities are granted. The gate is naZelo's, not the workload's: the spawn supervisor (`proc:observe-spawn`) starts inside it, once it opens, so its polling `sleep` is neither refused nor recorded among the workload's spawns; where spawning is forbidden (`proc:no-spawn`, whose program holds everything bwrap starts) the gate waits on a FIFO instead, starting no process, and a gate closed without release (attach failed, naZelo gone) reads end of file and runs nothing. See [Process governance — no-spawn](#process-governance-no-spawn).

### L7 enforcement — the userspace stream proxy

The eBPF allow-list works on IP and port; it cannot see an HTTP method, a
payload size, a Modbus function code, or — under TLS — even the host. Those
Layer-7 constraints are enforced by a **userspace stream proxy**
(`nazelo.l7_proxy`, wired in by `nazelo.l7_integration.L7ProxyManager`), not in
the kernel.

How it fits together:

1. The eBPF allow-list is reduced to the proxy's own address, on the ports it
   listens on — the **bypass lock** (`proxy_egress_rules`). The proxy listens on
   **every port a signed contract names** (`L7ProxyManager.start_listeners`), and
   every governed host resolves to the proxy via the sandbox hosts file, so the
   workload dials the contract's own port and lands on the proxy. No proxy
   variable is set: an HTTPS client honouring `HTTPS_PROXY` would open a
   `CONNECT` tunnel, which the proxy refuses because it cannot decide what goes
   inside.
2. The destination is the signed one. A policy names its port and the addresses
   its host resolved to before the run; the proxy connects there and nowhere
   else. A request naming another port than the one dialled, or a name that
   resolves elsewhere mid-run, reaches nothing.
3. **Every request is decided**, not every connection: keep-alive and pipelined
   HTTP requests one by one, Modbus / S7 / MQTT frame by frame. The proxy
   parses **HTTP, TLS, Modbus, S7, MQTT, OPC UA, EtherNet/IP, SLMP, FINS and
   ADS** — no other protocol. Anything it
   cannot classify, and any framing it cannot bound (`Transfer-Encoding`, two
   `Content-Length`, an upgrade, `CONNECT`), is **blocked** (fail-closed), never
   relayed. TLS that is not terminated is decided once, on its SNI. The stream
   must speak the contract's protocol: TLS under an HTTP contract (whose
   method and body rules it would escape) and HTTP under a TLS contract are
   refused. A connection's opening is read whole — a request head or a
   ClientHello split over several writes — within the read cap and a 10 s
   timeout; an opening that never completes is refused. After it, an HTTP
   client quiet for 60 s (`idle_timeout`) inside a request is refused, and one
   quiet between requests has its side closed once the answers in flight
   have reached it.
   An HTTP request head is read strictly, so the proxy and the upstream read
   the same request: a bare LF or CR anywhere in the head, a control character
   in a header, whitespace in a header name or before its colon, an
   obs-folded line, a `Content-Length` that is not plain digits
   (`+5`, `1_000`), and a target that is not origin-form (`/path`, or `*` for
   `OPTIONS`) are all refused. A JSON body with a duplicate key, at any depth,
   is refused by every body rule: the proxy and the server could otherwise
   read two different objects.
4. Every decision is sealed as a `sandbox.l7.decision` evidence event.

**Known limit — SNI mode and shared addresses.** A host in SNI mode is decided
on the name in the ClientHello, and the proxy connects to the addresses that
name resolved to when the run was approved. When those addresses are shared —
a CDN, a cloud front door, a multi-tenant load balancer — the encrypted
request inside can still name another site served from the same address
(domain fronting: `Host:` differs from the SNI), and the proxy cannot see it.
For a shared or CDN-hosted destination use **terminate** mode, which reads
each request's `Host` and refuses one that differs from the connection's.

What each parser enforces:

| Protocol | Enforced |
|----------|----------|
| HTTP | Allowed methods, payload-size cap, and (rich contract) JSON-Schema body, field allow-list, forbidden data classes |
| TLS | Two modes, chosen per host. **Terminate**: the proxy decrypts with a certificate signed by a CA made for this run, which the sandbox trusts for this run only (TL1 binds a bundle — the host's CAs plus the run's — over the system bundle and names it in `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`). Each request is then decided as HTTP above, sealed `observation: complete`, and re-encrypted to the real host, whose certificate is checked against the signed name. Only HTTP/1.1 is offered. A client that does not trust the run's CA, or pins another key, fails its handshake, and the refusal is sealed. **SNI**: the host only. Method and size are unseeable, so the decision is sealed `observation: unavailable` — never presented as if the semantics were checked — and a run carrying one is capped below the top assurance class. A host set to terminate on a proxy that holds no CA is refused rather than relayed as ciphertext; the cooperative-token mode is defined and not reachable yet |
| Modbus/TCP | The contract's operations, and none of its blocked function codes (fail-closed on anything that is not a clean MBAP PDU boundary). Function 90 is decided on the Schneider UMAS function it carries, and one too short to carry it is refused |
| S7comm | The contract's operations over TPKT / COTP, and none of its blocked functions. A COTP connection request is implicit; a data transfer without an S7 header, or whose role is neither a job nor a userdata request, is refused |
| MQTT | The contract's packet types, and no blocked PUBLISH topic (with `#` / `+` wildcards). A topic is read to its end whatever its length — up to the protocol's 65535 bytes, past the read cap — and a PUBLISH whose topic does not lie wholly in the bytes decided on, or is not UTF-8, is refused |
| OPC UA (`opc.tcp`) | The connection follows the protocol's order — one hello first, a secure channel opened before any request. The channel is decided on what its opening shows in clear: its security policy (`security_policies`; by default any but the deprecated `Basic128Rsa15` and `Basic256`), the client's certificate (`client_thumbprints`) and the server's (`server_thumbprints`), each a SHA-1 of the DER certificate in hex. A renewal may change neither the policy nor the client certificate. **SecurityPolicy None**: each request is decided on its first chunk, by the service its body opens with, and the chunks after it follow that decision. **Any other policy**, relayed: the requests are encrypted, so each is relayed on the allowed channel and sealed `observation: unavailable` — never presented as if the service were checked. **Any other policy, terminated** (`opcua_terminate`): the proxy holds a channel to each side with keys of its own, so each request is decided on its service and sealed `observation: complete`, and a refused one is answered `BadUserAccessDenied` while the session goes on. See *A terminated OPC UA channel* below. A request whose type is not a standard numeric NodeId, and a message type only a server sends, are refused |
| EtherNet/IP (`enip`) + CIP | The encapsulation command of the 24-byte header. Session and listing commands (register, list, unregister) are implicit. A `SendRRData` or `SendUnitData` is decided on the CIP service it carries, read with its target object class (so a `0x52` on the Connection Manager is `unconnected_send`, elsewhere a fragmented tag read). `Unconnected_Send` and `Multiple_Service_Packet` are transparent: every message they carry is decided, so a forbidden service cannot ride inside an allowed envelope. Fail-closed on a header, a Common Packet Format or a CIP path that runs past the frame |
| SLMP (`slmp`) | The 2-byte command of a binary 3E or 4E request (a 4E frame's serial block moves the fields that follow by four). The ASCII form is refused — the proxy reads the binary form — as is a response subheader a client does not send. Fail-closed on a frame too short for its command. |
| FINS (`fins`) | The 16-bit command (MRC/SRC) of a FINS frame carried over FINS/TCP. The node-address handshake carries no command and is implicit. Fail-closed on a bad `FINS` magic, a FINS/TCP command that carries no frame, or a frame too short for its command. |
| ADS/AMS (`ads`) | The 2-byte ADS command id of the AMS header, carried over AMS/TCP. A non-zero AMS/TCP reserved field marks a router command (port open/close, not ADS) and is refused. Fail-closed on a frame too short for its command id. |

**A terminated OPC UA channel.** `opcua_terminate` asks the proxy to stand in
the middle of the channel instead of relaying it: it holds an application
certificate made for the run, opens one channel to the client and one to the
server, and reads each request so the contract decides the service it carries.
The three policies it terminates are `Basic256Sha256`, `Aes128_Sha256_RsaOaep`
and `Aes256_Sha256_RsaPss`; the two the standard deprecates are relayed unseen
or refused, never terminated. A SecurityPolicy `None` channel — endpoint
discovery — stays in clear and is decided as above.

Two certificates are involved, and each has a way to arrive:

* **the proxy's**, where the client reads the server's. The client encrypts its
  open request to it, so a client that still holds the real server's
  certificate is refused (`sealed to another certificate than the proxy's`) and
  nothing is forwarded. This is the OPC UA counterpart of trusting the run's CA
  for TLS, and there are three ways it reaches the client:
    * **the client asks the server**, which is what a client does when it is
      configured with no certificate: it opens a clear channel, calls
      `GetEndpoints` and reads `ServerCertificate` off the endpoint it picks.
      The proxy answers that with its own certificate, on every endpoint whose
      security policy it terminates — so this client needs nothing provisioned
      and no configuration change. An endpoint the proxy relays unseen keeps
      the real certificate, because there the two ends still secure the channel
      between themselves;
    * **a trust list**, for a client pointed at a certificate store. Under
      PiZeLi's `pizeli run --l7` (this package's `nazelo run`
      has no L7 option) the sandbox gets one in the layout OPC 10000-12 Annex
      F.1 recommends — the certificate in `trusted/certs` as DER — with its
      root in `NAZELO_OPCUA_TRUST_STORE`;
    * **the file itself**, in `NAZELO_OPCUA_SERVER_CERT` (DER) and
      `NAZELO_OPCUA_SERVER_CERT_PEM`, for a client that takes one certificate
      (asyncua: `set_security(..., server_certificate=...)`).

  There is no `SSL_CERT_FILE` in OPC UA — no variable a stack reads — which is
  why the run writes all three and names them. The private key stays with the
  proxy;
* **the server's**, per target, so the proxy can encrypt its own open request.
  Two ways to get there, and both end pinned:
    * the certificate itself, provisioned at the proxy
      (`opcua_server_certificates`);
    * the contract's `server_thumbprints`, and the proxy then reads the
      certificate off the server — a `GetEndpoints` on a clear channel, once
      per target — keeping it only if a pinned thumbprint matches. That is what
      a signed contract carries, so a permit names a thumbprint and nothing has to
      be copied anywhere.

  With neither, the connection is refused and nothing is relayed. Pinned means
  pinned for the whole connection: the server presents the certificate again
  when it answers, and another one ends the connection.

**The clear channel a client discovers on.** A contract that names its
`security_policies` without naming `None` still admits a clear channel, because
a client that holds no certificate has no other way to ask for one — but that
channel carries the discovery services alone (`get_endpoints`, `find_servers`,
`find_servers_on_network`). Any other service on it is refused and says so: the
contract named the policy its requests travel under. `allowed_methods` applies
on top, as everywhere, so a discovery service the contract does not name is
still refused.

What the two ends no longer prove to each other: a session is bound to the
certificates the two ends exchanged, and each one now exchanges the proxy's. The
proxy verifies each signature it receives and makes the one the far side
expects, so **the server authenticates the proxy, not the workload** — the
workload's own certificate is what `client_thumbprints` pins and what every
decision seals. A password travels encrypted to the proxy and is sealed again to
the server. An **x509 or issued user token cannot cross**: its signature is the
user's, over a certificate the proxy replaced, and it is refused by name.

**Operations, by name or by code.** For an industrial target, a contract's
`allowed_methods` lists the operations the workload may use. Each is a name or
its code, and both mean the same operation:

| Protocol | Names (examples) | Code form |
|---|---|---|
| Modbus/TCP | `read_coils`, `read_holding_registers`, `write_single_register`, `write_multiple_registers` | `fc:3` |
| S7comm | `read_var`, `write_var`, `plc_stop`, `userdata` | `fc:0x05` |
| UMAS (in Modbus function 90) | `umas:read_plc_info`, `umas:read_variables`, `umas:write_variables`, `umas:stop_plc` | `umas:0x41` |
| MQTT | `publish`, `subscribe`, `unsubscribe` | `type:8` |
| OPC UA | `read`, `write`, `call`, `browse`, `create_subscription` | `service:631` |
| EtherNet/IP | `enip:register_session`, `cip:read_tag`, `cip:get_attribute_single`, `cip:unconnected_send` | `cip:0x4c` |
| SLMP | `slmp:batch_read`, `slmp:batch_write`, `slmp:remote_stop` | `slmp:0x1401` |
| FINS | `fins:memory_area_read`, `fins:memory_area_write`, `fins:run`, `fins:stop` | `fins:0x0401` |
| ADS/AMS | `ads:read`, `ads:write`, `ads:write_control`, `ads:read_write` | `ads:0x0003` |

An empty list allows every operation. The operations that keep the protocol
running are implicit and never need naming: an S7 COTP connection and its
setup communication; an MQTT `connect`, `disconnect`, `pingreq` and the
acknowledgements; a UMAS `init_comm` and `keep_alive`; an OPC UA hello, the
secure channel's open and close, `get_endpoints`, and the session's create,
activate and close; an EtherNet/IP session's register, unregister and the
listing commands.

**UMAS.** Schneider's UMAS rides inside Modbus function 90, and a Modbus
contract lists its functions beside the Modbus ones. Allowing function 90
(`fc:90`, or its name `umas`) opens the UMAS session and allows no UMAS
function: each one is named, because function 90 alone carries stopping the
PLC and downloading a program to it. A contract that names neither function 90
nor a UMAS function opens no UMAS session. Taking a reservation
(`umas:take_plc_reservation`) is not implicit: it takes control of the PLC.

| UMAS function | Code | UMAS function | Code |
|---|---|---|---|
| `umas:init_comm` | `0x01` | `umas:browse_events` | `0x2A` |
| `umas:read_id` | `0x02` | `umas:initialize_upload` | `0x30` |
| `umas:read_project_info` | `0x03` | `umas:upload_block` | `0x31` |
| `umas:read_plc_info` | `0x04` | `umas:end_strategy_upload` | `0x32` |
| `umas:read_card_info` | `0x06` | `umas:initialize_download` | `0x33` |
| `umas:get_block_info` | `0x07` | `umas:download_block` | `0x34` |
| `umas:repeat` | `0x0A` | `umas:end_strategy_download` | `0x35` |
| `umas:take_plc_reservation` | `0x10` | `umas:backup_restore` | `0x36` |
| `umas:release_plc_reservation` | `0x11` | `umas:preload_blocks` | `0x37` |
| `umas:keep_alive` | `0x12` | `umas:read_eth_master_data` | `0x39` |
| `umas:read_memory_block` | `0x20` | `umas:start_plc` | `0x40` |
| `umas:write_memory_block` | `0x21` | `umas:stop_plc` | `0x41` |
| `umas:read_variables` | `0x22` | `umas:monitor_plc` | `0x50` |
| `umas:write_variables` | `0x23` | `umas:check_plc` | `0x58` |
| `umas:read_coils_registers` | `0x24` | `umas:set_breakpoint` | `0x60` |
| `umas:write_coils_registers` | `0x25` | `umas:private_message` | `0x6D` |
| `umas:read_data_dictionary` | `0x26` | `umas:enhanced_reservation` | `0x6E` |
| `umas:data_dictionary_preload` | `0x27` | `umas:read_io_object` | `0x70` |
| `umas:read_physical_address` | `0x28` | `umas:write_io_object` | `0x71` |
| `umas:write_physical_address` | `0x29` | `umas:get_status_module` | `0x73` |

A code with no name here is allowed by its code form only, and sealed as
`umas:0x..`. Names are matched without regard to case. Each decision seals
the operation's name in `operation`, beside the code in `method`. The full
tables are in `nazelo.ot_operations`; a contract naming an operation its
protocol does not have is refused before the run starts (`unknown_operation`).

**OPC UA.** A service is named by the id of its request's binary encoding,
the NodeId a request's body opens with (OPC 10000-6). Two servers on the
same port cannot be told apart, as for Modbus: the proxy learns the
destination from the port dialled.

| OPC UA service | Id | OPC UA service | Id |
|---|---|---|---|
| `find_servers` | `422` | `read` | `631` |
| `get_endpoints` | `428` | `history_read` | `664` |
| `register_server` | `437` | `write` | `673` |
| `open_secure_channel` | `446` | `history_update` | `700` |
| `close_secure_channel` | `452` | `call` | `712` |
| `create_session` | `461` | `create_monitored_items` | `751` |
| `activate_session` | `467` | `modify_monitored_items` | `763` |
| `close_session` | `473` | `set_monitoring_mode` | `769` |
| `cancel` | `479` | `set_triggering` | `775` |
| `add_nodes` | `488` | `delete_monitored_items` | `781` |
| `add_references` | `494` | `create_subscription` | `787` |
| `delete_nodes` | `500` | `modify_subscription` | `793` |
| `delete_references` | `506` | `set_publishing_mode` | `799` |
| `browse` | `527` | `publish` | `826` |
| `browse_next` | `533` | `republish` | `832` |
| `translate_browse_paths_to_node_ids` | `554` | `transfer_subscriptions` | `841` |
| `register_nodes` | `560` | `delete_subscriptions` | `847` |
| `unregister_nodes` | `566` | `find_servers_on_network` | `12208` |
| `query_first` | `615` | `register_server2` | `12211` |
| `query_next` | `621` |  | |

**EtherNet/IP + CIP.** The encapsulation command names the envelope; a CIP
service named `cip:<name>` is what a `SendRRData`/`SendUnitData` carries. A CIP
service code means different things on different object classes, so the proxy
reads it with the target class: the class-specific and tag names below are
resolved before the generic services, and an unnamed code is `cip:0x<code>`.

| EtherNet/IP command | Code | EtherNet/IP command | Code |
|---|---|---|---|
| `enip:nop` | `0x0000` | `enip:unregister_session` | `0x0066` |
| `enip:list_services` | `0x0004` | `enip:send_rr_data` | `0x006f` |
| `enip:list_identity` | `0x0063` | `enip:send_unit_data` | `0x0070` |
| `enip:list_interfaces` | `0x0064` | `enip:indicate_status` | `0x0072` |
| `enip:register_session` | `0x0065` | `enip:cancel` | `0x0073` |

| CIP service | Code | CIP service | Code |
|---|---|---|---|
| `cip:get_attributes_all` | `0x01` | `cip:multiple_service_packet` | `0x0a` |
| `cip:set_attributes_all` | `0x02` | `cip:apply_attributes` | `0x0d` |
| `cip:get_attribute_list` | `0x03` | `cip:get_attribute_single` | `0x0e` |
| `cip:set_attribute_list` | `0x04` | `cip:set_attribute_single` | `0x10` |
| `cip:reset` | `0x05` | `cip:find_next_object_instance` | `0x11` |
| `cip:start` | `0x06` | `cip:restore` | `0x15` |
| `cip:stop` | `0x07` | `cip:save` | `0x16` |
| `cip:create` | `0x08` | `cip:get_member` | `0x18` |
| `cip:delete` | `0x09` | `cip:set_member` | `0x19` |

| CIP service (class-specific) | Resolved on |
|---|---|
| `cip:forward_close` | class `0x06`, service `0x4e` |
| `cip:unconnected_send` | class `0x06`, service `0x52` |
| `cip:forward_open` | class `0x06`, service `0x54` |
| `cip:forward_open_ex` | class `0x06`, service `0x5b` |

| CIP tag service | Resolved on |
|---|---|
| `cip:read_tag` | service `0x4c` (symbolic path) |
| `cip:write_tag` | service `0x4d` (symbolic path) |
| `cip:read_modify_write_tag` | service `0x4e` (symbolic path) |
| `cip:read_tag_fragmented` | service `0x52` (symbolic path) |
| `cip:write_tag_fragmented` | service `0x53` (symbolic path) |

**SLMP (Mitsubishi MELSEC).** Binary 3E and 4E requests only; the ASCII form is
refused. The command names the operation (the subcommand — bit or word, address
width — is sealed in `method` but does not change it). A code with no name is
`slmp:0x<code>`. SLMP has no registered port; `slmp://host` defaults to 5007,
the common MELSEC value, and a target may name another.

| SLMP command | Code | SLMP command | Code |
|---|---|---|---|
| `slmp:read_cpu_model` | `0x0101` | `slmp:remote_pause` | `0x1003` |
| `slmp:batch_read` | `0x0401` | `slmp:remote_latch_clear` | `0x1005` |
| `slmp:random_read` | `0x0403` | `slmp:remote_reset` | `0x1006` |
| `slmp:loopback_test` | `0x0619` | `slmp:batch_write` | `0x1401` |
| `slmp:remote_run` | `0x1001` | `slmp:random_write` | `0x1402` |
| `slmp:remote_stop` | `0x1002` |  | |

**FINS (Omron).** Carried over FINS/TCP (the `FINS` magic, a big-endian length,
a FINS/TCP command; the node-address handshake is implicit). A frame send is
decided on the FINS command — the MRC high byte and the SRC low byte — at offset
10 of the FINS frame. An unnamed command is `fins:0x<mrc><src>`. `fins://host`
defaults to 9600.

| FINS command | MRC/SRC | FINS command | MRC/SRC |
|---|---|---|---|
| `fins:memory_area_read` | `0x0101` | `fins:run` | `0x0401` |
| `fins:memory_area_write` | `0x0102` | `fins:stop` | `0x0402` |
| `fins:memory_area_fill` | `0x0103` | `fins:cpu_unit_data_read` | `0x0501` |
| `fins:multiple_memory_area_read` | `0x0104` | `fins:cpu_unit_status_read` | `0x0601` |
| `fins:memory_area_transfer` | `0x0105` | `fins:clock_read` | `0x0701` |
| `fins:parameter_area_read` | `0x0201` | `fins:clock_write` | `0x0702` |
| `fins:parameter_area_write` | `0x0202` | `fins:error_clear` | `0x2102` |
| `fins:program_area_read` | `0x0306` | `fins:force_set_reset` | `0x2301` |
| `fins:program_area_write` | `0x0307` | `fins:force_set_reset_cancel` | `0x2302` |

**ADS/AMS (Beckhoff).** Carried over AMS/TCP (a 6-byte header: 2 reserved, a
4-byte length). The ADS command id — 2 bytes at offset 16 of the AMS header — is
the operation. A non-zero reserved field is an AMS router command (opening or
closing a port), refused. An unnamed id is `ads:0x<id>`. `ads://host` defaults
to 48898.

A `Read`, `Write` or `ReadWrite` also carries an index group (the first four
bytes of the ADS data). Two of them are variable ADDRESSING, not data access,
and are named and implicit: a `ReadWrite` to `SYM_HNDBYNAME` (`0xf003`)
resolving a name to a handle (`ads:get_handle`), and a `Write` to
`SYM_RELEASEHND` (`0xf006`) freeing it (`ads:release_handle`). A client reads or
writes a variable by name by wrapping the access in these two, so treating them
as plumbing lets a read-only contract (`ads:read`, no `ads:write`) permit a
read-by-name — whose handle release is a `Write` — while still blocking a data
write.

| ADS command | Id | ADS command | Id |
|---|---|---|---|
| `ads:read_device_info` | `0x0001` | `ads:add_device_notification` | `0x0006` |
| `ads:read` | `0x0002` | `ads:delete_device_notification` | `0x0007` |
| `ads:write` | `0x0003` | `ads:device_notification` | `0x0008` |
| `ads:read_state` | `0x0004` | `ads:read_write` | `0x0009` |
| `ads:write_control` | `0x0005` |  | |

The per-host policies come from the governance layer (the signed permit, via
PiZeLi / `nazelo-critical`); the core ships the proxy and the parsers, not
the policies. An unlisted host gets a deny-all policy.

**Which data classes it can detect.** A contract's `blocked_data_classes` names
classes from a catalog the proxy actually inspects the body for — it is a closed
set, not free text:

| Class | Detects |
|---|---|
| `pci` | Card and bank fields — PAN, CVV, expiry, IBAN, BIC, routing and account numbers |
| `phi` | Health data — diagnosis, ICD codes, MRN, patient id, prescription, lab result |
| `secret` | Credentials — password, API key, token, private key, session id |
| `pii` | Personal data — email, phone, address, date of birth, national id, name, geolocation |
| `public` | Everything else — the class a field gets when nothing above matches |

Detection runs two ways, both deterministic: on the field NAME (a substring
match) and on the VALUE (a regex), so a card number in a field called `note` is
still caught. Matching is case-insensitive, so `PCI` and `pci` name the same
class. A body the proxy cannot read fails closed.

Installing `nazelo-critical` adds a `critical` class (control and safety values
over a physical process). A deployment adds its own by setting
`NAZELO_DATA_CLASSES` to a JSON `{class: [patterns]}` map, or by calling
`nazelo.data_classes.register_data_class(...)`.
`nazelo.data_classes.known_classes()` returns whatever is active — catalog,
extension and registrations together — and is the list to check a contract
against.

A class outside that set would be a rule that can never fire, so the governance
layer refuses the run rather than starting it — naming the class and the file
that declares it.

### Available rules

| Rule | What it does |
|------|-------------|
| `NetworkRule.allow_domain("github.com")` | Allow HTTP/HTTPS (ports 80, 443) to github.com |
| `NetworkRule.allow_domain("db.corp.com", ports=[5432])` | Allow PostgreSQL to db.corp.com |
| `NetworkRule.allow_cidr("10.0.0.0/8")` | Allow all TCP/UDP traffic to private range |
| `NetworkRule.allow_cidr("2001:db8::/32")` | Allow all TCP/UDP traffic to IPv6 prefix |
| `NetworkRule.allow_port(443)` | Allow HTTPS to any destination |
| `NetworkRule.allow_port(47808, transport="udp")` | Allow BACnet/IP UDP only |
| `NetworkRule.allow_cidr("10.0.0.0/8", transport="tcp")` | Allow TCP only to private range |
| `NetworkRule.deny_all()` | Explicit deny-all (already the default — for documentation clarity) |

All rule constructors accept an optional `transport` parameter: `"tcp"`, `"udp"`, or `"any"` (default). The eBPF classifier enforces transport-specific rules — a UDP-only port drops TCP traffic on that port and vice versa.

### Network presets

| Preset | Rules |
|--------|-------|
| `no-egress` | deny all |
| `ci-pipeline` | github.com, gitlab.com, pypi.org, files.pythonhosted.org, registry.npmjs.org, crates.io |
| `internal-only` | 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 — minus naZelo's anchor pool and the host's own addresses (below) |

**No range reaches the host or naZelo's pool.** When the filter is built, every
allowed range — a CIDR wider than one address, and a port-only rule, which is
every address — has naZelo's anchor pool (`10.83.0.0/16`, where every sandbox's
link lives, the host end of its own included) and each of the host's own
addresses carved out of it. The sandbox's default route leads to the host, so a
host address inside `192.168.0.0/16` was the host's own services. A single
address named on purpose (a `/32` or `/128`, a domain's resolved address, the
L7 proxy's own) is kept. A host whose addresses cannot be listed refuses the
attach.

Protocol-specific presets (Modbus, MQTT, S7, FHIR, AFDX, OPC UA, FIX, Open Banking, `nuclear_diode`, ICAO 9303, ...) ship in the `nazelo-critical` package.

## Service doors — a host service without network

Tests often need one thing on the host, such as their database, and no network
besides. A service door gives them exactly that, with no egress, no eBPF and no
root.

- The profile grants each port with a `service:<port>` capability, e.g.
  `service:5432`.
- The request asks for it: `ExecutionRequest(..., services=(5432,))`.
- Inside the sandbox, the workload connects to `127.0.0.1:5432` as it would
  anywhere. A relay there passes each connection through a Unix socket to the
  host's `127.0.0.1:5432`.
- Nothing else on the host network is reachable: the sandbox still has no
  interface but its own loopback.
- The doors last as long as the run. Closing them stops the listeners and ends
  every connection already relayed, both sides, so nothing opened during the
  run carries traffic to the host service after it.

```python
profile = SandboxProfile(
    trust_level=TrustLevel.ISOLATED,
    capabilities=frozenset({"exec", "fs:read:workspace", "service:5432"}),
    ttl_seconds=600, owner="ci",
)
backend = GVisorExecutionBackend(workspace_path=ws, profile=profile)
backend.execute(ExecutionRequest(command=["pytest", "-q"], services=(5432,)))
```

| Trust level | Service doors |
|---|---|
| TL1, TL2 (bwrap) | Yes |
| TL3 (gVisor) | Yes (`runsc --host-uds=open`, only when a door is open) |
| TL4 (Firecracker) | Yes, over vsock: the guest agent listens on `127.0.0.1:<port>` and dials the host, which serves `<vsock uds>_<port>`. Needs a rootfs built with this version's agent; an older one is named in `stderr`. |

A port asked for and not granted refuses the run (`ServiceDoorRefused`) rather
than leaving the workload to fail on a connection. So does a profile with
`process.allow_spawn=false`: the relay is one process inside the sandbox.
Each backend class declares what it supports in `capabilities`
(`isolated`, `exposes_services`), so an orchestrator can check before relying
on a door. At TL1–TL3 the relay runs on the sandbox's `python3`, from the host's `/usr`
they mount; at TL4 the guest agent is the relay.

## CLI reference

### `nazelo demo`

A real, fixed first-run workload for a non-root Linux/WSL2 host (including a
Linux VM on other platforms), available in naZelo 0.1.2 and later.

```bash
nazelo demo
nazelo demo --backend bubblewrap
```

The default is TL3/gVisor. The second explicitly selects TL1/bubblewrap, not
an alternative TL3 implementation. The demo runs only a fixed echo command in
an empty temporary workspace; it grants no network access, uses a fresh
capability signing key in a child process with a restricted environment, and
does not seal evidence. It takes no workload arguments, refuses root and does
not fall back, install backends, change host security policy or test egress
filter enforcement. See [getting started](GETTING-STARTED.md#first-try-a-fixed-workload)
for backend setup. The exit code reflects the actual run; a non-zero result
does not claim completion.

### `nazelo run`

Execute a command inside a sandbox.

```bash
nazelo run [OPTIONS] COMMAND...
```

| Option | Default | Description |
|--------|---------|-------------|
| `--argv` | off | Pass `COMMAND` and its arguments as separate words, without splitting them. Required on native Windows; see [Native execution](NATIVE-EXECUTION.md) |
| `-t, --trust-level` | `1` | Trust level (1-4) |
| `-p, --preset` | — | Use a preset: `dev`, `ci`, `untrusted` |
| `-c, --capability` | — | Add capability (repeatable): `exec`, `fs:read:/path`, `egress`, etc. |
| `-a, --allow` | — | Add network rule (repeatable): domain, CIDR, `port:N`, `preset:NAME` |
| `-w, --workspace` | cwd; with `--preset untrusted`, an empty temporary directory | Workspace directory to mount. `untrusted` never gets the current directory by default — from `$HOME` that was `~/.ssh` and `~/.aws` — but its own empty directory, removed after the run |
| `--evidence-log` | — (`NAZELO_EVIDENCE_LOG`) | Seal the run into this Litatoli chain; see [Sealing from the command line](#sealing-from-the-command-line) |
| `--timeout` | `30` | Timeout in seconds |
| `--memory-max` | — | Hard memory ceiling, e.g. `512M`, `4G`, or a byte count. The workload is killed on exceeding it. Trust levels 2 and 3, and Windows native level 1; refused elsewhere |
| `--cpu` | — | CPU ceiling in cores, e.g. `1`, `2.5`. Trust levels 2 and 3, and Windows native level 1; refused elsewhere |
| `--json` | off | Output as JSON |
| `--run-id` | generated | Correlation id stamped into every evidence event, so a run is traceable across naZelo, PimaTika and Litatoli by one key. Printed to stderr when omitted |
| `--no-default-binds` | off | Mount none of the host's programs and libraries: the sandbox reads only what `-c fs:read:` grants (below, "Only what is granted"). Trust levels 1 to 3; refused at 4 |
| `--allow-nested-userns` | off | Let the workload create user namespaces of its own (the capability `proc:nested-userns`, signed into the token and recorded with the run); blocked otherwise. See [Nested user namespaces](#nested-user-namespaces). Trust levels 1 and 2; refused at 3 and 4 |

`nazelo run` streams the sandboxed command's stdout to stdout and its stderr to
stderr, then exits with the same exit code as the sandboxed process. With
`--json` it prints a structured result:

```json
{
  "run_id": "…",
  "exit_code": 0,
  "stdout": "42\n",
  "stderr": "",
  "backend": "sandbox_tl1",
  "verified": true,
  "verification_status": "passed",
  "truncated": false,
  "runtime_config": null,
  "reason": null,
  "evidence": {"sealed": false, "log": null, "failures": []}
}
```

These are the only fields `nazelo run --json` emits. `verification_status` is
the four-case status `verified` collapses (see [`ExecutionResult`](#executionresult));
`truncated` says whether a stream hit the output cap; `runtime_config` is what
the backend actually ran when it can say (`{"limits": …}` under a ceiling),
`null` otherwise. `run_id` is the
correlation key stamped into every evidence event; `evidence` says whether the
run was sealed into a chain (`--evidence-log`), which one, and which events did
not seal. Without `--json`, the `run_id` and a line saying where the evidence
went (`evidence: not sealed (no --evidence-log / NAZELO_EVIDENCE_LOG)` without a
chain) follow the command's output on stderr.

Exit status: the command's own; `1` when `nazelo run` refused before anything
ran (a usage error is `2`), or when the command exited 0 and the run is still
not a success (an event did not seal, the output was truncated, or the
verification failed or errored); `255` when the run has no exit status of its own (`exit_code -1`, with
the `reason` below).

#### Why a run has no exit status of its own

`exit_code -1` means "not the command's answer" and says nothing more, so
`reason` says which refusal it was. It is `null` on every run that reached its
own exit status — including a run the ceiling killed, which exits `137` and is
the command's answer, not a refusal.

Branch on `reason`, never on the wording of `stderr`: these codes are **never
reworded once published**, and the sentence beside them may be reworded at any
time.

| `reason` | What happened |
|---|---|
| `timeout` | The command ran and was killed at the timeout. |
| `spawn_failed` | The command could not be started, or died in a way the process runtime reported as an error of its own rather than an exit status. At TL1 and TL2 this includes a bubblewrap that died setting the sandbox up: `stderr` gives its words, and nothing it left behind is still running. |
| `run_errored` | The run ended on an error of the platform's own that the backend does not classify further. The sentence in `stderr` is all there is; treat it as a fault to report, not a condition to retry. |
| `command_not_tokenizable` | The command could not be split into arguments. Nothing ran. |
| `resource_limits_unavailable` | Limits were asked for and none could be installed here. Nothing ran — a run that quietly had no ceiling is not an outcome this offers. |
| `teardown_degraded` | The command's own output is in the result, but the sandbox was not fully torn down, so the run is not a success. See `nazelo recover`. |
| `evidence_unsealed` | The evidence recorder could not seal `sandbox.create` (a fail-closed Litatoli recorder without its binary or key, a recorder that raised). Nothing ran: a run that is not in the chain could never be shown to have happened. `stderr` carries the recorder's error. A later event that cannot be sealed does not refuse the run (the command has run by then); it is listed in `result.evidence_failures`, and the result is `verification_status: ERROR`, never `PASSED`. |
| `isolation_unavailable` | The isolation runtime could not start a sandbox on this host — at TL3, gVisor without the user namespace `runsc --rootless` needs, refused by AppArmor or by a container's policy. Nothing ran; `stderr` gives runsc's words, the cause and the fix. See [gVisor where AppArmor restricts user namespaces](#gvisor-where-apparmor-restricts-user-namespaces). |

`tests/test_run_reason_codes_are_published.py` fails the build when a code the
source can raise is missing from this table, and when this table lists one the
source cannot raise.

#### External-function job codes

`nazelo.external_job` (contract v1) runs one compile, link or simulation of
caller-supplied code, such as a Modelica external function. The caller names a
lane, a fixed `argv` (never given to a shell; `{in:NAME}` and `{out}` are the
only substitutions, and `argv[0]` is absolute or `{in:NAME}`), inputs pinned by
SHA-256, one fresh output directory, and quotas. Inputs are copied into a
staging directory naZelo owns, re-hashed there and made read-only; the
workload reads only those copies and has no network. Provenance — input
digests, resolved `argv`, a SHA-256 manifest of the output — is collected by
the supervisor after the run.

On Linux the job runs under `nazelo._job_runner`, a fixed supervisor inside
the TL2 sandbox (run as `/usr/bin/python3 -I -S` from a read-only staged copy;
the job's `argv` is passed to `execv` unchanged). The sandbox has a writable
tmpfs of `disk_bytes` (default 1 GiB) at `/nazelo-scratch`
(`fs:scratch:<bytes>`, a TL2 grant every other backend refuses); `{out}` is
`/nazelo-scratch/out` and `TMPDIR` is `/nazelo-scratch/tmp`. Landlock confines
the job and everything it starts to writing beneath `/nazelo-scratch` (and
`/dev`), so every byte it writes counts against the ceiling, and the output
directory on the host is out of its reach. When the job exits, the runner
SIGKILLs whatever it left running, copies `{out}` to the output directory
without following links, and writes a report there that the job cannot forge
(`outcome.runner_report`). The runner is non-dumpable, so the job cannot
ptrace it. Scratch pages are charged to the memory cgroup: `memory_bytes`
must cover the job's memory and what it writes. The job sees `JOB_ENV` —
`PATH=/usr/bin:/bin`, `HOME` and `TMPDIR` `/nazelo-scratch/tmp`,
`LANG`/`LC_ALL`/`LC_CTYPE` `C`, `TERM=dumb`, `SHELL=/bin/false` (and `PWD`) —
plus what the job declares in `ExternalJob.env`, and nothing else: no
variable comes from the host's environment. Programs that write to a fixed
path outside the scratch (`/tmp/x`) are refused (`EACCES`).

`isolation="tl3"` runs the same job under gVisor: the job meets a user-space
kernel rather than the host's. gVisor offers no Landlock, so the runner
separates privileges instead. It is root inside the sandbox and keeps only
`CAP_SETUID`, `CAP_SETGID`, `CAP_KILL` and `CAP_DAC_OVERRIDE`, which gVisor
grants in its own user namespace, not on the host. It starts the job as
`nobody` (65534) with no capability at all; `/tmp` and `/dev` are mounted
0755 and the output directory belongs to the host, so the scratch (1777) is
the only place the job can write. `outcome.runner_report["confinement"]` says
which (`landlock` or `privsep`). A TL3 job always runs under a cgroup (TL2's
defaults, one core and 512 MB, when none is asked), and `max_processes` is
refused there: the cgroup counts the gVisor sentry's threads, not the job's
processes. gVisor's sentry lives under the same memory ceiling, so give a TL3
job more memory than its TL2 twin.

On a Windows host the `linux` lane runs the job in a dedicated WSL2 distro —
a Linux kernel in a Hyper-V utility VM — named by `NAZELO_WSL_DISTRO`
(`nazelo-guest` by default; `nazelo.wsl_guest`). Nothing is shared between
Windows and the guest but the stdin and stdout of the one process started in
it (`wsl.exe -u root --exec /opt/nazelo/bin/python -m
nazelo.external_job_guest`): the host sends a tar of the job and its staged
inputs, the guest answers with a tar of the outcome and the output. The guest
detaches every file system the host shares into the VM — drives, the GPU
driver store, WSLg — and unregisters Windows interop, refuses with
`lane_unavailable` if anything remains, gives itself a delegated cgroup, drops
to an unprivileged user and runs the job under the Linux lane (TL2, or TL3
where runsc is installed in the guest), so every quota and code above holds
unchanged. The host writes nothing to the output directory until each file
matches the SHA-256 the guest reported, holds only regular files and
directories, and stays within the disk ceiling; tar names are read as POSIX
paths and a rooted name, a backslash or a drive is refused. A refusal in the
guest arrives as the same `JobRefused` code. `outcome.backend` is
`wsl2:sandbox_tl2` (or `wsl2:sandbox_tl3`), and
`outcome.runtime_config["wsl_guest"]` carries the guest's own check.

The guest is built once, from an Ubuntu WSL root file system and a naZelo
wheel (network is used then, never by a job):

```powershell
python -m nazelo.wsl_guest provision --rootfs ubuntu-noble-wsl-amd64-wsl.rootfs.tar.gz `
    --wheel dist\nazelo-0.1.0-py3-none-any.whl --install-dir C:\wsl\nazelo-guest
python -m nazelo.wsl_guest check
```

It installs gcc, gfortran, bubblewrap and naZelo in a venv at `/opt/nazelo`,
creates the job user `nazelo`, and writes an `/etc/wsl.conf` with automount
and interop off. Starting the VM is not the job's time: the host allows
`wall_seconds` plus 120 s before it kills `wsl.exe`.

On a Mac the `linux` lane boots a fresh Linux VM per job under
Virtualization.framework (`nazelo.vz_guest`), from a read-only guest image in
`NAZELO_VZ_DIR` (`~/Library/Application Support/nazelo/vz` by default):
`kernel`, `initrd.gz` and `rootfs.img`. The VM gets two vCPUs and 1 GiB plus
the job's `memory_bytes` plus its scratch (`disk_bytes`, which lives in RAM),
one read-only disk, and no network, shared directory or socket device. A
single virtio-console port named `nazelo` carries the same request and answer
tars as the WSL2 guest, each framed by an 8-byte big-endian length; the
guest's console goes to the runner's stderr, and the guest powers itself off
once the host has acknowledged the whole answer with one byte (a write to the
port returns before the host has the bytes, so powering off at once lost the
end of a large answer). Inside, `external_job_guest` runs the job under TL2, so the
quotas, the codes and the host's checks of the answer are those above.
`outcome.backend` is `vz:sandbox_tl2`. The image is built for one
architecture, named in its `ARCH` file: `amd64` for an Intel Mac, `arm64` for
Apple silicon (there VZ boots only an uncompressed ARM64 `Image`, which the
build extracts from Ubuntu's compressed or EFI-zboot kernel and checks). A Mac
of the other architecture refuses the image (`lane_unavailable`); an image
without `ARCH` is amd64.

The image is built on Linux, as root (network is used then, never by a job) —
an arm64 image on an x86_64 machine through qemu-user-static and binfmt — and
installed and run on the Mac with Xcode's command-line tools:

```bash
sudo scripts/vz-guest/build.sh out/ dist/nazelo-0.1.0-py3-none-any.whl arm64   # Linux
python -m nazelo.vz_guest install out/        # checks SHA256SUMS, ARCH included
python -m nazelo.vz_guest build-runner        # swiftc + ad-hoc codesign, virtualization entitlement
python -m nazelo.vz_guest check               # the image matches this Mac, everything is there
python -m nazelo.vz_guest validate            # VZ validates the VM configuration; starts nothing
```

`validate` exits 78 where the hardware offers no virtualization (a VM without
nested virtualization, such as a hosted CI runner): VZ then refuses to validate
any configuration, which says nothing about this one.

Where Virtualization.framework cannot start a guest (a Linux workstation, CI
without nested virtualization), `scripts/vz-guest/qemu_exchange.py` boots the
same image under QEMU with the same devices and the same port protocol: it
takes the runner's arguments, preceded by the image's architecture.

Elsewhere (`host-native` on Windows and macOS) the job writes the output
directory itself. Neither backend can stop a write at a ceiling, so
`disk_bytes` is refused there (`quota_unenforceable`) rather than checked
after the run. Its environment is `native_job_env()` — every name of the
execution floor given a value (`PATH` the system's, `HOME` and `TMPDIR` the
output directory, `LANG`/`LC_ALL`/`LC_CTYPE` `C`, `TERM=dumb`) — plus what the
job declares; on Windows the AppContainer launcher also sets `SystemRoot`,
`WINDIR`, `LOCALAPPDATA`, `TEMP` and `TMP` (the container's own).

The environment is explicit on every lane. `ExternalJob.env` is a list of
`(name, value)` pairs (a mapping is accepted), added to the lane's base and
overriding it; every name is allowed through the backend's environment
governance (`env:allow:<name>`, beside `proc:governed`), and every name the
backend keeps (its execution floor) is given a value of the job's own, so no
value is ever read from the host's environment. A name must match
`[A-Za-z_][A-Za-z0-9_]*`, must not start with `NAZELO_`, must appear once, and
its value must hold no NUL; at most 64 names. Anything else is refused
(`env_invalid`). The same list reaches the WSL2 and VZ guests.

```python
from nazelo.external_job import ExternalJob, JobQuotas, PinnedInput, digest, run

outcome = run(ExternalJob(
    lane="linux",                      # or "host-native" for a .dll/.dylib
    argv=("/usr/bin/gcc", "-O2", "-fPIC", "-c", "{in:src}", "-o", "{out}/f.o"),
    inputs=(PinnedInput("src", Path("f.c"), digest(Path("f.c"))),),
    output_dir=Path("build/f"),
    quotas=JobQuotas(wall_seconds=60, cpu_millicores=1000, memory_bytes=512 << 20,
                     max_file_bytes=64 << 20, disk_bytes=256 << 20),
    phase="compile",
    env=(("OMP_NUM_THREADS", "1"),),   # the only variables besides the lane's base
))
outcome.valid, outcome.status.value, outcome.outputs, outcome.enforcement
```

A directory input is pinned by `tree_digest`: SHA-256 over `relpath NUL
sha256 LF` for every regular file, sorted. A symlink or special file anywhere
in an input is refused.

| Lane on host | Backend | Quotas it can take |
|---|---|---|
| `linux` / `host-native` on Linux | TL2 + runner (needs Landlock and `/usr/bin/python3`) | `wall_seconds`, `cpu_millicores`, `memory_bytes` (cgroup v2), `max_file_bytes` (`RLIMIT_FSIZE`), `max_processes` ≥ `NAZELO_CGROUP_PIDS_MAX`, `disk_bytes` (scratch tmpfs size) |
| same, `isolation="tl3"` | TL3 (gVisor) + runner (needs `runsc` and `/usr/bin/python3`) | `wall_seconds`, `cpu_millicores`, `memory_bytes`, `max_file_bytes`, `disk_bytes`; not `max_processes` |
| `host-native` on Windows | TL1 AppContainer + Job Object | `wall_seconds`, `cpu_millicores`, `memory_bytes`, `max_processes` = 1; not `disk_bytes` nor `max_file_bytes` |
| `host-native` on macOS | TL1 Seatbelt | `wall_seconds`, `max_processes` = 1; not `cpu_millicores`, `memory_bytes`, `disk_bytes` nor `max_file_bytes` |
| `linux` on Windows | WSL2 guest (Hyper-V VM) running the Linux lane | as on Linux, with `isolation` `tl2` or `tl3` |
| `linux` on a Mac (Intel or Apple silicon, with the image of its architecture) | Virtualization.framework guest running the Linux lane (TL2) | as on Linux (`isolation="tl3"` is refused: the image carries no runsc) |

`outcome.enforcement` says, for each quota asked, `enforced`: every quota a
lane accepts stops the run at its ceiling, and any other quota is refused.
A quota left unset is not "unlimited": the backend's own default holds (TL2:
one core, 512 MB, `NAZELO_CGROUP_PIDS_MAX` processes), and the ceilings the
kernel kept are in `outcome.runtime_config["limits"]`. TL2 also reads how
often they acted before it removes the cgroup:
`runtime_config["limit_events"]` = `{"oom_kill", "pids_max"}` (from
`memory.events` and `pids.events`), which is how an OOM-killed subprocess
(a compiler's `as`) is told from a plain failure.

Refused before anything runs (`JobRefused.code`):

| `code` | Meaning |
|---|---|
| `lane_unavailable` | The lane cannot run on this host, its backend's probe fails here, (Linux) Landlock or `/usr/bin/python3` is missing, (Windows) there is no WSL2 guest or it is not isolated from Windows, or (macOS) the guest image or `nazelo-vz-runner` is missing or the image is of the other architecture. |
| `argv_invalid` | `argv` is not a non-empty list of strings, holds a NUL, names an undeclared input, or `argv[0]` is relative. |
| `input_invalid` | An input is missing, a symlink or special file, declared twice, or its name or digest is malformed. |
| `input_digest_mismatch` | The staged copy of an input does not match its declared SHA-256. |
| `output_dir_not_empty` | The output directory exists and is not an empty directory. |
| `quota_invalid` | A quota is not a positive integer within range, or `wall_seconds` is missing. |
| `quota_unenforceable` | A quota was asked that this lane cannot enforce while the job runs (`disk_bytes` on a `host-native` lane, among others). |
| `env_invalid` | `env` declares a malformed name or value, a `NAZELO_` name, a name twice, or more than 64 names. |

Outcome of a job that started (`outcome.status`; only `ok` is `valid`):

| `code` | Meaning |
|---|---|
| `ok` | Exit 0, ceilings not reached, only regular files and directories in the output. |
| `workload_failed` | Non-zero exit; `exit_code` is the workload's own. |
| `wall_time_exceeded` | Killed at `wall_seconds`. Nothing is copied out. |
| `memory_exceeded` | The memory ceiling's OOM killer acted on a process of the job, the workload or one of its subprocesses (`limit_events.oom_kill`). |
| `process_limit_exceeded` | The process ceiling refused a fork (`limit_events.pids_max`) and the job did not succeed. |
| `workload_killed` | Killed by a signal (`signal`) that no ceiling accounts for. |
| `file_size_exceeded` | A write passed `max_file_bytes` (SIGXFSZ). |
| `disk_quota_exceeded` | The job came within 64 KiB of the scratch ceiling (`disk_bytes`, the linux lane on every host), where its writes fail with `ENOSPC`; the result is invalid even on exit 0, since a writer may have ignored the error. |
| `output_capture_exceeded` | stdout or stderr passed `max_output_bytes` and the run was killed. |
| `output_invalid` | The output holds a symlink or special file; nothing in it is trusted. |
| `sandbox_error` | The sandbox refused or degraded (`run_refusal` carries its code from the table above), or the runner could not confine the job, kill what it left running, or report. |

### `nazelo backends`

List available backends and their status.

```bash
nazelo backends [--json]
```

Example output (the exact columns emitted):

```
TL   Label        Backend                      Tool           Status
----------------------------------------------------------------------
1    LOCAL        sandbox_tl1                  bwrap          OK
2    CONTAINED    sandbox_tl2                  unshare        OK
3    ISOLATED     sandbox_tl3                  runsc          --
     gVisor (TL3) cannot start here: …
4    HARDENED     sandbox_tl4                  firecracker    --
     TL4 (Firecracker) cannot run here; missing: firecracker; /dev/kvm; …
```

`OK` means the backend's probe succeeded; `--` means it did not, and the line below says why and what fixes it (`--json` puts the same sentence in each row's `reason`); for TL4, the prerequisites it lacks. TL1's and TL2's probe runs bwrap as a run does — its own user namespace, PID namespace and `/proc`, nested user namespaces blocked — after reading whether the host forbids user namespaces at all (see [When the host forbids user namespaces](#when-the-host-forbids-user-namespaces)). TL2's probe creates, joins and removes a limited cgroup; TL3's starts a trial gVisor sandbox — `which runsc` alone cannot see AppArmor refusing it (see [gVisor where AppArmor restricts user namespaces](#gvisor-where-apparmor-restricts-user-namespaces)).

### `nazelo apparmor-profile`

Print the AppArmor profile TL3 needs where AppArmor restricts unprivileged user namespaces, naming this host's `runsc` (links resolved), or the one given with `--runsc PATH`:

```bash
nazelo apparmor-profile | sudo tee /etc/apparmor.d/runsc >/dev/null
sudo apparmor_parser -r /etc/apparmor.d/runsc
```

### `nazelo token issue`

Issue a signed capability token.

```bash
nazelo token issue [-t LEVEL] [--owner OWNER] [--ttl SECS] [-c CAPABILITY...]
```

The defaults are trust level 1, owner `cli-user` and a TTL of 300 seconds.

### `nazelo token verify`

Verify a token's signature and TTL.

```bash
nazelo token verify SIGNATURE -t LEVEL --owner OWNER --sandbox-id ID --ttl SECS -c CAPABILITY... [--extra-bind-path PATH...] --issued-at ISO
```

If the token was issued with `extra_bind_paths` (caller-supplied read-only
host mounts), pass each one with `--extra-bind-path` (order-independent):
those paths are part of the signed payload, so omitting or mutating them
fails verification.

The `--sandbox-id` is signed too. Until 0.1.0 it was not, and a token verified
with any id at all. A token signed by an earlier build is refused (the log says
to re-issue it); tokens live minutes, so re-issuing is the whole migration.

### Action tokens

`ActionClassGate` (agent actions) and the L7 `ActionGate` (per-request egress)
sign each token with an `exp` (60 s by default, `ttl_seconds`) and the gate's
`run_id`. The verifiers refuse a token that is expired, that names another run
when the caller passes its `run_id`, whose body is not a JSON object, or whose
nonce was already admitted: a token authorises one action, once (a
`NonceLedger`, the process's own by default). A token without `exp` — from a
build before it existed — is refused.

### `nazelo recover`

```bash
nazelo recover [--state-dir DIR] [--sandbox-id ID] [--timeout SECS] [--list] [--json]
```

Finish the teardown of sandboxes left `teardown_degraded` (see [Sandbox state & metrics](#sandbox-state-metrics)), from their state files, whether or not the process that ran them is still there. `--list` shows them and touches nothing. Each sandbox waits at most `--timeout` seconds (default 5) for its cgroup to empty. Run it with the privileges that ran the sandbox. Exits 0 when every one was recovered or none was degraded, 1 when one is left in place, with its `reason`: `workload_survivors` (a process is still in the cgroup), `cgroup_replaced` (the cgroup is not the one recorded), `cgroup_uninspectable` (it cannot be read, so nothing is touched), `not_degraded`, `sandbox_id_invalid`, or `resources_left` — a resource would not go; each is listed under `not removed` with its reason, kept in the state file, and retried by the next run. `-w`/`--workspace` is refused: state is no longer kept in the workspace (see **State directory** below). A resource that is no longer the one recorded is listed under `not touched`. `--list` also shows what the last attempt left.

### `nazelo info`

Show the package header, the trust-level table (label, `OK` or `--`, description for TL1–TL4, and under a `--` the reason its probe gave — the same probes as `nazelo backends`), the running Python version, and the detected platform (`sys.platform`). Deeper host probes (kernel version, cgroup v2 support, eBPF readiness) are not currently reported — use `nazelo backends` to check backend availability.

### Advanced CLI

```bash
# Run with explicit trust level and capabilities: ./data/data.txt, read-only
nazelo run -t 3 -w ./data -c exec -c fs:read:workspace "cat data.txt"

# Issue a capability token
nazelo token issue --owner ci-bot -t 2 -c exec -c "fs:read:/workspace"
```

#### A path the sandbox may write to

`fs:read:<absolute path>` and `fs:write:<absolute path>` name a path of the
host, mounted at the same path inside — `fs:read:/workspace` is a host
directory `/workspace`, refused when there is none; the workspace itself is
`fs:read:workspace` / `fs:write:workspace`.

`fs:write:<absolute path>` binds that path into the sandbox **read-write**, at
the same path inside, at every trust level. Use it to keep something across runs
— a build or parse cache — while the tree itself stays read-only: grant
`fs:read:workspace` for the tree and `fs:write:<cache>` for the one directory
that changes. Writes are on the host when the run ends.

```bash
nazelo run -t 3 -w /srv/repo \
  -c exec -c fs:read:workspace -c fs:write:/var/cache/review/repo-42 \
  "analyse /srv/repo"
```

`fs:write:` implies `fs:read:` for the same path. The capability is in the signed
token, so a token issued for one tenant's cache cannot write another's.

Five things that bite:

- **The directory must exist before the run.** A path that does not is dropped
  from the mount list without a word, so the sandbox simply has no such
  directory — a cache that is silently absent, and work that silently redoes
  itself. Create it before issuing the token.
- **It must be writable by the workload's user.** At TL1 and TL2 that is the
  user naZelo runs as or, when it runs as root, the user who ran `sudo` (see
  [Workload identity](#workload-identity)): a write grant that user does not
  own is refused before the run, rather than mounted and then refusing the
  write. At TL3 the sandbox's uid 0 is mapped to the identity naZelo runs as,
  not to root on the host: a directory owned by another user with mode 755 is
  mounted read-write and still refuses the write with `EACCES`.
- **There is no size limit.** It is a bind mount of a host directory, so the
  host's free space is the only bound; naZelo sets no quota on it.
- **No link, ever.** A granted path holding a symbolic link is refused, and so
  is one with a directory on its way that another user can change. Each grant
  is opened component by component without following a link, and TL1 and TL2
  mount it from that descriptor (`--bind-fd`): a component swapped for a link
  afterwards changes nothing. A grant absent at that moment is dropped, as
  above, and never mounted by its name later.
- **Yours, and closed to others.** Read on the descriptor itself, never by
  name: the grant belongs to the identity naZelo runs as and is writable by
  neither its group nor others; each directory on its way is root's or that
  identity's and writable by no one else — or sticky, like `/tmp`, and then
  what lies in it on the way is that identity's or root's, never another
  user's (who could rename it and lay a link in its place). One exception, on
  purpose: a **read-only** grant may be root's — the interpreter and toolchain
  paths a sandbox reads (`/usr/lib/python3.12`), which only root can change.
  A write grant never is. A refusal names the directory at fault and the fix
  — a toolchain installed under a directory others may write to (GitHub's
  runners leave `/opt/hostedtoolcache` so) reads, for instance,
  ``'/opt', on the way to it, is writable by others (mode 777) … Fix: `chmod go-w /opt` ``.

#### Only what is granted: `--no-default-binds`

By default every sandbox mounts the host's programs and libraries read-only, so
that a command and what it loads resolve: TL1 `/usr`, `/lib`, `/lib64`; TL2
`/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/usr/local`; TL3 `/bin`, `/usr/bin`,
`/usr/lib`, `/lib`, `/lib64`, `/usr/lib64`, `/usr/libexec`, `/usr/include`,
`/usr/local/bin`, `/usr/local/lib`, `/usr/local/include`, `/etc/alternatives`
(a compiler needs `/usr/libexec` and the headers). Whatever lies there — a licence file a tool's installer left
under `/usr/local/lib` — is readable by the workload.

`--no-default-binds` (the capability `fs:no-default-binds`, in the signed token
like any other) mounts none of them. The sandbox then holds its own `/proc`,
`/tmp` and `/dev`, the workspace and each `fs:read:` / `fs:write:` grant, and —
the strict minimum, measured — the links a merged-`/usr` host has at its root
(`/bin` → `usr/bin`, `/lib` → `usr/lib`, `/lib64` → `usr/lib64`, `/sbin` →
`usr/sbin`), made again as links: they show nothing of the host until what they
lead to is granted, and without them no dynamically linked program finds its
loader (`/lib64/ld-linux-x86-64.so.2`). A networked sandbox keeps its trust
anchors and resolver files as before — the bundle `/etc/ssl/certs/ca-certificates.crt`
reads as it is; the hashed links beside it lead into `/usr/share/ca-certificates`,
which only a grant brings.

The caller grants the command, its loader and its libraries — files or
directories, with no link in the path (a link is refused, as above: grant where
it leads, and call the command by that path):

```bash
nazelo run -t 3 --no-default-binds -c exec -c fs:read:workspace \
  -c fs:read:/usr/bin/dash -c fs:read:/usr/lib64 -c fs:read:/usr/lib/x86_64-linux-gnu \
  "/usr/bin/dash -c 'echo /usr/bin/*'"        # → /usr/bin/dash, and nothing else
```

Measured on Ubuntu 26.04 at TL1, TL2 and TL3 (`tests/test_no_default_binds.py`):
with `dash` and those two directories it runs and sees nothing else of `/usr`;
with `dash` alone, or `dash` and the loader's directory, it does not start. A
caller that does not ask for it sees no change.

**TL3 grants by name, the risk accepted.** runsc follows a link in a mount
source and does not start from a descriptor source (`/proc/self/fd/<n>`). So
at TL3 a grant is mounted by its name, and naZelo closes what it can: it
refuses a grant on the way to which any running sandbox of the process has a
read-write mount (its workspace, another grant), and refuses such a mount while
a TL3 sandbox mounts a grant by name below it; just before runsc starts, it
checks again that each grant still leads, without a link, to what it opened.
With every component on the way that identity's or root's (above), no other
user can swap one. What is left is a process of the host running as that same
identity (the effective uid naZelo runs as), outside every sandbox, swapping a
component of the grant between that check and runsc's mount. It can already
write wherever the grant leads; naZelo accepts it.

`extra_bind_paths` on the profile is a different thing and is always read-only —
it exists to add interpreter and library paths, not writable state.

## API reference

### `ExecutionRequest`

```python
ExecutionRequest(
    command: str | list[str],       # Command to execute (string is shlex-split)
    timeout: int | None = None,      # Timeout in seconds (backends default to 300 if None)
    verify: bool = True,            # Require exit_code == 0 for verified=True
    unsafe_shell: bool = False,     # Pass raw string to /bin/sh -c (DANGEROUS)
    cwd: Path | None = None,        # Working directory override
    env: dict | None = None,        # Additional environment variables
    max_output_bytes: int | None = None,  # Per-stream stdout/stderr cap (None → NAZELO_MAX_OUTPUT_BYTES, 10 MiB)
    services: tuple = (),           # Host ports to reach at 127.0.0.1 — see "Service doors"
)
```

> **Token lifetime vs. timeout** — a backend refuses to run if its capability
> token would expire before `timeout` elapses (`issued_at + ttl_seconds` must
> outlive `now + timeout`). Size `ttl_seconds` at least as large as the longest
> command timeout, otherwise `execute()` raises `ValueError`. Critical-systems
> backends default `timeout` to 300s when it is `None`.

### `ExecutionResult`

```python
ExecutionResult(
    command: str,                              # The command that was executed
    exit_code: int,                            # Process exit code (-1 for timeout/error)
    stdout: str,                               # Captured stdout
    stderr: str,                               # Captured stderr
    backend_name: str,                         # e.g. "sandbox_tl1", "sandbox_tl2", "sandbox_ot"
    verification_status: VerificationStatus = NOT_REQUESTED,  # NOT_REQUESTED | PASSED | FAILED | ERROR
    verification_result: VerificationResult | None = None,    # Structured evidence (if PASSED)
    verification_error: str | None = None,     # Error description (if FAILED/ERRORED)
    truncated: bool = False,                   # True if output hit max_output_bytes
    runtime_config: dict | None = None,        # What the backend actually ran, when it can say (e.g. runtime_config["limits"])
    reason: RunRefusal | None = None,          # Which refusal, when exit_code is not the command's own
    evidence_failures: tuple = (),             # Events not sealed: {"event", "error", "tolerated"}
)

# `evidence_sealed` is a read-only property too: False when an event in
# `evidence_failures` is not `tolerated`.

# `verified` is a read-only property, not a field:
#   result.verified  ==  (result.verification_status is VerificationStatus.PASSED)
# It collapses the four-case status to a bool; a gate keying on it treats
# "not asked", "failed", and "setup errored" alike, so read the status directly
# when the distinction matters.
```

### `SandboxProfile`

```python
SandboxProfile(
    trust_level: TrustLevel,                         # TL1-TL4
    capabilities: frozenset[str],                     # e.g. {"exec", "fs:read:/workspace"}
    ttl_seconds: int,                                 # Token time-to-live
    owner: str,                                       # Identity string
    sandbox_id: str = "",                              # Auto-generated if empty
    network_rules: tuple[NetworkRule, ...] = (),       # Egress rules; in effect only with "egress"
    extra_bind_paths: frozenset[str] = frozenset(),    # Extra read-only host paths, signed
    memory_max_bytes: int = 0,                         # Hard memory ceiling; 0 = backend default
    cpu_millicores: int = 0,                           # CPU ceiling, 1000 = one core; 0 = backend default
)

# Class methods (presets):
SandboxProfile.for_dev(owner, *, ttl_seconds=600, extra_network_rules=())
SandboxProfile.for_ci(owner, *, ttl_seconds=300, extra_network_rules=())
SandboxProfile.for_untrusted_code(owner, *, ttl_seconds=120, extra_network_rules=())
# for_untrusted_code with extra_network_rules also grants "egress"
```

#### Resource ceilings

`memory_max_bytes` and `cpu_millicores` are **per profile**, which is the point:
the `NAZELO_CGROUP_MEMORY_MAX_BYTES` and `NAZELO_CGROUP_CPU_MAX` environment
variables below are read once at import, so a host running several sandboxes
gives them one ceiling between them — no ceiling at all when the aim is to keep
one owner's workload off another's memory.

Both are signed into the capability token when set, so an issuer that caps a
tenant has capped them and the cap cannot be raised by editing a local profile.
A token issued for a profile that sets neither has the payload it had before
these fields existed, and still verifies.

`0` means "whatever the backend does by default": TL2 installs its
environment-wide limits; Windows native TL1 gives its Job Object 512 MiB and a
fifth of the host's processor time; TL1 on Linux and macOS, and TL4, install
none.

**A ceiling needs the privilege to create a cgroup, and that has a consequence
of its own.** gVisor keeps a `null-netns` sentinel in its state directory for a
sandbox with no network, and binds a network namespace onto it. A privileged run
leaves that file behind, owned by root and still mounted — gVisor releases its
own only in the unprivileged case. While that directory was shared by every run
on a workspace, one privileged run therefore refused every later unprivileged
one, with an error that names a file descriptor and neither the sentinel nor the
identity that left it:

```
cannot create gofer process: gofer: error setting namespace of type network
and path "/proc/self/fd/39": operation not permitted
```

The directory is now **per sandbox**, and it is unmounted and removed when the
run ends, so nothing is shared and nothing accumulates. A directory that will
not go is logged, naming the path; it is not a failed run, because what survives
is an empty network namespace and a stopped container's registry entry, and
neither reaches anything.

**A run that is killed leaves its directory, and the next run gives it back.**
`nazelo recover` cannot: recovery walks the sandboxes recorded
`teardown_degraded`, and a run killed between its start and its teardown never
got to record itself. So each gVisor run first releases the directories whose
sandbox has no state file, or whose recorded pid is gone. A sibling still
starting carries no pid yet and is left alone — its state is written before its
directory exists, so there is no moment when a live run looks dead. Without
this, one directory per workspace became one per killed run, which is worse.

`tests/test_gvisor_state_root_is_per_sandbox.py` holds the per-sandbox
mechanism and `tests/test_a_killed_run_leaves_nothing_behind.py` the sweep. The
sequence the first came from needs two identities and cannot run there: an
unprivileged run, a privileged one, then an unprivileged one, all on one
workspace.

**Where they are installed, and what happens when they cannot be.** TL2 and TL3
create a cgroup v2 subtree, write the limits, read them back, and start the
sandbox already inside it — so the ceiling covers everything the workload forks.
A limit that could not be written or did not read back is a refusal
(`resource_limits_unavailable`), never a run that silently had none. That needs
permission to create a cgroup: unprivileged, the run is refused rather than
unbounded.

**Whether a run will get its limits is known before it starts.**
`TrustLevel2Backend.is_available()` — and `nazelo backends` — used to check bwrap
alone, so a host without cgroup delegation (a hosted CI runner, an unprivileged
container, WSL as a user) reported TL2 available and refused every run. It now
answers `nazelo.backends.probe_tl2()` (also in `nazelo.sandbox_api`):

```python
from nazelo.sandbox_api import probe_tl2

probe = probe_tl2(cgroup_prefix="nazelo", memory_max_bytes=0, cpu_millicores=0)
probe.ok       # True when TL2's execute() can install its limits here
probe.reason   # "" when ok; else the step, the kernel's answer, what would fix it
```

The probe tries rather than reads: it creates a cgroup
`{prefix}-probe-<pidns>-<pid>-<start>-<hex>` with the same code and limits as the
run, reads the limits back, has a short-lived child of the calling process join
it through `cgroup.procs` and say so on a pipe (not by its exit status, which a
process ignoring SIGCHLD cannot read), kills and reaps that child on every way
out — timeout, error, interrupt, or a child that closes its output and stays — and
removes the cgroup, pass or fail, a cgroup that cannot be removed being a failure
too. The child runs fixed code with `PATH` as its whole environment. It starts
by reporting its start time and waiting for a `go`: the parent first takes a hold
on it — a pidfd (Linux 5.3+), or a pid provably still this process's unreaped
child — and checks that the process held started at that time, so a child that
died early and whose pid went to someone else is never the one signalled. The
hold, its check and the `go` run with SIGINT and SIGTERM blocked in the calling
thread, and the child counts as held from before the `go` is written, so an
interrupt there stops it rather than leaving it running. The mask is no
guarantee — another thread can receive the signal and Python still raises it in
the main one — so the pidfd is never passed back as a value: it goes straight
into a hold the caller owns and closes, with a finalizer for a hold that is
lost. Only the gap between `pidfd_open` returning and that store remains. A hold that cannot be taken or checked sends no
`go`: the child leaves without running
anything, nothing is signalled, and the probe answers `ok=False`. So does a host
with no pidfd that ignores SIGCHLD or sets `SA_NOCLDWAIT` ("cannot supervise a
child safely"), before any child is started. A child that cannot be confirmed
gone after its SIGKILL makes the probe fail with that, never "killed". Reading the tree cannot be exact: a writable root with `cpu`
and `memory` delegated says nothing of `cgroup.max.descendants` and
`cgroup.max.depth` on each ancestor, of an LSM or a read-only mount, nor of the
kernel rule that moving a process needs write access to `cgroup.procs` of the
common ancestor of where it is and where it goes — a subtree delegated to a user
whose process runs outside it passes the read and refuses the join.

The answer is a snapshot for the calling process: concurrent sandboxes taking an
ancestor's descendants, the process moving to another cgroup, delegation
withdrawn, or an LSM judging the workload after exec can still refuse a later
run, and that run then refuses as before. A pass is cached per root, prefix and
limits, and only for the same process, credentials, cgroup and pid namespace — a
root pass is no answer for a child forked and dropped to a user; a failure is
measured again (`refresh=True` measures both). A probe killed mid-trial (SIGKILL)
leaves its empty cgroup; the next probe removes it only when it can prove its
maker is gone — same pid namespace (the name records its inode), and that pid
absent on a `/proc` not mounted `hidepid`, or started at another time. A maker
that cannot be inspected (refused, unreadable, hidden), a name from another pid
namespace, or one not of exactly that form, is never touched. `probe_cgroup_limits()` is the cgroup half
alone, and TL3 answers it for a profile that names limits.

At TL3 the OCI spec's `linux.resources` block is written too, and it is not what
enforces: runsc applies a memory figure through a cgroup, and under `--rootless`
it creates none, so the spec limit alone binds nothing — a workload touched
300 MiB under a 128 MiB spec limit and exited 0. The cgroup naZelo creates is
what makes it hold.

A workload the memory ceiling kills exits `137` with `reason: null`: that is the
command's own answer, not a refusal.

TL1 on Linux and macOS, and TL4, do not install either, and `nazelo run`
refuses `--memory-max` and `--cpu` there rather than accepting a ceiling it will
not keep. Windows native TL1 installs both on its Job Object (see
[Native execution](NATIVE-EXECUTION.md)).

`SandboxProfile` also carries optional fields consumed by `nazelo-critical` to bind a profile to a specific ghost image and protocol preset. Nine ghost image hashes — `ghost_plc_image_hash`, `ghost_chip_image_hash`, `ghost_ecu_image_hash`, `ghost_http_image_hash`, `ghost_hl7_image_hash`, `ghost_dicom_image_hash`, `ghost_fix_image_hash`, `ghost_nmea_image_hash`, `ghost_signalk_image_hash` — plus `ot_preset`, `target_arch`, `custom_l7_port`, `custom_l7_blocked_fcs`, `custom_l7_blocked_topics`, and `blocked_can_ids`. Each hash that is set is signed into the capability token (see `tokens._canonical_payload`). They default to empty and are ignored by the generic backends.

### Backend constructors

All backends share this signature:

```python
Backend(
    workspace_path: Path | None = None,
    *,
    token: CapabilityToken | None = None,
    profile: SandboxProfile | None = None,
    egress_controller: EbpfEgressController | None = None,  # required when the profile grants egress
    evidence_recorder: EvidenceRecorder | None = None,      # NullEvidenceRecorder when None
    run_id: str | None = None,                              # generated when None
    state_dir: str | None = None,                           # see "State directory"
    cgroup_prefix: str = "nazelo",
)
```

`TrustLevel1Backend` also takes `l7_policy` (the stream proxy's per-host
policies, as PiZeLi passes them).

Available backends: `TrustLevel1Backend`, `TrustLevel2Backend`, `GVisorExecutionBackend`, `MicroVMExecutionBackend`. Critical-systems backends (`OTSandboxBackend`, `FirecrackerOTBackend`, `CANSandboxBackend`, `SerialSandboxBackend`, `GhostChipSandboxBackend`) ship in the `nazelo-critical` package.

The `OTInspectableBackend` protocol — `ExecutionBackend` + `get_inspection_interface() -> str` — is exported from `nazelo.protocols` so plugin backends can advertise where their eBPF TC filter should attach. `nazelo.sandbox_api` exposes the public helpers (`emit_evidence`, `write_state`, `setup_cgroup`, `setup_limited_cgroup` — which says whether the limits were verified —, `probe_tl2` and `probe_cgroup_limits` — which say beforehand whether they will be —, `kill_cgroup`, `deny_real_serial_devices`, ...) plugin backends consume.

### Advanced library usage

For full control over the sandbox profile:

```python
from nazelo import (
    TrustLevel,
    SandboxProfile,
    TrustLevel1Backend,
    ExecutionRequest,
    issue_token,
    new_execution_profile,
)
from pathlib import Path

template = SandboxProfile(
    trust_level=TrustLevel.LOCAL,
    capabilities=frozenset({"exec", "fs:read:workspace"}),
    ttl_seconds=300,
    owner="my-agent",
    # network_rules take effect only with the "egress" capability, which
    # then needs root and an egress controller (see Presets, Python API).
)
profile = new_execution_profile(template)
token = issue_token(profile)

backend = TrustLevel1Backend(workspace_path=Path.cwd(), token=token, profile=profile)
result = backend.execute(ExecutionRequest(command="python3 -c 'print(42)'", timeout=30))
print(result.stdout)     # "42\n"
print(result.verified)   # True
```

## Evidence & audit

Every execution produces structured evidence via the `EvidenceRecorder` protocol.

### Evidence events

| Event | When |
|-------|------|
| `sandbox.create` | Sandbox instantiated (includes capabilities, network_isolated; at TL1 and TL2, `nested_userns`: whether the workload could make user namespaces of its own) |
| `sandbox.exec` | Command executed (includes exit_code, command, pid) |
| `sandbox.destroy` | Sandbox terminated |
| `sandbox.network.grant` | eBPF egress filter attached (includes policy, interfaces) |
| `sandbox.network.revoke` | eBPF egress filter detached |
| `sandbox.network.blocked` | The filter's own drop counts, by reason (e.g. `truncated_or_fragmented`), sealed at teardown when there were drops — or when they could not be read (`block_evidence_available: false`) |
| `sandbox.egress.allowed` | The filter's own count of bytes let through, per destination, sealed at teardown |
| `sandbox.protocol.blocked` | An OT program's protocol-block counts (programs `nazelo-critical` attaches) |
| `sandbox.network.reconfigured` / `reconfigure_failed` | A live filter replaced by `reconfigure()`, or the attempt that failed |
| `sandbox.teardown.degraded` | The teardown left a resource in place (see `nazelo recover`) |
| `sandbox.l7.decision` | L7 stream proxy sealed its per-host allow/block decisions |
| `sandbox.process.blocked` | A spawn was blocked and observed by the seccomp USER_NOTIF supervisor (`proc:observe-spawn`); each denial's `pid` is the sandbox's PID namespace's |
| `sandbox.network.egress` † | Content inspection pattern matched (includes pattern name, data length) |

† `sandbox.network.egress` is produced only by the content-inspection reader,
which drains a BPF ring buffer. That reader is currently **refused**
(`egress:inspect` never attaches — see the egress callout under
[Presets](#presets)), so this event is **not emitted in practice** today. L7
allow/block evidence is now sealed by the stream proxy as `sandbox.l7.decision`
(see [L7 enforcement](#l7-enforcement-the-userspace-stream-proxy)); the older
in-kernel `*_blocked` events for the eBPF egress controller
(`sandbox.network.modbus_blocked`, `mqtt_blocked`, `s7_blocked`, `fhir_blocked`,
`can_blocked`) go to the same unreadable ring buffer and are not recorded.
`sandbox.create` / `exec` / `destroy` / `network.grant` / `network.revoke` /
`network.blocked` / `egress.allowed` / `teardown.degraded`, plus
`sandbox.l7.decision` (L7 runs) and `sandbox.process.blocked`
(`proc:observe-spawn` runs), are the events actually emitted by this package.

### Custom recorder

```python
from datetime import datetime
from nazelo import (
    VerificationResult, EvidenceRecorder, NullEvidenceRecorder,
    SandboxProfile, TrustLevel2Backend, issue_token, new_execution_profile,
)
from pathlib import Path

class MyRecorder:
    def __init__(self):
        self.audit_log = []

    def record_sandbox_event(self, event: str, details: dict) -> VerificationResult:
        self.audit_log.append({"event": event, **details})
        return VerificationResult(
            verified=True, evidence_type=event,
            details=details, timestamp=datetime.now(),
            persisted=True,     # the entry is in the store
        )

profile = new_execution_profile(SandboxProfile.for_ci(owner="ci-bot"))
token = issue_token(profile)
backend = TrustLevel2Backend(
    workspace_path=Path.cwd(),
    token=token,
    profile=profile,
    evidence_recorder=MyRecorder(),
)
```

`verified` tells the backend whether to go on; `persisted` says whether the
entry reached the store. They differ for a recorder told to keep going when it
cannot write: `LitatoliEvidenceRecorder(fail_closed=False)` answers
`verified=True`, the error in `error_message`, and `persisted=False`. Anything
that rests a claim on a record reads `nazelo.protocols.entry_persisted(result)`:
`persisted` when the recorder states it, otherwise `verified` without an error.
`NullEvidenceRecorder` persists nothing.

The backends read that answer. `sandbox.create` answered `verified=False` (or
a recorder that raises) refuses the run with `reason: "evidence_unsealed"`
before anything exists. Any later event that does not seal — `sandbox.exec`,
`sandbox.destroy`, the filter's grant and drop counts, the L7 decisions — is
listed in `result.evidence_failures` (`{"event", "error", "tolerated"}`) and
makes the result `verification_status: ERROR`, never `PASSED`;
`result.evidence_sealed` is `False`. A loss the recorder chose to tolerate
(`fail_closed=False`) is listed with `tolerated: true` and does not by itself
fail the run.

### Sealing from the command line

`nazelo run` seals only when it is given a chain:

```bash
export NAZELO_EVIDENCE_LOG=/var/lib/nazelo/evidence.jsonl   # or --evidence-log PATH
export LITATOLI_BINARY=/usr/local/bin/litatoli              # else `litatoli` on PATH
nazelo run --preset untrusted "python3 sketch.py"
```

It uses `LitatoliEvidenceRecorder` with `fail_closed=True`: a run whose start
cannot be sealed does not run, and a run with an unsealed event exits non-zero
even when the command succeeded. Without a chain, `nazelo run` seals nothing and
says so on stderr (`evidence: not sealed`); `--json` carries
`"evidence": {"sealed", "log", "failures"}`. Keep the chain outside the
workspace: a `dev` or `ci` sandbox can write there.

### Sandbox state & metrics

Each sandbox creates a state file at `<state dir>/{sandbox_id}.json` (see **State directory** below) containing:
- `sandbox_id`, `trust_level`, `pid`, `status`, `owner`
- Live `metrics` (when cgroup v2 is available): CPU usage, memory current, I/O bytes read/written

State files use atomic writes with file locking for consistency.

## Configuration reference

| Variable | Required | Description |
|----------|----------|-------------|
| `NAZELO_SIGNING_KEY` | Yes | 64-hex-char (32-byte) BLAKE3 signing key. `nazelo run` and `nazelo token` stop without it, and `nazelo backends` / `info` report every level `--` |
| `NAZELO_EVIDENCE_LOG` | No | The Litatoli chain `nazelo run` seals into, as `--evidence-log` |
| `LITATOLI_BINARY` | No (default: `litatoli` on `PATH`) | The `litatoli` binary that seals the chain |
| `NAZELO_WORKLOAD_UID`, `NAZELO_WORKLOAD_GID` | No (both or neither) | The account a TL1/TL2 workload runs as when naZelo runs as root; see [Workload identity](#workload-identity) |
| `NAZELO_FIRECRACKER_KERNEL` | TL4 only | Path to Firecracker kernel image (`vmlinux`) |
| `NAZELO_FIRECRACKER_ROOTFS` | TL4 only | Path to Firecracker rootfs (`rootfs.ext4`, must contain `nazelo-guest-agent`) |
| `NAZELO_EXEC_TIMEOUT_S` | No (default `300`) | Default per-command timeout when the request omits one. A per-run `request.timeout` still wins. |
| `NAZELO_CGROUP_MEMORY_MAX_BYTES` | No (default `536870912` = 512 MiB) | TL2 `memory.max` |
| `NAZELO_CGROUP_CPU_MAX` | No (default `100000 100000` = 1 CPU) | TL2 `cpu.max` (`quota period`, µs) |
| `NAZELO_FIRECRACKER_VCPU_COUNT` | No (default `1`) | TL4 microVM vCPUs |
| `NAZELO_FIRECRACKER_MEM_MIB` | No (default `256`) | TL4 microVM memory (MiB) |
| `NAZELO_ANCHOR_IMAGE` | No (default `alpine:3.20`) | Image for the network anchor container (pin by digest in prod) |
| `NAZELO_MAX_OUTPUT_BYTES` | No (default `10485760` = 10 MiB) | Per-stream stdout/stderr cap; overflow sets `result.truncated`. Overridable per-run via `ExecutionRequest.max_output_bytes`. |
| `NAZELO_ENV_PASSTHROUGH` | No (default empty) | Comma-separated extra env var names copied from the host into the sandbox. **Security-sensitive** — each name widens the sandbox env allowlist and can re-expose host secrets to the workload. |
| `NAZELO_ANCHOR_START_TIMEOUT_S` | No (default `30`) | Seconds to wait for the network anchor container to come up. |
| `NAZELO_ANCHOR_CMD_TIMEOUT_S` | No (default `10`) | Per-command timeout for anchor control commands (`nsenter` into the anchor). |
| `NAZELO_GATE_POLL_INTERVAL_S` | No (default `0.02`) | Poll interval while waiting on the exec gate. |
| `NAZELO_CGROUP_PIDS_MAX` | No (default `1024`) | `pids.max` of the cgroups TL2 (and TL3 with limits) create |
| `NAZELO_CGROUP_ROOT` | No (default `/sys/fs/cgroup`) | Where the cgroups are made: a subtree delegated to the user naZelo runs as (see **Cgroup prefix** below) |
| `NAZELO_NETWORK_ANCHOR` | No (default `auto`) | `local` or `docker` forces how the network anchor of an egress run is built (see [Presets](#presets)) |
| `NAZELO_EBPF_COMPILE_TIMEOUT_S` | No (default `60`) | Seconds `clang` may take to compile the egress filter |
| `NAZELO_DATA_CLASSES` | No | A JSON `{class: [patterns]}` map adding data classes to the L7 catalog |
| `NAZELO_SECRETS_DIR` | No (default `~/.config/nazelo/secrets`) | Where `secret:<ref>` grants are read from |
| `NAZELO_GUEST_READY_TIMEOUT_S` | No (default `30`) | TL4: seconds to wait for the guest agent |
| `NAZELO_FC_API_TIMEOUT_S` | No (default `10`) | TL4: timeout of a Firecracker API call |
| `NAZELO_STATE_DIR` | No (default `/run/nazelo/sandboxes` as root, else `$XDG_STATE_HOME/nazelo/sandboxes`) | Absolute directory for sandbox state files; refused when it is inside the workspace or writable by another user. `nazelo recover` reads the same default. |
| `NAZELO_WSL_DISTRO` | No (default `nazelo-guest`) | Windows: the WSL2 distro the external-job contract's `linux` lane runs in (see [External-function job codes](#external-function-job-codes)) |
| `NAZELO_VZ_DIR` | No (default `~/Library/Application Support/nazelo/vz`) | macOS: the guest image and `nazelo-vz-runner` the `linux` lane boots |

Every cap above is a named constant with an env override — no source patch is
needed to raise a timeout or a memory limit. `NAZELO_EXEC_TIMEOUT_S` is shared
with `nazelo-critical`.

**Supported `target_arch` values**: `amd64` (default), `aarch64` / `arm64`, `armv7` / `armhf`. Mapped to Docker `--platform` flags for cross-architecture Ghost PLC images.

**State directory**: on the host, never in the workspace — `NAZELO_STATE_DIR` when set (absolute), else `/run/nazelo/sandboxes` for root, else `$XDG_STATE_HOME/nazelo/sandboxes` (`~/.local/state/nazelo/sandboxes`). Contains per-sandbox JSON state files (mode `0600`, directory `0700`) with atomic locking. Until 0.1.0 it was `.nazelo/sandboxes/` under the workspace, which a `dev` or `ci` sandbox mounts read-write: a workload could forge a state file that `sudo nazelo recover` then acted on. So a `state_dir` that is relative, inside the workspace (or containing it), or writable by another user is refused, and `nazelo recover` acts only on a state file owned by the user running it, in a directory no one else can write, and only on interfaces (`zv…h`), anchors (`nazelo_anchor_local_…`), anchor processes (`sleep infinity`) and containers (`nazelo…`) named the way naZelo names its own. `nazelo recover -w` is refused: use `--state-dir`.

**Cgroup prefix**: `nazelo` (produces `/sys/fs/cgroup/nazelo-{sandbox_id}/`). TL2 applies resource limits: `cpu.max=100000`, `memory.max=512MB`, `pids.max=1024` (`NAZELO_CGROUP_PIDS_MAX`) — TL3 the same, when its profile asks for limits. They are read back after they are written, and what the kernel kept is on the result: `runtime_config["limits"]` = `{"cpu_millicores", "memory_bytes", "pids"}` (absent when the run had no cgroup). The cgroups are made under `NAZELO_CGROUP_ROOT` — a subtree delegated to the user naZelo runs as, with `cpu memory pids` in its `cgroup.subtree_control` and the calling process inside it (`systemd-run --user --scope -p Delegate=yes`) — or `/sys/fs/cgroup` without it, and TL2 **refuses to run** when either is not in force (no cgroup v2, no permission, a controller not delegated) — its difference from TL1 is the limits. The workload is started already inside the cgroup, so it and everything it forks are limited from their first instruction. At teardown the whole cgroup is killed, and the egress filter and the network namespace are removed only once it is seen empty; a cgroup that cannot be emptied leaves both in place and seals `sandbox.teardown.degraded`, so a surviving process keeps a filtered network, never an unfiltered one.

Every teardown is checked, the normal one included. TL1, TL2, TL3 and naZelo Critical's OT backend record the sandbox as `teardown_degraded` before they release it, remove the filter, the namespace and the cgroup, and then check each is gone (below); `sandbox.destroy` is sealed only when nothing is left. A resource that would not go — a container the runtime kept, an interface, a NAT rule — makes the teardown degraded too, with `reason: "resources_left"`, and a process that stops in the middle of a teardown leaves a sandbox `nazelo recover` can finish.

A degraded teardown is not a destroyed sandbox. No `sandbox.destroy` is sealed, the result is `exit_code -1` with `verification_status ERROR` whatever the command returned, and the state file stays, with `status: "teardown_degraded"`, the run's `run_id`, and every resource the sandbox still holds together with what tells it from a later one: the cgroup and its inode; each network anchor with its process (pid, start time, namespace inode), its host veth and the interface index it had, and its NAT subnet — or, for a container anchor, its container id; naZelo Critical's PLC and anchor containers with their ids.

Recovery needs only that file, so it works after the process that ran the sandbox has stopped. `recover_degraded(timeout=5.0)` on any backend instance over the same state directory finishes those it ran and those another left, and answers `{sandbox_id: recovered}`; `nazelo recover` does the same for an operator (below). Nothing is touched until the cgroup is the one recorded and is seen empty within the timeout. Then each anchor, interface and container goes only if it is still the one recorded — a pid since reused, an interface or a container recreated under the same name is left alone and reported — then the NAT rule (only for a /30 of naZelo's pool, and only when there are more rules for it than interfaces still using it), the pinned filter objects and the cgroup. Each removal is checked afterwards — the container no longer listed, the interface gone, the anchor process no longer the one recorded, no NAT rule left over, the cgroup directory removed — not read off a command's answer. The state file goes only when nothing recorded is left; otherwise it keeps what is left, and only that, with `recovery_failures` naming each resource and its reason (`container_not_removed`, `interface_not_removed`, `anchor_process_alive`, `nat_rule_not_removed`, `forward_rule_not_removed`, `bpf_pin_not_removed`, `cgroup_not_removed`), and the next attempt retries just those. Only a confirmed absence lets a resource go: when the tool that would tell cannot answer — no `docker` command, a daemon that does not respond, `iptables` or `ip` failing, `/proc` or `/sys` unreadable — the resource stays recorded as `absence_unconfirmed`, and nothing is removed on that guess. A container whose id could not be read when it was recorded is kept as `identity_unconfirmed`: nothing proves the container there now is the sandbox's. The backends seal `sandbox.destroy` with `exit_code -1` and `recovered: true` under the run it ends; the command seals nothing, so a run recovered by hand never reads as a whole lifecycle.

## Security model

### What's enforced at each tier

| Aspect | TL1 (bwrap) | TL2 (unshare) | TL3 (gVisor) | TL4 (Firecracker) |
|--------|-------------|---------------|---------------|-------------------|
| Filesystem isolation | Read-only mounts | Full namespace | User-space kernel | Separate VM rootfs |
| Process isolation | Separate PID namespace | Separate PID namespace | Separate kernel | Hardware VM boundary |
| Network isolation | Own empty namespace (loopback only); with `egress`, a filtered anchor namespace | Same as TL1 | `--network=none` (loopback only); with `egress`, `runsc` joins a filtered anchor namespace | No network interface; vsock only |
| Host services | Service doors | Service doors | Service doors | Service doors (over vsock) |
| Resource limits | None | cgroup v2 (CPU, memory) | OCI limits | VM resource config |
| eBPF egress filtering | With egress controller | With egress controller | With egress controller | VM-level isolation |
| Workload capabilities | None, bounding set included | None (same) | gVisor's own | Guest only |
| Workload identity | The user naZelo runs as; as root, the invoking user in a user namespace of its own | Same as TL1 | gVisor's own | Guest only |
| Nested user namespaces | Blocked, unless `proc:nested-userns` | Same as TL1 | gVisor's own | Guest only |

The `dev` and `ci` presets run as root, because joining the sandbox's network
namespace needs CAP_SYS_ADMIN. bwrap run by root keeps every capability for the
workload unless told otherwise, so TL1 and TL2 pass `--cap-drop ALL`: the
workload's capability sets are empty and no_new_privs is set (so no `execve`
hands a capability back), and it cannot remove its own egress filter
(CAP_NET_ADMIN) or forge packets (CAP_NET_RAW). And it is not root: uid 0
without a capability still owned every root-owned file the sandbox could see,
and wrote root's files into the user's workspace.

### Workload identity

When naZelo runs as root, a TL1 or TL2 workload runs as another user, in a user
namespace of its own — the model of rootless Podman and Kubernetes user
namespaces. Which user, in order:

| Source | uid and gid | When |
|---|---|---|
| `NAZELO_WORKLOAD_UID` and `NAZELO_WORKLOAD_GID` | as given | both set: a service account, a subordinate id |
| `SUDO_UID` and `SUDO_GID` | the user who ran `sudo` | the default under `sudo`: what the workload writes in the workspace is theirs |
| none of those, or `sudo` from root | `nobody`/`nogroup` (65534) | an account that owns nothing; the workspace must be writable by it |

Never 0. An id that is set but is not a decimal number from 1 to 4294967294, or
one of a pair without the other, refuses the run (`WorkloadIdentityRefused`)
before anything exists: a typo does not fall back to someone else.

How: naZelo joins the sandbox's network namespace with `nsenter`, as root.
Then `setpriv --ruid=<uid> --regid=<gid> --clear-groups` sets the real uid and
the real and effective gid, empties the supplementary groups (root's group 0
does not follow the workload), and keeps the effective uid 0; `bwrap
--unshare-user` then runs as it does when installed set-uid. It creates the user
namespace while still privileged, so root owns it and the user cannot ptrace it;
maps that one uid and gid to themselves (and root of the namespace to
`nobody`, which `/dev/pts` needs — except when the workload is `nobody` itself:
two lines on 65534 is a map the kernel refuses, so its `/dev` is made without
devpts, and it has no pseudo-terminal); empties every capability set, the bounding
set included; sets no_new_privs; and runs the workload as the user. The network
namespace was joined before the user namespace existed, so it stays owned by the
host's user namespace, where the workload holds nothing: it can neither remove
its filter nor reconfigure the namespace. `ip_unprivileged_port_start=0` is
that namespace's setting, so a workload binds 502 without a capability, and the
host's value is untouched. TL2's cgroup is root's: the workload is placed in it
before `exec` and cannot change its limits. Without root nothing changes: bwrap
maps the calling user into the sandbox itself, as before.

What the workload sees, measured in CI as root (`tests/integration/test_workload_privileges_and_raw_egress.py`):
`/proc/<pid>/uid_map` is `<uid> <uid> 1` and `0 65534 1`; `Uid` and `Gid` are
the invoking user's, `Groups` empty; `CapEff`, `CapPrm`, `CapInh`, `CapAmb` and
`CapBnd` are 0 and `NoNewPrivs` 1; a file of root's, mode 0600, in its workspace
is refused (`EACCES`); a file it writes is the invoking user's on the host.

bwrap opens every mount source as that user, and the workload reads what it is
given as that user, so what naZelo hands it is made reachable:

- **The workspace and the grants** must be that user's to reach. A workspace
  under root's `0700` home, or a write grant owned by root, is refused (bwrap:
  "Can't find source path … Permission denied"; the grant before the run).
- **The launch gate, the service doors, the run's CA bundle, the proxy's OPC
  UA certificate, the spawn-denial log** are made per run where every user can
  pass (the temporary directory, or `/tmp` when root's is private), owned by
  root with the workload's group (`0750`): it can read them and cannot change
  them. The spawn-denial log, which the supervisor writes from inside, is the
  workload's.
- **Secrets** (`secret:<ref>`) and naZelo's own modules the sandbox runs (the
  spawn supervisor, the door relay) are handed over as data
  (`--ro-bind-data`), so root's `~/.config/nazelo/secrets` and an installation
  under `/root` need not be reachable.
- **Devices**: none is bound by default. naZelo Critical's serial sandbox gives
  the workload its own end of the PTY; the PLC's end stays root's.

#### When the host forbids user namespaces

Every TL1 and TL2 workload runs in a user namespace of its own — without root
because bwrap cannot run otherwise, as root for the identity above. There is no
fallback: as root, without one, the workload would be uid 0 again. So a host
that forbids them refuses TL1 and TL2 before anything of the run exists — no
evidence, no state file, no anchor, no cgroup, no gate — and the refusal names
the setting, its value and the fix. `nazelo run`, `nazelo backends` and `nazelo
info` print the same sentence; in Python, `TrustLevel1Backend.execute` and
`TrustLevel2Backend.execute` raise `RuntimeError` with it, the probes return it,
and `nazelo.sandbox_api.user_namespace_refusal()` reads it from the settings.

| Setting | Refuses | The way out |
|---|---|---|
| `user.max_user_namespaces = 0` | everyone, root included | `sudo sysctl -w user.max_user_namespaces=$(( $(cat /proc/sys/kernel/threads-max) / 2 ))` (the kernel's own default), and remove what set it to 0 from `/etc/sysctl.conf` or `/etc/sysctl.d/` |
| `user.max_user_namespaces` used up (bwrap: "No space left on device") | everyone | raise it, or stop what holds them |
| `kernel.unprivileged_userns_clone = 0` (Debian's switch) | a bwrap without privilege; not root's, nor a set-uid one | run naZelo as root (`sudo -E nazelo run …`; the workload still runs as you), or set it to 1 |
| `kernel.apparmor_restrict_unprivileged_userns = 1` (Ubuntu 24.04 and later), when the kernel answers "permission denied" | a bwrap without privilege | run naZelo as root; or an AppArmor profile that allows `userns,` for bwrap, as [`nazelo apparmor-profile`](#gvisor-where-apparmor-restricts-user-namespaces) does for runsc at TL3 — every program that runs bwrap then gets one. Do not set the restriction to 0: that lifts it for every program |
| a bwrap older than 0.8.0 ("Unknown option --disable-userns") | a run without root | bubblewrap 0.8.0 or later (Ubuntu 24.04 ships 0.9.0, Debian 12 0.8.0); see below |

The first two are read from `/proc/sys` before anything is started, the others
from what bwrap said when the probe ran it. Measured in CI as root
(`tests/integration/test_workload_isolation_choices.py`): with
`user.max_user_namespaces` set to 0, `dev` (TL1) and `ci` (TL2) are refused with
that sentence, no evidence is recorded, and no link, anchor process, cgroup,
temporary directory or state file is left; set back, the same run works.

#### PID namespace

TL1 runs its workload in a PID namespace of its own with its own `/proc`
(`--unshare-pid --proc /proc`), as TL2 and naZelo Critical's backends already
did. Sharing the host's, the workload saw every process of its user on the host
and could signal them, and a timeout killed bwrap and its child but not what the
workload had put in the background. Now bwrap's child is the namespace's init:
when naZelo kills bwrap on a timeout, `--die-with-parent` takes the child, and
the kernel every process left in the namespace. The exit status still comes
back through bwrap (`128+N` for a signal). The spawn supervisor
(`proc:observe-spawn`) runs inside, as the workload's parent, so the pid it
records is the namespace's; the egress filter, the anchor and `nazelo recover`
reach a sandbox by its anchor's pid, and the state file keeps bwrap's host pid.
Measured in CI as root: the workload's `kill -0` and `SIGTERM` to a `sleep` of
its own user on the host find no such process and the `sleep` lives on; after a
timeout no process the workload started, foreground or background, is left.

#### Nested user namespaces

A TL1 or TL2 workload cannot create a user namespace of its own:

- **Without root**, bwrap's `--disable-userns` sets the sandbox's own limit, so
  `unshare -U` and `clone(CLONE_NEWUSER)` fail with `ENOSPC`.
- **As root**, `--disable-userns` does not work: bwrap, run as if set-uid,
  cannot open the sandbox's `user.max_user_namespaces` ("Permission denied",
  measured in CI). bwrap installs a seccomp program instead (`--add-seccomp-fd`),
  Docker's default profile's rule: `unshare` and `clone` with `CLONE_NEWUSER`
  fail with `EPERM`; `clone3`, whose flags sit in a structure a filter cannot
  read, fails with `ENOSYS`, and the C library falls back to `clone`, which is
  judged on its flags. A foreign ABI or an x32 call is killed, as in the
  no-spawn program.

A user namespace hands its creator
every capability over what it then makes — mounts, network namespaces,
netfilter tables — which opens kernel code an unprivileged workload otherwise
never reaches; many recent local privilege escalations went that way, the
reason Ubuntu restricts them.

Some workloads need them: Chromium's and Electron's own sandbox, Flatpak,
rootless Podman or Buildah inside the sandbox, some build tools. Grant it in the
signed profile — the capability `proc:nested-userns` (`nazelo.backends.NESTED_USERNS`),
or `nazelo run --allow-nested-userns` — and bwrap leaves the block out. A run
that allowed it says so: the capability is in the token and in
`sandbox.create`'s `capabilities`, and `sandbox.create` carries
`nested_userns: true` (`false` otherwise). TL1 and TL2 only: gVisor and the
microVM have kernels of their own, and the flag is refused there.

`--disable-userns` needs bubblewrap 0.8.0. The probe runs it, so an older bwrap
is refused by name and version without root, never run without the block.
naZelo Critical's backends compose the same launcher
(`build_fs_restricted_argv`), and get the block; its `fs_confine` passes the
profile's `proc:nested-userns` as `nested_userns=True`, which leaves it out, and
each of its backends records `nested_userns` in `sandbox.create` the same way. As root the program travels on a descriptor, one per command
line: `launch_in_cgroup` passes it to the child and closes it, so a command
line from `build_fs_restricted_argv` started anyhow else must pass
`launch_fds(argv)` itself, or bwrap refuses to start. Measured in CI as root:
`unshare -U true` fails and `os.unshare(CLONE_NEWUSER)` gets `EPERM` in `dev`
(TL1) and `ci` (TL2); with the grant both succeed and `sandbox.create` says
`nested_userns: true`. Measured in CI without root (`tl12-unprivileged`, as the
runner's own user, on ubuntu-24.04): with AppArmor's restriction on, TL1 and TL2
are refused with the AppArmor reason; with a profile that lets bwrap make user
namespaces, `os.unshare(CLONE_NEWUSER)` gets `ENOSPC` in `dev` (TL1) and `ci`
(TL2), the grant lets it through, the workload cannot see nor signal a process
of its own user on the host, and a bwrap that does not know `--disable-userns`
is refused with the version that does.

`proc:no-spawn`'s program is installed with `--add-seccomp-fd` too: bwrap does
not mix it with `--seccomp`.

### Process governance — no-spawn

When a profile carries the `proc:no-spawn` capability, the workload cannot
create any new process — so it cannot fork a `curl` or a shell that egresses
outside the enforced path. naZelo builds a classic seccomp BPF program by hand
(no libseccomp) that denies `clone` / `fork` / `vfork` / `clone3` with `EPERM`,
and **kills** any syscall arriving under a non-x86_64 ABI, and any x32 syscall
(same arch, bit 30 set in the number, so the arch check alone let
`fork | 0x40000000` through on kernels built with x32). bwrap installs it via `--add-seccomp-fd <fd>` just before it
`execve`s the workload. It is fail-closed: if the filter cannot be armed, the
run is refused rather than run un-governed.

`proc:no-spawn` refuses the spawn but does not *observe* it — only the
workload's own "Cannot fork" reaches the chain, and a workload's self-report
proves nothing. The `proc:observe-spawn` capability makes the denial
enforcer-observed instead: the spawn syscalls return `SECCOMP_RET_USER_NOTIF`,
and a supervisor running inside the sandbox reads each notification, records it,
and responds `EPERM`. Every blocked `clone` is then sealed as a
`sandbox.process.blocked` evidence event.

With egress, the workload waits behind the launch gate (see "No pre-filter window" in
[How it works](#how-it-works)). Neither filter treats the gate as the workload:
the supervisor is started by the gate once it opens, not around it, so the
gate's `sleep` is not among the denials; and under `proc:no-spawn`, whose
program bwrap installs on the gate's shell too, the gate waits on a FIFO and
starts nothing. Until both were fixed, either capability with egress at TL1
never ran the workload: the gate's shell said "Cannot fork" and exited 2, and
with `proc:observe-spawn` its `sleep` was recorded as the workload's spawn.
Measured in CI as root: an `observe-spawn` run with egress records exactly the
workload's one fork, by its pid; a `no-spawn` run with egress runs, and its
fork still gets `EPERM`.

### What naZelo trusts

- The host kernel (TL1-TL2) or gVisor's sentry (TL3)
- The BLAKE3 signing key holder
- DNS resolution at attach time (no re-resolution for long-running sandboxes)
- The `EvidenceRecorder` implementation provided by the caller

### What naZelo does NOT trust

- The sandboxed command (treated as untrusted at all tiers)
- Network destinations not in the allow-list
- Expired or tampered capability tokens

## Limitations

What naZelo does not enforce, and why:

- **UDP supported, ICMP default-denied** — eBPF egress filtering inspects TCP and UDP destination ports and IPs. When an egress allow-list is attached, the classifier **drops** IPv4 non-TCP/UDP traffic (ICMP, SCTP, GRE, ESP…) and all ICMPv6 except the control types IPv6 needs to function (Packet-Too-Big for PMTUD, Neighbor/Router Discovery), closing ICMP-tunnel/C2 exfil channels. (A bare `egress` with **no** rules compiles a pass-all classifier — attach an allow-list to get default-deny.) L7 stream-proxy enforcement (HTTP, TLS, Modbus, S7, MQTT) is TCP-only; UDP packets are port-filtered but not L7-inspected
- **TL4 (Firecracker) requires external setup** — the backend is fully implemented but requires the `firecracker` binary, `/dev/kvm`, a kernel image (`NAZELO_FIRECRACKER_KERNEL`), and a rootfs with `nazelo-guest-agent` embedded (`NAZELO_FIRECRACKER_ROOTFS`). Use `firecracker/build_alpine_rootfs.sh` to build both artifacts. Cross-architecture builds (aarch64, armv7) require Docker buildx with QEMU binfmt registered
- **Content inspection is sampled, and not delivered yet** — `egress:inspect` is refused today (see the egress callout under [Presets](#presets)); as designed, 1-in-1000 packets are captured (via `skb->hash % 1000`), not exhaustive. Sampling is designed for detecting persistent leaks, not single-packet exfiltration
- **DNS resolution is point-in-time** — domain rules resolve IPs at `attach()` time. If a domain's IP changes during a long-running sandbox, the new IP is not automatically allowed
- **No stateful connection tracking** — the eBPF classifier is stateless; it does not track TCP connection state or match reply packets
- **eBPF requires tooling and privilege** — `bpftool`, `tc`, `clang` and `nsenter` must be installed, and the process must hold CAP_SYS_ADMIN. Without either, `EbpfEgressController.unavailable_reason()` returns the code and the sentence saying which one is missing, and attach raises `RuntimeError`

## Troubleshooting

### `Error: No signing key configured` / `NAZELO_SIGNING_KEY is not hexadecimal`

Every `nazelo run`, `token issue` and `token verify` checks the key first and
stops with this sentence (no traceback) when it is missing, not hexadecimal, or
not 32 bytes. Generate and export a signing key:
```bash
export NAZELO_SIGNING_KEY="$(python3 -c 'import os; print(os.urandom(32).hex())')"
```
For persistent use, add this to your shell profile or CI secrets.

### `cannot enforce egress here [ebpf_tooling_missing]`

The message names the binaries that are absent. Install them:
```bash
# Debian/Ubuntu
sudo apt-get install linux-tools-common linux-tools-$(uname -r) iproute2 clang libbpf-dev util-linux
# Ubuntu 26.04: bpftool is its own package
sudo apt-get install bpftool iproute2 clang libbpf-dev util-linux

# Fedora
sudo dnf install bpftool iproute-tc clang libbpf-devel util-linux
```

### `cannot enforce egress here [ebpf_privilege_missing]`

The tooling is installed but the process may not enter the sandbox's network
namespace. That needs CAP_SYS_ADMIN: run under `sudo`, or grant the capability
to the process. Installing more packages will not change this.

### `cannot enforce egress here [ebpf_not_linux]`

eBPF egress enforcement runs on Linux only. Use a preset that grants no network
(`--preset untrusted`), or run on Linux.

### `ValueError: Capability token ... is invalid or expired`

The token's TTL has elapsed. Default TTLs of the Python presets: dev=10min, ci=5min, untrusted=2min; `nazelo run` signs its token for `--timeout` plus 60 seconds. Increase with `ttl_seconds` or re-issue the token.

### Backend shows "not found"

Run `nazelo backends` (or `nazelo info`: the two run the same probes and agree)
to see which levels run here. Each `--` carries the reason the probe measured —
a tool missing, or installed and refused (user namespaces restricted, AppArmor)
— and `nazelo run` names that same reason when it refuses a level. A TL1 or TL2
refused for its user namespace names the setting and the fix (see
[When the host forbids user namespaces](#when-the-host-forbids-user-namespaces)).
Install the missing tool:
```bash
# TL1: bwrap (bubblewrap)
sudo apt-get install bubblewrap

# TL2: unshare (usually included with util-linux)
sudo apt-get install util-linux

# TL3: gVisor (runsc)
# See: https://gvisor.dev/docs/user_guide/install/
```

### gVisor where AppArmor restricts user namespaces

Ubuntu restricts unprivileged user namespaces with AppArmor: an opt-in on 23.10,
on by default from 24.04, GitHub's `ubuntu-24.04` runners included. TL3 runs
`runsc --rootless`, which re-executes itself into a user namespace, and under
the restriction that step is refused before anything of the workload starts:

```text
Error executing inside namespace: re-executing self: fork/exec /proc/self/exe: permission denied
```

Check with `sysctl kernel.apparmor_restrict_unprivileged_userns` (`1`:
restricted). naZelo sees it before a run, by starting a trial sandbox
(`probe_tl3()`, `GVisorExecutionBackend.is_available()`, `nazelo backends`),
and a run that meets it anyway is refused with `reason: "isolation_unavailable"`
instead of runsc's exit status 128. Both say the cause and the fix — and blame
AppArmor only when the restriction is on and the kernel answered `permission
denied`: a used-up `user.max_user_namespaces`, a disabled
`kernel.unprivileged_userns_clone` or a seccomp filter each get their own. A run
is classified on runsc's own log, which runsc is handed as a file with no path
(`--log-fd`), never on the stderr it shares with the command: a command that
prints runsc's words and fails keeps its own exit status and output.

**On a host**, load the profile naZelo ships, which takes `runsc`, and only it,
out of the restriction — the shape of the profiles Ubuntu ships for the same
need (`/etc/apparmor.d/1password`, `Discord`):

```bash
readlink -f "$(command -v runsc)"        # the path the profile must name
nazelo apparmor-profile | sudo tee /etc/apparmor.d/runsc >/dev/null
sudo apparmor_parser -r /etc/apparmor.d/runsc
sudo grep '^runsc ' /sys/kernel/security/apparmor/profiles   # runsc (unconfined)
```

AppArmor attaches a profile to the file executed, after links: the profile
names `runsc`'s real path (gVisor's release unpacked in `/usr/local/lib/gvisor`,
linked from `/usr/local/bin`, by default), which `nazelo apparmor-profile`
resolves, `--runsc` given or not. In a profile a path is a pattern — `*`, `?`,
`[]`, `{}` make it match other programs, and `,`, `#`, a space or a line break
end the rule — so a path holding anything but letters, digits and `. _ + - /`,
or one that is not an executable file, is refused with the reason, and nothing
is printed: it is not escaped. `/etc/apparmor.d/` keeps it across reboots. Do not set
`kernel.apparmor_restrict_unprivileged_userns=0` instead: that lifts the
restriction for every program on the machine. The profile itself is
`src/nazelo/apparmor/runsc`; `nazelo.sandbox_api.apparmor_profile()` returns
it.

**In a container**, the host profile does not apply: the container's own
AppArmor profile governs what `runsc` inside it may do, and Docker's default
denies `mount`, so the sandbox does not start under it either. Run the
container under a profile of your own — Docker's default with `userns`,
`mount` and `pivot_root` allowed — loaded on the host and named with
`--security-opt apparmor=<profile>`; the container's seccomp profile must let
those calls through as well. This package ships no such container profile.
naZelo's refusal names the profile confining it when that is
the cause.

CI measures both on `ubuntu-24.04` (`.github/workflows/ci.yml`, job
`tl3-apparmor`): without the profile TL3 is refused with the AppArmor reason;
with it a real TL3 workload runs.

### TL4 (Firecracker) requires kernel + rootfs

TL4 requires a Firecracker kernel, rootfs image, and the `nazelo-guest-agent` embedded in the rootfs:

```bash
# Build rootfs + kernel (includes guest agent) — default amd64
cd firecracker && sudo ./build_alpine_rootfs.sh

# Cross-arch for IoT/Edge targets
sudo ./build_alpine_rootfs.sh --arch aarch64   # RPi 4/5, Jetson Nano
sudo ./build_alpine_rootfs.sh --arch armv7     # RPi 3 32-bit

# Configure
export NAZELO_FIRECRACKER_KERNEL="firecracker/vmlinux"
export NAZELO_FIRECRACKER_ROOTFS="firecracker/rootfs.ext4"
```

The rootfs includes Alpine Linux, `nazelo-guest-agent` (Rust, native `AF_VSOCK` on port 1024), and OpenRC init scripts. See [`firecracker/README.md`](https://github.com/kionowo/nazelo/blob/main/firecracker/README.md) for details on production rootfs (Yocto/Balena).

### `Command timed out after Xs`

The command exceeded the timeout (default 30s). Increase with `--timeout` (CLI) or `ExecutionRequest(timeout=...)` (API).

## Architecture overview

| Aspect | naZelo |
|--------|-------------|
| **Trust model** | 4-tier with named tools (bwrap, unshare, gVisor, Firecracker) |
| **Network control** | Domain-based rules + eBPF enforcement (IPv4 + IPv6 CIDR) |
| **Evidence** | BLAKE3-signed tokens, structured audit logs, pluggable evidence API |
| **Compliance** | Evidence API plugs into any compliance engine |
| **Cross-arch** | `target_arch` field: amd64, aarch64, armv7 — BLAKE3-signed, Docker `--platform` passthrough |
| **Presets** | `for_dev`, `for_ci`, `for_untrusted_code` (critical-systems presets in `nazelo-critical`) |
| **Observability** | Sandbox state files + cgroup metrics (CPU, memory, I/O) |
| **Integration** | Python-native, CLI, any orchestrator |
| **License** | BUSL-1.1 (source-available) → Apache-2.0 on 2030-12-23 |

## Related packages

| Package | Purpose |
|---------|---------|
| `nazelo-critical` | Multi-domain critical-systems sandbox plugin — Ghost PLC, Ghost Chip, serial PTY, CAN bus, Firecracker backends covering ICS/OT, aerospace, automotive, medical, rail, maritime, energy, and identity protocol simulation |
| `litatoli` | Cryptographic evidence engine — signs execution outcomes with BLAKE3 chain-linked audit trails |
| `pimatika` | In-process governance enforcer — judges egress against a signed Workload Permit, emits litatoli-format evidence |
| `pizeli` | The composition — PimaTika decides egress from a signed manifest, naZelo enforces it, Litatoli seals the evidence, correlated by one `run_id` |

## Positioning

```
naZelo          = "I don't trust the code"                          (sandboxed execution)
litatoli        = "I don't trust what the agent claims"             (evidence verification)
nazelo-critical = "I don't trust the critical-systems environment"  (multi-domain industrial protocol isolation)
pimatika        = "I don't trust runtime drift from build intent"   (in-process governance enforcement)
pizeli    = "one command: decided, enforced, sealed"          (the three, composed)
```

## Roadmap

- ~~**UDP/ICMP filtering** — Extend eBPF classifier beyond TCP~~ ✅ **Done** — TCP and UDP destination ports are enforced by the eBPF TC classifier, and non-TCP/UDP traffic (ICMP/SCTP/GRE/ESP, and ICMPv6 outside the control types) is default-denied when an allow-list is attached
- **DNS re-resolution** — Periodic re-resolve for long-running sandboxes
- **Stateful connection tracking** — Track TCP state in eBPF for reply-packet matching
- **Sigstore attestation** — Sign evidence entries with Sigstore/in-toto

## License

Business Source License 1.1 — see [LICENSE](https://github.com/kionowo/nazelo/blob/main/LICENSE). It converts to Apache
License 2.0 (see [LICENSE-APACHE](https://github.com/kionowo/nazelo/blob/main/LICENSE-APACHE)) on 2030-12-23.

**What it does not restrict**: reading the source, building it, running it in
production, auditing it. The single restriction is offering *this code* to third
parties as a hosted sandbox service.

> This package checks no licence of its own. `nazelo.licensing` verifies the
> offline, Ed25519-signed licence tokens of the paid extensions that depend on
> it (`nazelo-critical`; `NAZELO_LICENSE` names where they are; `NAZELO_MOCK_LICENSE` is
> honoured only with `ENVIRONMENT=test`); nothing in this package calls it.
