# naZelo documentation

The naZelo family: a sandbox that runs code you do not fully trust, a policy
that decides what it may reach, and a signed chain that proves what happened.

Everything here is for someone **using** it — running a workload, integrating
the engine, or verifying evidence it produced. Sealing that evidence into a
signed chain needs Litatoli, a separate product that is not installed with
naZelo: without it naZelo runs and isolates as described, and says that
nothing was sealed.

## naZelo — the engine

naZelo runs a command under layered isolation and produces signed, verifiable
evidence of exactly what ran, how it ran, and why it was allowed.

- **[Getting started](GETTING-STARTED.md)** — from a fresh install to a
  command in the sandbox, its evidence collected and a token verified
- **[Reference](REFERENCE.md)** — trust levels, presets, network and L7
  stream-proxy enforcement, seccomp process governance, capability tokens,
  evidence events, configuration, the full CLI and Python API, the security
  model and its limits
- **[Native execution](NATIVE-EXECUTION.md)** — TL1 on macOS (Seatbelt) and
  Windows (AppContainer): what it enforces, and the gaps still open
- **[Release notes 0.1.0](RELEASE-NOTES-0.1.0.md)** — what this release contains

## naZelo Trust — the composition

Three engines, one guarantee: PimaTika decides egress from a signed manifest,
naZelo enforces the decision, Litatoli seals the evidence — one command,
correlated by one `run_id`.

- **[naZelo Trust](trust/index.md)** — start here: one command that isolates,
  decides and seals, and is free
- **[Installing](trust/INSTALL.md)** · **[Getting
  started](trust/GETTING-STARTED.md)** · **[The conclusive
  test](trust/CONCLUSIVE-TEST.md)**
- **[Operating limits](trust/OPERATING-LIMITS.md)** — read this before
  trusting a result: `enforced` is not `attested`, and TLS hides things
- **[Disclosure policy](trust/DISCLOSURE-POLICY.md)** — what leaves the
  machine, your choice, safe by default

## Where the guarantee stops

Both products say so in their own words, and both are worth reading before you
rely on either. naZelo enforces at the node; it cannot attest what a guest
kernel did to itself. naZelo Trust correlates three engines; `enforced` and
`attested` are different claims.

- **[naZelo — security model and limitations](REFERENCE.md#security-model)**
- **[naZelo Trust — operating limits](trust/OPERATING-LIMITS.md)**
- **[Evidence contract](trust/EVIDENCE-CONTRACT.md)** — the canonical model of
  what naZelo Trust proves
- **[Integration contract](trust/INTEGRATION-CONTRACT.md)** — what the three
  engines guarantee together, what they need, and what they do not do

## Beside the code

These ship with the source, because they are about building it:

- **[Firecracker rootfs and kernel](https://github.com/kionowo/nazelo/blob/main/firecracker/README.md)**
  — building the TL4 microVM artifacts

## Licences

naZelo and naZelo Trust are **source-available**, not open source: Business
Source License 1.1, converting to Apache-2.0 on **2030-12-23**. You may read,
build, run in production and audit them; you may not offer them to a third
party as a hosted service.

The critical-domain packages — `nazelo-critical` and `nazelo-trust-critical`,
which add simulated protocol peers — are proprietary and documented with the
package.

For alternative arrangements: <support@nazelo.dev>

---

Questions and issues: <https://github.com/kionowo/nazelo/issues>
