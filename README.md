# naZelo

naZelo is a secure execution sandbox. It runs a command under layered isolation
and records exactly what ran, how it ran, and why it was allowed — sealed into
a signed, verifiable Litatoli chain when you give it one (`--evidence-log`, with
the `litatoli` binary installed; without it nothing is sealed, and the run says
so). It is built for developers who need to run AI-generated
code, untrusted code, or auditable dev workflows — and prove afterwards what
happened.

*naZelo* is two words of Lingala, *na zelo*: "in the sand". It is the engine,
the product, and the `nazelo` command.

**Source-available.** Published under the Business Source License 1.1,
converting to Apache-2.0 on 2030-12-23. You may read, build, run in production,
and audit it. The single restriction: you may not offer this code to third
parties as a hosted sandbox service.

## Try it first

![Captured output of a successful naZelo gVisor demo](docs/images/demo-tl3.svg)

*Actual terminal output from a local run of the installed 0.1.2 candidate wheel (WSL2, TL3). Not a sealed evidence chain.*

On Linux or WSL2, with gVisor (`runsc`) already installed, try a real sandbox
execution of a fixed command. With [uv](https://docs.astral.sh/uv/) installed:

```bash
uvx --python 3.12 --from 'nazelo>=0.1.2' nazelo demo
```

Already installed naZelo 0.1.2 or newer? Just run `nazelo demo`. Python 3.12–3.14 are supported. The first installation may download the package; the sandbox workload has no network grant. The demo uses an empty
workspace, a fresh one-use capability signing key and no network grant. It
needs no account, no environment-variable setup and no Litatoli installation.
It reports the selected backend, actual output and the run ID; it does not
claim sealed evidence or test egress filtering. The demo ignores caller credential and passthrough configuration.

Have bubblewrap but not gVisor? Explicitly try the fixed workload at **TL1**:

```bash
uvx --python 3.12 --from 'nazelo>=0.1.2' nazelo demo --backend bubblewrap
```

TL1 is native Linux containment, not the TL3 isolation of the untrusted
preset. naZelo never falls back from TL3 to TL1. If your backend is missing or
the host forbids its user namespaces, the demo stops and tells you why. Nothing
is installed system-wide or configured by the demo. On Ubuntu 24.04+ gVisor
may need the AppArmor profile described in
[Getting Started](https://docs.nazelo.dev/GETTING-STARTED/). This first-run demo
does not bypass host policy; it may require a one-time administrator setup.

## Install

```bash
pip install nazelo
```

Requires Python 3.12, 3.13 or 3.14: `pip` refuses other interpreters. Runtime dependencies: `blake3`, `click` and `cryptography`. The four
trust levels run on Linux. On macOS and Windows, TL1 runs natively (Seatbelt,
AppContainer), and the external-job contract's `linux` lane runs each job in a
Linux guest VM (Virtualization.framework, WSL2): see `docs/NATIVE-EXECUTION.md`
and `docs/REFERENCE.md`.

## Run your own code

```bash
# Generate a persistent capability signing key once and store it securely.
export NAZELO_SIGNING_KEY="$(python3 -c 'import os; print(os.urandom(32).hex())')"

# TL3: gVisor, no network by default.
nazelo run --preset untrusted "echo hello from the sandbox"
```

You will see:

```
hello from the sandbox
run_id: <unique run ID>
evidence: not sealed (no --evidence-log / NAZELO_EVIDENCE_LOG)
```

The normal run and token commands still require your explicitly configured
stable key. Keep it private; do not generate a different one for each
production invocation. Configure Litatoli separately when you need sealed evidence.

### Presets that grant network

`untrusted` runs with no network and an empty workspace of its own, so it needs
nothing beyond `runsc` (gVisor), and no root — and, on Ubuntu 24.04 and later,
the AppArmor profile `nazelo apparmor-profile` prints (see
[Getting Started](https://docs.nazelo.dev/GETTING-STARTED/), which a non-root Ubuntu user can
follow line by line). The command is not run through a shell: write
`"sh -c 'a && b'"` for one. The other two presets grant egress, and naZelo will
not run a workload whose egress it cannot police:

| Preset | Isolation | Network | Also needs |
|---|---|---|---|
| `untrusted` | gVisor (TL3) | none | `runsc` |
| `dev` | bubblewrap (TL1) | egress to `github.com`, `pypi.org`, `files.pythonhosted.org` and the private ranges | root (CAP_SYS_ADMIN); `bwrap`, `setpriv`, `clang` and the libbpf headers, `bpftool`, `tc`, `nsenter`; `ip`, `unshare` and `iptables` (or Docker) for the sandbox's network namespace |
| `ci` | namespaces (TL2) | egress to `github.com`, `gitlab.com`, `pypi.org`, `files.pythonhosted.org`, `registry.npmjs.org` and `crates.io` | the same, and cgroup v2 |

`--allow` adds to a preset's allow-list; a name it adds must resolve from the
host, or the run is refused before it starts.

Run one of those without the tooling or without the privilege and naZelo stops
before it starts, naming which of the two is missing:

```
Error: this profile grants network egress and it cannot be enforced here
[ebpf_privilege_missing]. the eBPF tooling is installed, but this process may
not enter the sandbox's network namespace: that needs CAP_SYS_ADMIN. ...
```

Their workload runs as you, with no capability, in a PID namespace of its own,
and cannot create user namespaces unless `--allow-nested-userns` says so; a host
that forbids user namespaces is refused with the setting to change (see
"Workload identity" in the [Reference](https://docs.nazelo.dev/REFERENCE/#workload-identity)).

`nazelo run` streams the sandboxed command's output and exits with its exit
code. Add `--json` for a structured result.

## Documentation

- **[Getting Started](https://docs.nazelo.dev/GETTING-STARTED/)** — run a command in the sandbox,
  collect its evidence, and verify a signed token.
- **[Reference](https://docs.nazelo.dev/REFERENCE/)** — trust levels, network and L7
  stream-proxy enforcement, seccomp process governance, capability tokens,
  evidence events, configuration, and the full CLI and Python API.
- **[Firecracker rootfs & kernel](https://github.com/kionowo/nazelo/blob/main/firecracker/README.md)** — building the TL4
  microVM artifacts.

Everything published, as a site: <https://docs.nazelo.dev>

PiZeLi — the composition with PimaTika and Litatoli, which adds a signed
egress policy and a sealed evidence chain — is documented on the same site,
under [PiZeLi](https://docs.nazelo.dev/trust/).

## License

Business Source License 1.1 — see [LICENSE](https://github.com/kionowo/nazelo/blob/main/LICENSE). It converts to Apache
License 2.0 (see [LICENSE-APACHE](https://github.com/kionowo/nazelo/blob/main/LICENSE-APACHE)) on 2030-12-23. Both files
are in the wheel and the sdist.
</content>
