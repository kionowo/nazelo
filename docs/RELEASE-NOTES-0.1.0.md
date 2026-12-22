# naZelo 0.1.0

This is the first pre-1.0 release of naZelo. CLI flags and Python APIs may still change before 1.0.

## What is included

- The `nazelo` command and Python package: run a command under one of four trust levels — TL1 bubblewrap, TL2 Linux namespaces and cgroups, TL3 gVisor, TL4 Firecracker — and record its lifecycle as evidence. The record is sealed into a signed Litatoli chain only when one is configured (`nazelo run --evidence-log`, with the `litatoli` binary — a separate product, not installed with naZelo — and its keys, or a `LitatoliEvidenceRecorder` in Python); otherwise nothing is sealed, and `nazelo run` says so. A run whose evidence cannot be sealed is refused or reported as an error, never as a pass.
- A network namespace per sandbox, with an eBPF egress allow-list for the presets that grant network, and the counters of what it dropped and what it let through.
- Capability tokens signed with a keyed BLAKE3 MAC (`NAZELO_SIGNING_KEY`). The workload never receives the signing key.
- Layer-7 enforcement in a userspace stream proxy (HTTP, TLS, Modbus, S7, MQTT, OPC UA, EtherNet/IP, SLMP, FINS, ADS), applying the per-host policies a governance layer such as naZelo Trust passes it, and sealing each decision as a `sandbox.l7.decision` event. `nazelo run` itself has no L7 option.
- Process governance: `proc:no-spawn` refuses every spawn with a seccomp program; `proc:observe-spawn` also records each refused spawn as `sandbox.process.blocked`.
- Service doors (`service:<port>`): a host service, reached at `127.0.0.1:<port>` from a sandbox that has no network.
- Resource ceilings (`nazelo run --memory-max`, `--cpu`) at TL2 and TL3 and on Windows native TL1, and `nazelo recover` to finish a teardown that could not complete.
- Native TL1 on macOS and Windows (below), and the external-job contract on Linux, Windows and macOS (below).
- A wheel and an sdist, each listed in `SHA256SUMS`.

## The external-job contract (`nazelo.external_job`, v1)

One compile, link or simulation of caller-supplied code — a model's external functions, say — run in isolation, independent of the backend that runs it:

- a fixed `argv`, never given to a shell; `{in:NAME}` and `{out}` are the only substitutions;
- inputs pinned by SHA-256 (a file's bytes, or a directory's tree digest), copied into a staging directory naZelo owns and re-hashed there;
- one fresh output directory, with a SHA-256 manifest of what the job left in it;
- explicit quotas — `wall_seconds`, `cpu_millicores`, `memory_bytes`, `max_processes`, `max_file_bytes`, `disk_bytes`, `max_output_bytes` — each stopping the job at its ceiling while it runs; a quota the lane cannot enforce that way is refused before anything runs (`disk_bytes` on the macOS and Windows native lanes, for one), never dropped or checked afterwards;
- an explicit environment: the lane's base, every variable of it given a value of the job's own, plus the `(name, value)` pairs the job declares in `ExternalJob.env`; no variable is ever read from the host's environment, on any lane;
- published codes: eight refusals before anything runs (`lane_unavailable`, `argv_invalid`, `input_invalid`, `input_digest_mismatch`, `output_dir_not_empty`, `quota_invalid`, `quota_unenforceable`, `env_invalid`) and eleven outcomes, of which only `ok` is valid (`memory_exceeded` and `process_limit_exceeded` among them, read from the cgroup's own counters, so an OOM-killed subprocess is named as such).

On Linux the job runs under TL2, or TL3 with `isolation="tl3"`, behind a fixed in-sandbox supervisor: every write the job makes goes to a size-bounded scratch tmpfs (Landlock confines it at TL2; at TL3, where gVisor has no Landlock, the job runs as `nobody` with no capability), the job sees a fixed environment and nothing of the host's, and what it leaves running is killed before its output is copied out.

On Windows the `linux` lane runs the job in a dedicated WSL2 distro, and on a Mac in a Linux VM under Virtualization.framework, booted per job from a read-only image (amd64 for Intel, arm64 for Apple silicon). Nothing is shared with the host but one exchange channel, the guest detaches whatever the host shares into it and refuses to run otherwise, and the host checks every output file against the guest's SHA-256 manifest before writing it. `python -m nazelo.wsl_guest provision` and `scripts/vz-guest/build.sh` with `python -m nazelo.vz_guest install` / `build-runner` build the guests. See the reference, "External-function job codes".

## Native TL1 on macOS and Windows

TL1 runs natively: under Seatbelt on macOS, under a less-privileged AppContainer with a Job Object and SID-scoped WFP rules on Windows (CPU and memory ceilings, child processes assigned to the job at creation, deny-all networking for IPv4 and IPv6). What each can and cannot enforce is in `docs/NATIVE-EXECUTION.md`; a profile asking for more is refused, not run under less. `nazelo run --argv` passes a command as separate words, which native Windows requires.

## What a run establishes

naZelo records what ran, under which isolation level and with which network policy, and what its network filter dropped. It does not certify the software, model the hardware a simulated peer stands in for, or decide whether the result is safe. A workload's own account of its run is recorded separately from what the enforcer observed.

Sandbox state — what `nazelo recover` reads to finish a teardown — is kept on the host, in `/run/nazelo/sandboxes` for root and `$XDG_STATE_HOME/nazelo/sandboxes` otherwise (`NAZELO_STATE_DIR` overrides), never in the workspace a sandbox can write; `nazelo recover` acts only on state files its own user wrote.

A preset that grants network egress does not run where the egress cannot be enforced: without the eBPF tooling or the privilege it needs, naZelo stops before the workload starts and names what is missing.

Environment governance (`proc:governed`) holds at every trust level: the workload gets the execution floor and the names its permit declares, nothing else of the host's. TL3 starts `runsc` itself in the host's environment, without its secrets, and binds `/usr/libexec` and the include directories read-only so a compiler finds its parts. TL2 and TL3 report how often their ceilings acted (`runtime_config["limit_events"]`: OOM kills, refused forks), read before the cgroup is removed.

## Validation

The CI runs the external-job contract's real tests at TL2 and TL3 in a delegated cgroup, in the WSL2 guest on a Windows runner, in the VZ guest on an Intel macOS runner, and in the arm64 image under QEMU emulation, and native TL1 on macOS (Apple silicon and Intel) and Windows. The hosted Apple-silicon runners offer no nested virtualization: there the runner compiles and signs, the arm64 image installs and matches the host, and VZ itself is not exercised. The arm64 image has not yet booted under Virtualization.framework on real Apple-silicon hardware.

## Requirements

Python 3.12 only (`Requires-Python <3.13,>=3.12`), with `blake3`, `click` and `cryptography` (installed with the package). The `untrusted` preset needs `runsc` (gVisor); on Ubuntu 24.04 and later it also needs the AppArmor profile `nazelo apparmor-profile` prints. It runs with no network and an empty workspace of its own unless `-w` names one. The `dev` and `ci` presets need root (CAP_SYS_ADMIN), bubblewrap, `setpriv`, `clang` with the libbpf headers, `bpftool`, `tc` and `nsenter`, and `ip`, `unshare` and `iptables` (or Docker) to build the sandbox's network namespace; their allow-lists name `pypi.org` and `files.pythonhosted.org`, so `pip install` works inside them, and a name `--allow` adds must resolve from the host or the run is refused before it starts; their workload runs with no capability and is not root: under `sudo` it runs as the user who ran it, in a user namespace of its own, so it cannot read root's files and what it writes in the workspace is that user's (`nobody` when root runs it without `sudo`, with no pseudo-terminal). A TL1 or TL2 workload runs in a PID namespace of its own and cannot create user namespaces unless its profile grants it (`nazelo run --allow-nested-userns`, recorded with the run); a host that forbids user namespaces, or a bubblewrap older than 0.8.0, refuses TL1 and TL2 before anything starts and names the setting to change. A spawn-governed run (`proc:no-spawn`, `proc:observe-spawn`) with egress runs its workload; only the workload's spawns are refused and recorded, not those of naZelo's launch gate. `docs/GETTING-STARTED.md` walks a non-root Ubuntu 24.04 user through all of it.

The external-job contract on Linux also needs Landlock (TL2) and `/usr/bin/python3`; TL3 needs `runsc`. The WSL2 guest needs WSL 2; the VZ guest needs macOS with Xcode's command-line tools and an image of the Mac's architecture.

`nazelo run "…"` does not run its command through a shell: the string is split into words and executed. Write `"sh -c 'a && b'"` for a shell.

## License

The source is available under BUSL-1.1 with the Additional Use Grant in `LICENSE`; the Change Date is 2030-12-23, when it converts to Apache-2.0. Read the license before using or redistributing the software.

## Install

```sh
pip install nazelo
```

or install the wheel attached to the release (`pip install nazelo-0.1.0-py3-none-any.whl`), once it is checked against `SHA256SUMS`.

## Verify a download

```sh
sha256sum -c SHA256SUMS --ignore-missing
```
