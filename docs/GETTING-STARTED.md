# Getting Started with naZelo

This takes you, as an ordinary (non-root) user on **Ubuntu 24.04**, from a fresh
machine to a command running in the sandbox, its evidence, and a verified
capability token. The shell snippets are intended for this Linux setup; the token verification example uses values from your own issued token. The `dev` and `ci`
presets, which grant network and need root, come last. For the full technical
reference, see [REFERENCE.md](REFERENCE.md).

## First try: a fixed workload

If your Linux or WSL2 machine already has gVisor and [uv](https://docs.astral.sh/uv/),
run:

```bash
uvx --python 3.12 --from 'nazelo>=0.1.2' nazelo demo
```

Or install naZelo 0.1.2 or newer and run `nazelo demo`. Python 3.12, 3.13 or 3.14 are supported; substitute the interpreter in the command above if needed. The first package installation can download dependencies; the **sandbox workload** has no network grant. No stable key, account,
project files or Litatoli installation are required. The demo runs only its
fixed command with an empty workspace, no network grant, a fresh capability
key scoped to an isolated child process and no sealed evidence. The demo ignores caller-provided capability/credential environment variables and does not append to an existing evidence chain. A successful demo confirms the selected backend ran the fixed workload; it is not an egress-filter test or a certification of the host.

If bubblewrap is already available instead of gVisor, explicitly choose
`nazelo demo --backend bubblewrap` for the same fixed command at TL1. This is
not the TL3 untrusted preset. Neither choice falls back to the other.
If the selected backend is unavailable, the demo exits unsuccessfully with
the measured reason. It never uses sudo or changes host policy. On a fresh
Ubuntu machine follow sections 1–2 for the one-time setup. For TL1, install `bubblewrap` only if you explicitly want that lower-isolation demonstration; use a host that permits its unprivileged user namespaces. Do not run `nazelo demo` with sudo.

The rest of this guide sets up a stable key and runs **your own** code at TL3.
The normal CLI and sandbox guarantees are unchanged.

## 1. Install naZelo

Ubuntu 24.04 ships Python 3.12, one of the versions naZelo supports (3.12–3.14). Ubuntu does not let `pip` install into the system Python, so
naZelo goes in a virtual environment of its own:

```bash
sudo apt-get update
sudo apt-get install -y python3-venv
python3 -m venv ~/.venvs/nazelo
. ~/.venvs/nazelo/bin/activate
pip install nazelo
```

This installs naZelo's runtime dependencies too: `blake3`, `click` and
`cryptography`. Open a new terminal later and run `. ~/.venvs/nazelo/bin/activate`
again before using `nazelo`.

naZelo installs on Python 3.12–3.14 (so Ubuntu 26.04's Python 3.14 works as well).
On a distribution with another interpreter, use e.g. [uv](https://docs.astral.sh/uv/)
to create the environment: `uv venv --seed -p 3.12 ~/.venvs/nazelo`.

## 2. Install gVisor and naZelo's AppArmor profile

The first preset you will use, `untrusted`, runs the command under gVisor
(`runsc`, trust level 3). Install it from gVisor's signed apt repository:

```bash
sudo apt-get install -y ca-certificates curl gnupg
curl -fsSL https://gvisor.dev/archive.key \
  | sudo gpg --dearmor -o /usr/share/keyrings/gvisor-archive-keyring.gpg
echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
  | sudo tee /etc/apt/sources.list.d/gvisor.list >/dev/null
sudo apt-get update
sudo apt-get install -y runsc
```

Ubuntu 24.04 restricts unprivileged user namespaces through AppArmor, and
`runsc --rootless` needs one. naZelo prints the AppArmor profile that allows it
for this host's `runsc`; load it once:

```bash
nazelo apparmor-profile | sudo tee /etc/apparmor.d/runsc >/dev/null
sudo apparmor_parser -r /etc/apparmor.d/runsc
```

A host where AppArmor does not restrict user namespaces needs no profile:
`sysctl kernel.apparmor_restrict_unprivileged_userns` answers `0`, or that
setting does not exist (WSL 2, Debian). Skip the two commands there.

## 3. Generate a signing key

naZelo signs its capability tokens with a keyed BLAKE3 MAC. Generate one 32-byte
key and export it. Store it like any other secret; every `nazelo` command that
runs or checks a token needs it, and says so if it is missing.

```bash
# 64 hex chars = 32 bytes
export NAZELO_SIGNING_KEY="$(python3 -c 'import os; print(os.urandom(32).hex())')"
```

## 4. Check what this machine can run

```bash
nazelo backends
```

On a stock Ubuntu 24.04 with the steps above, TL3 is `OK`. TL1 and TL2 are
`--` with the reason underneath (Ubuntu's AppArmor restriction refuses an
unprivileged bubblewrap the user namespace it runs a workload in; the line says
so, and that running naZelo as root, section 10, is the way). On a host without
that restriction (WSL 2, Debian), TL1 is `OK` and TL2 is `--` for a reason of
its own: TL2 creates a cgroup, and `/sys/fs/cgroup` is not delegated to your
user (`… is not delegated to uid 1000 — run as root, …`). A TL1, TL2 or TL3 `--`
comes with the reason the probe measured, and what would fix it. TL4 is `--`
with no line beneath it: it needs the `firecracker` binary, `/dev/kvm`,
`/dev/vhost-vsock` and the kernel and rootfs of
[`firecracker/README.md`](https://github.com/kionowo/nazelo/blob/main/firecracker/README.md).
`nazelo info` shows the same answers. Without `NAZELO_SIGNING_KEY` every level
is `--`, and the line says the key is missing.

## 5. Run your first command

```bash
nazelo run --preset untrusted "echo hello from the sandbox"
```

You will see:

```
hello from the sandbox
run_id: 50881a87a1d148e396b12cb2419bc586
evidence: not sealed (no --evidence-log / NAZELO_EVIDENCE_LOG)
```

`nazelo run` streams the sandboxed command's stdout and stderr through to your
terminal, then exits with the same exit code as the sandboxed process. The
`run_id` (a new one for every run) and the evidence line go to stderr. A run
that has no exit status of its own — a timeout, a refused sandbox — exits 255,
and `--json` (section 7) says why in `reason`; when `nazelo` refuses before
anything starts, it prints an `Error:` line and exits 1. `untrusted` runs with **no
network** and gets **an empty workspace of its own**, removed after the run — it
never sees the directory you ran it from. To hand it files, name a directory
with `-w`; it is mounted read-only:

```bash
mkdir -p ~/sketch && printf 'print(6 * 7)\n' > ~/sketch/answer.py
nazelo run --preset untrusted -w ~/sketch "python3 answer.py"
```

## 6. The command is not run through a shell

`nazelo run "…"` splits the string into words the way a shell would, and runs
the first word with the rest as arguments. Nothing else a shell does happens —
no `&&`, `|`, `>`, `*` or `$VAR`:

```bash
nazelo run --preset untrusted "echo a && echo b"     # prints: a && echo b
nazelo run --preset untrusted "sh -c 'echo a && echo b'"   # prints a, then b
```

When you need a pipeline or a redirection, ask for a shell with `sh -c '…'`: it
runs inside the sandbox, under the same confinement.

## 7. See the structured result

Add `--json` when you want to consume the result programmatically:

```bash
nazelo run --preset untrusted --json "python3 -c 'print(42)'"
```

```json
{
  "run_id": "…",
  "exit_code": 0,
  "stdout": "42\n",
  "stderr": "",
  "backend": "sandbox_tl3",
  "verified": true,
  "verification_status": "passed",
  "truncated": false,
  "runtime_config": null,
  "reason": null,
  "evidence": {"sealed": false, "log": null, "failures": []}
}
```

`verified: true` means verification was requested and the command exited 0.
`reason` is set when the run has no exit status of its own (a timeout, a refused
sandbox) — see the [reason codes](REFERENCE.md#cli-reference). `run_id` is the
correlation key stamped into every evidence event for this run.

## 8. Seal the evidence

Every sandbox lifecycle event — create, exec, destroy, and what the network
filter allowed and dropped — is recorded through an evidence recorder. On its
own, `nazelo run` seals nothing, and says so (`evidence: not sealed`). Give it a
Litatoli chain and the `litatoli` binary, and every event of the run is sealed
into a signed, offline-verifiable chain.

Litatoli is a separate product, not installed with naZelo. Install its
`litatoli` binary, then make its two keys once — `litatoli keygen` writes
`~/.config/litatoli/signing.key` and `~/.config/litatoli/ed25519.key`:

```bash
litatoli keygen
export LITATOLI_BINARY=/usr/local/bin/litatoli     # else `litatoli` on PATH
nazelo run --preset untrusted --evidence-log ~/nazelo-evidence.jsonl \
    "echo audited"
```

You will see:

```
audited
run_id: 3f0c9e6b2a8d4f17b5e1c4a9d0e7f263
evidence: sealed into /home/you/nazelo-evidence.jsonl
```

and the chain holds one entry per event (`sandbox.create`, `sandbox.exec`,
`sandbox.destroy`). A run whose start cannot be sealed — no `litatoli` binary,
or no keys — does not run: it prints the recorder's error and
`evidence: NOT sealed into …: sandbox.create`, and exits 255
(`reason: evidence_unsealed` with `--json`). A run with a later event that
could not be sealed exits non-zero even when the command succeeded. Keep the
chain outside any workspace you hand a sandbox.

From Python, pass any object with a `record_sandbox_event` method:

```python
from datetime import datetime, timezone
from pathlib import Path
from nazelo import (
    VerificationResult, SandboxProfile, GVisorExecutionBackend,
    ExecutionRequest, issue_token, new_execution_profile,
)

class MyRecorder:
    def __init__(self):
        self.audit_log = []

    def record_sandbox_event(self, event: str, details: dict) -> VerificationResult:
        self.audit_log.append({"event": event, **details})
        return VerificationResult(
            verified=True, evidence_type=event,
            details=details, timestamp=datetime.now(timezone.utc),
            persisted=True,     # the entry is in the store
        )

workspace = Path.home() / "sketch"
profile = new_execution_profile(SandboxProfile.for_untrusted_code(owner="me"))
recorder = MyRecorder()
backend = GVisorExecutionBackend(
    workspace_path=workspace,
    token=issue_token(profile),
    profile=profile,
    evidence_recorder=recorder,
)
result = backend.execute(ExecutionRequest(command=["python3", "answer.py"], timeout=30))
print(result.stdout, result.verification_status)

for entry in recorder.audit_log:
    print(entry["event"])     # sandbox.create, sandbox.exec, sandbox.destroy
```

A recorder that answers `verified=False` (or raises) for `sandbox.create`
refuses the run; for any later event, the result is `ERROR` and lists it in
`result.evidence_failures`. See the full [event list](REFERENCE.md#evidence-events).

## 9. Verify a capability token

Tokens are signed and time-bounded. Issue one, then verify its signature and TTL
with the fields it printed:

```bash
nazelo token issue --owner ci-bot -t 2 -c exec
# prints a JSON object: sandbox_id, trust_level, capabilities, owner,
# ttl_seconds, issued_at and signature

nazelo token verify <SIGNATURE> -t 2 --owner ci-bot \
    --sandbox-id <SANDBOX_ID> --ttl 300 -c exec --issued-at <ISSUED_AT>
```

A valid token prints `{"valid": true}` and exits 0; a tampered or expired one
prints `{"valid": false}` and exits 1. Every field in the command above — the
sandbox id included — is part of the signed payload, so changing any one of
them breaks the signature.

## 10. The `dev` and `ci` presets: network, and root

`dev` (TL1, bubblewrap) and `ci` (TL2, namespaces and cgroup limits) grant
network egress to an allow-list — `github.com`, `pypi.org`,
`files.pythonhosted.org` (where `pip` downloads what the index names) and the
private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) for `dev`;
`github.com`, `gitlab.com`, `pypi.org`, `files.pythonhosted.org`,
`registry.npmjs.org` and `crates.io` for `ci`. `--allow` adds to it; a name it
adds must resolve from this host, or the run is refused before it starts.
naZelo enforces the allow-list with an eBPF filter in a
network namespace of the sandbox's own, and will not run a workload whose egress
it cannot police. That needs:

- the tools: `bubblewrap`, `clang` and the libbpf headers (to compile the filter),
  `bpftool` (to load it), `tc` and `ip` (iproute2), `nsenter` and `unshare`
  (util-linux), `iptables`;
- root (CAP_SYS_ADMIN): the sandbox's network namespace is joined, and the filter
  attached, by the process that runs it.

```bash
sudo apt-get install -y bubblewrap clang libbpf-dev iproute2 util-linux iptables \
    linux-tools-common "linux-tools-$(uname -r)"
```

On Ubuntu 26.04 `bpftool` is a package of its own: install `bpftool` in place of
the two `linux-tools` packages (a WSL 2 kernel has no `linux-tools-$(uname -r)`
at all).

Run from a project directory — the `dev` and `ci` workspace defaults to the
current directory, mounted read-write — with your virtual environment's
`nazelo` and your signing key passed through `sudo`:

```bash
mkdir -p ~/my-project && cd ~/my-project     # any directory of yours
sudo --preserve-env=NAZELO_SIGNING_KEY "$(command -v nazelo)" \
    run --preset dev "python3 -c 'import urllib.request as u; print(u.urlopen(\"https://pypi.org\").status)'"
```

What changes as root:

- **The workload is you, with no capability.** naZelo runs as root; the
  workload does not. It runs as the user who ran `sudo`, in a user namespace of
  its own, with every capability set empty (the bounding set too) and
  `no_new_privs`: it cannot touch its own filter or forge packets, it cannot
  read root's files, and what it writes in your workspace is yours. Root
  without `sudo` runs it as `nobody` (65534), whose workspace must be writable
  by `nobody`; `NAZELO_WORKLOAD_UID` and `NAZELO_WORKLOAD_GID`, both, name
  another account. See "Workload identity" in the reference.
- **It sees only its own processes, and makes no user namespace.** It runs in a
  PID namespace of its own, so it cannot see or signal your other processes, and
  a timeout ends everything it started. It cannot create user namespaces of its
  own unless you pass `--allow-nested-userns` (Chromium's sandbox, Flatpak or
  Podman inside need them); the run records which.
- **A host that forbids user namespaces refuses TL1 and TL2** before anything
  starts, naming the setting (`user.max_user_namespaces = 0`, say) and the fix.
- **Sandbox state** lives in `/run/nazelo/sandboxes` (as a user, in
  `$XDG_STATE_HOME/nazelo/sandboxes`, by default `~/.local/state/nazelo/sandboxes`;
  `NAZELO_STATE_DIR` overrides both) — never in the workspace. A sandbox whose
  teardown could not finish is listed and finished by
  `sudo "$(command -v nazelo)" recover --list` and `… recover`.
- **Hosts and ranges.** The allow-list never reaches this machine's own
  addresses, nor naZelo's own `10.83.0.0/16`, even inside an allowed range.

Without the tools or the privilege, `nazelo run` stops before anything starts and
names which of the two is missing (`[ebpf_tooling_missing]`,
`[ebpf_privilege_missing]`).

## Next steps

- Trust levels, network rules, L7 stream-proxy enforcement, seccomp process
  governance, the full CLI and Python API → [REFERENCE.md](REFERENCE.md)
- Building the TL4 Firecracker kernel and rootfs →
  [`firecracker/README.md`](https://github.com/kionowo/nazelo/blob/main/firecracker/README.md)
