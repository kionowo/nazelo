# naZelo 0.1.2

This release adds a short first-run path to the free engine:

```bash
nazelo demo
```

With gVisor installed, the default is a real TL3 run of a fixed echo command
in an empty workspace, as a non-root Linux/WSL2 user. If bubblewrap is already
installed and supported by your host, `nazelo demo --backend bubblewrap`
explicitly chooses the same fixed workload at TL1. This is a different,
lower-isolation boundary; no automatic fallback is allowed.

The demo does not accept a custom command, use a persistent signing key,
grant network access, install tools, change security policy, or append to an
existing evidence chain. A new capability key stays in an isolated child
process; caller credential and passthrough variables are not passed to it.
The normal engine and its signing-key and evidence requirements are unchanged.

The actual output includes the run ID and explicitly reports that evidence
is not sealed. If the specified backend is unavailable, the demo reports the
reason and fails. It is not a network-filter exercise or a certification
of the host.

- Python support remains 3.12, 3.13 and 3.14.
- The [getting-started guide](GETTING-STARTED.md) now puts the demo first;
  the [CLI reference](REFERENCE.md#nazelo-demo) describes its limits.
