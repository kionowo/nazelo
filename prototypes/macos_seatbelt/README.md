# macOS Seatbelt prototype (experimental)

This smoke prototype uses `sandbox-exec` with an SBPL `(deny default)` policy. Apple marks `sandbox-exec` deprecated; this does not establish a supported production interface or settle Seatbelt versus Virtualization.framework.

Run on a disposable `macos-15` runner or local Mac:

```sh
clang -Wall -Wextra -Werror worker.c -o worker
clang -dynamiclib -Wall -Wextra -Werror payload.c -o payload.dylib
mkdir -p fixture output
python3 launcher.py --fixture-dir "$PWD/fixture" --output-dir "$PWD/output" \
  --worker "$PWD/worker" --library "$PWD/payload.dylib"
```

The current smoke workflow passed on GitHub Actions `macos-15` (macOS 15.8.3, arm64): the worker loaded the native dylib and wrote to output; the outside write and fork attempts were denied; and the host listener observed no loopback connection. That is one runner and one network probe, not proof of deny-all for every destination or OS release.

This remains a prototype, not a supported production backend. Apple marks `sandbox-exec` deprecated, and its developer support guidance says SBPL is undocumented for third-party products. It has no CPU, memory, or disk quotas, no naZelo TrustLevel mapping, no PimaTika permit projection, and no Litatoli integration. See the naZelo backend matrix before using it as a product security boundary.
