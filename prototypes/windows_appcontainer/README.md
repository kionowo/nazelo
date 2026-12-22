# Windows AppContainer prototype

Run this on native Windows with Python 3.12 and MinGW GCC. Build a disposable
fixture outside the naZelo source tree from `worker.c` and `payload.c` in this
directory:

    gcc -municode worker.c -o worker.exe -lws2_32 -ladvapi32
    gcc -shared -o payload.dll payload.c

Run the launcher with a read-only fixture folder and a separate, empty output
folder:

    python launcher.py --read-root <fixture-input> --output-dir <fixture-output>

The launcher creates a unique AppContainer profile with zero declared
capabilities, grants its SID read/execute to the fixture root and files, and
Modify to the output directory. ACL changes target individual paths; reparse
points are refused. Cleanup walks each granted directory tree with links treated
as leaves, removes the SID from each descendant, and fails the run if it cannot
inspect or clean a path. The child starts suspended with an explicit inherited
handle list; its AppContainer token SID is confirmed and the process is assigned
to a Job Object before resume. The Job Object applies a CPU hard cap, a job
memory limit, a monotonic deadline covering the entire process tree, and
kill-on-job-close. Host evidence is written beside the output directory after
cleanup.

The C fixture loads an authored native DLL, creates an output file with a
protected DACL that explicitly retains the AppContainer SID, attempts a write
under the read-only fixture directory, and connects to a live listener on host
loopback. On the latest native Windows run, DLL loading and the protected output
write succeeded, the fixture write was denied, cleanup removed the SID from the
protected file and all other output ACLs, and the loopback connection timed out
(10060). The host listener accepted no connection. The worker's report and the
host's listener observation are separate evidence. This is one local probe, not
proof for every Windows build or network destination.

The AppContainer profile's own Temp directory is granted Modify and recorded in
evidence. This prototype therefore has a private temporary write area in
addition to the requested output directory; the strict read-only policy still
needs a solution for it. Disk quota is not enforced. The prototype does not map
AppContainer to a naZelo trust level and does not consume a PimaTika permit. It
requests deny-all by declaring no AppContainer capabilities, but the probe does
not validate all network destinations. A PimaTika decision cannot map to the
broad `internetClient` capability as a target-specific allow-list; a future
permitted-egress path needs an enforcement mechanism such as Windows Filtering
Platform policy. The production backend must refuse controls it cannot enforce
and let naZelo Trust seal host-collected evidence under the same run ID.