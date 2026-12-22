"""Run inside the sandbox: make host services reachable at 127.0.0.1:<port>.

Usage (argv): ``python3 _door_relay.py <doors-dir> <port> [<port> ...] -- <cmd...>``

For each port, listen on the sandbox's own ``127.0.0.1:<port>`` and relay every
connection to the Unix socket ``<doors-dir>/p<port>.sock``, which the
supervisor serves on the host and connects to the host's ``127.0.0.1:<port>``.
Then run the command and exit with its status.

Self-contained, standard library only: this file is bind-mounted into the
sandbox and run by the sandbox's own ``python3``, where nothing of naZelo is
importable.
"""

import os
import signal
import socket
import subprocess
import sys
import threading

_CHUNK = 65536


def _pump(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            data = src.recv(_CHUNK)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        for s, how in ((dst, socket.SHUT_WR), (src, socket.SHUT_RD)):
            try:
                s.shutdown(how)
            except OSError:
                pass


def _serve(listener: socket.socket, door: str) -> None:
    while True:
        try:
            client, _ = listener.accept()
        except OSError:
            return
        upstream = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            upstream.connect(door)
        except OSError:
            client.close()
            upstream.close()
            continue
        for a, b in ((client, upstream), (upstream, client)):
            threading.Thread(target=_pump, args=(a, b), daemon=True).start()


def main(argv: list) -> int:
    if "--" not in argv:
        sys.stderr.write("nazelo door relay: usage: <doors-dir> <port>... -- <cmd>\n")
        return 2
    sep = argv.index("--")
    head, cmd = argv[:sep], argv[sep + 1:]
    if len(head) < 2 or not cmd:
        sys.stderr.write("nazelo door relay: nothing to relay or nothing to run\n")
        return 2
    doors_dir, ports = head[0], [int(p) for p in head[1:]]

    for port in ports:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind(("127.0.0.1", port))
        except OSError as exc:
            sys.stderr.write(f"nazelo door relay: cannot listen on 127.0.0.1:{port}: {exc}\n")
            return 125
        listener.listen(64)
        door = os.path.join(doors_dir, f"p{port}.sock")
        threading.Thread(target=_serve, args=(listener, door), daemon=True).start()

    child = subprocess.Popen(cmd)

    def _forward(signum, _frame):
        try:
            child.send_signal(signum)
        except ProcessLookupError:
            pass

    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, _forward)
    code = child.wait()
    return code if code >= 0 else 128 - code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
