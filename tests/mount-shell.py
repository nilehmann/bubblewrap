#!/usr/bin/env python3
"""Manually inject mounts into a running bwrap sandbox via --control-socket.

Terminal 1 (sandbox):
    tests/mount-shell.py run                       # bash with a minimal default sandbox
    tests/mount-shell.py run -- --ro-bind / / bash # or your own bwrap arguments

Terminal 2 (inject):
    tests/mount-shell.py ro-bind ~/project /project
    tests/mount-shell.py bind /tmp/scratch /scratch

Malformed requests (sent verbatim, no validation):
    tests/mount-shell.py raw 'bind\0relative\0/x\0'   # backslash escapes: \0 \xff \n ...
    tests/mount-shell.py raw 'bogus'                   # no NUL terminator
    tests/mount-shell.py raw ''                        # empty message
    head -c 100000 /dev/zero | tests/mount-shell.py raw -f -   # message from file/stdin

Environment:
    BWRAP     bwrap binary to run (default: _build/bwrap)
    MOUNT_CTL control socket path (default: $XDG_RUNTIME_DIR/bwrap-mount.sock)
"""

import fcntl
import os
import select
import signal
import socket
import struct
import subprocess
import sys
import termios
import threading

BWRAP = os.environ.get("BWRAP", "_build/bwrap")
CTL = os.environ.get(
    "MOUNT_CTL",
    os.path.join(os.environ.get("XDG_RUNTIME_DIR", "/tmp"), "bwrap-mount.sock"))

DEFAULT_ARGS = [
    "--ro-bind", "/usr", "/usr",
    "--symlink", "usr/bin", "/bin",
    "--symlink", "usr/lib", "/lib64",
    "--dev", "/dev",
    "--proc", "/proc",
    "--tmpfs", "/tmp",
    "--unshare-all",
    "--die-with-parent",
    "--chdir", "/",
    "bash",
]


def recv_packet(sock):
    """Receive one whole SOCK_SEQPACKET message, whatever its size."""
    # block until a message (or EOF) is queued, then ask its exact size:
    # on AF_UNIX non-stream sockets FIONREAD reports the next message's length
    select.select([sock], [], [])
    size = struct.unpack("i", fcntl.ioctl(sock, termios.FIONREAD, b"\0" * 4))[0]
    return sock.recv(max(size, 1))


def peer_closed(sock):
    """True if the peer hung up (as opposed to sending an empty message)."""
    p = select.poll()
    p.register(sock, select.POLLRDHUP)
    return any(ev & (select.POLLRDHUP | select.POLLHUP) for _, ev in p.poll(0))


def forward(listener, server, lock):
    """Relay each control connection's request to bwrap and pass back the reply."""
    while True:
        conn, _ = listener.accept()
        with conn:
            try:
                request = recv_packet(conn)
                # a zero-length read is either an empty message or a client that
                # connected and closed (e.g. the in-use probe); only relay the former
                if not request and peer_closed(conn):
                    continue
                with lock:
                    server.send(request)
                    reply = recv_packet(server)
                if reply:
                    conn.send(reply)
                # empty reply: mount server is gone; closing conn tells the client
            except OSError as e:
                print(f"[mount-shell] relay error: {e}", file=sys.stderr)


def run(bwrap_args):
    if os.path.exists(CTL):
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            probe.connect(CTL)
            sys.exit(f"{CTL} is in use by another mount-shell; set MOUNT_CTL")
        except OSError:
            os.unlink(CTL)  # stale
        finally:
            probe.close()

    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    old_umask = os.umask(0o077)  # control socket only for us
    listener.bind(CTL)
    os.umask(old_umask)
    listener.listen(4)

    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    proc = subprocess.Popen(
        [BWRAP, "--control-socket", str(child.fileno())] + bwrap_args,
        pass_fds=[child.fileno()])
    child.close()

    threading.Thread(target=forward, args=(listener, parent, threading.Lock()),
                     daemon=True).start()
    print(f"[mount-shell] inject with: {sys.argv[0]} ro-bind|bind SRC DEST"
          f"  (control socket {CTL})", file=sys.stderr)

    signal.signal(signal.SIGINT, signal.SIG_IGN)  # Ctrl-C is for the sandboxed shell
    try:
        rc = proc.wait()
    finally:
        listener.close()
        os.unlink(CTL)
    sys.exit(rc)


def connect():
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        sock.connect(CTL)
    except OSError as e:
        sys.exit(f"cannot connect to {CTL}: {e.strerror} (is '{sys.argv[0]} run' running?)")
    return sock


def inject(cmd, src, dest):
    src = os.path.abspath(os.path.expanduser(src))
    if not dest.startswith("/"):
        sys.exit("DEST must be an absolute path inside the sandbox")

    sock = connect()
    sock.send(f"{cmd}\0{src}\0{dest}\0".encode())
    parts = recv_packet(sock).split(b"\0")[:-1]

    if parts == [b"ok"]:
        print(f"{cmd} {src} -> {dest}: ok")
    elif len(parts) == 3 and parts[0] == b"error":
        sys.exit(f"{cmd} {src} -> {dest}: {parts[2].decode(errors='replace')} (errno {parts[1].decode()})")
    elif not parts:
        sys.exit("no reply: the mount server is not running (sandbox exited?)")
    else:
        sys.exit(f"malformed reply: {parts!r}")


def raw(args):
    """Send an arbitrary, unvalidated request and dump the reply."""
    if args[:1] == ["-f"] and len(args) == 2:
        if args[1] == "-":
            request = sys.stdin.buffer.read()
        else:
            with open(args[1], "rb") as f:
                request = f.read()
    elif len(args) == 1:
        # backslash escapes; latin-1 keeps \xNN as the single byte NN
        request = args[0].encode("latin-1", "backslashreplace").decode(
            "unicode_escape").encode("latin-1")
    else:
        sys.exit("usage: raw MSG | raw -f FILE|-")

    sock = connect()
    shown = request if len(request) <= 200 else request[:200] + b"..."
    print(f"sending {len(request)} bytes: {shown!r}")
    sock.send(request)
    reply = recv_packet(sock)
    if not reply:
        sys.exit("no reply: the mount server is not running (sandbox exited?)")
    print(f"reply {len(reply)} bytes: {reply!r}")


def main():
    args = sys.argv[1:]
    if args[:1] == ["run"]:
        rest = args[1:]
        if rest[:1] == ["--"]:
            rest = rest[1:]
        run(rest or DEFAULT_ARGS)
    elif len(args) == 3 and args[0] in ("bind", "ro-bind"):
        inject(*args)
    elif args[:1] == ["raw"]:
        raw(args[1:])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
