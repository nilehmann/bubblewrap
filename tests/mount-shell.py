#!/usr/bin/env python3
"""Manually inject mounts into a running bwrap sandbox via --control-socket.

Terminal 1 (sandbox):
    tests/mount-shell.py run                       # bash with a minimal default sandbox
    tests/mount-shell.py run -- --ro-bind / / bash # or your own bwrap arguments

Terminal 2 (inject):
    tests/mount-shell.py ro-bind ~/project /project
    tests/mount-shell.py bind /tmp/scratch /scratch

Run a program in the sandbox (sends "exec\0CWD\0FIELD...\0": CWD is our
current directory, FIELDs are sent verbatim). The fds attached are, in this
fixed order, the program's stdin, stdout and stderr, then the write end of a
notify pipe. Each --fd N (0, 1 or 2) passes our fd N as the program's fd N;
the ones not given are /dev/null. The spawner writes "started\0PID\0"
to it once the program runs (we print PID, the program's pid inside the
sandbox), then "exited\0CODE\0" or "killed\0SIGNAL\0" when it ends, and
closes it; we exit with CODE, or 128+SIGNAL:
    tests/mount-shell.py exec -- sh -c 'sleep 5'                # stdio on /dev/null
    tests/mount-shell.py exec --fd 1 -- ls                      # only our stdout
    tests/mount-shell.py exec --fd 0 --fd 1 --fd 2 -- htop      # this terminal
When fd 0 is attached and is a terminal we lead the session of, we let go of
it first, so the program can make it its controlling terminal: run this as
the command of a new pane or window for that.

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


MAX_FDS = 4  # an exec request carries stdin, stdout and stderr, then a notify pipe


def next_packet_size(sock):
    # block until a message (or EOF) is queued, then ask its exact size:
    # on AF_UNIX non-stream sockets FIONREAD reports the next message's length
    select.select([sock], [], [])
    return struct.unpack("i", fcntl.ioctl(sock, termios.FIONREAD, b"\0" * 4))[0]


def recv_packet(sock):
    """Receive one whole SOCK_SEQPACKET message, whatever its size."""
    return sock.recv(max(next_packet_size(sock), 1))


def recv_packet_fds(sock):
    """Like recv_packet, also returning the fds attached to the message."""
    data, fds, flags, _ = socket.recv_fds(sock, max(next_packet_size(sock), 1), MAX_FDS)
    if flags & socket.MSG_CTRUNC:
        for fd in fds:
            os.close(fd)
        raise OSError("too many fds attached to a message")
    return data, fds


def send_packet_fds(sock, data, fds):
    """Send DATA with FDS attached, then close our copies of FDS."""
    try:
        if fds:
            socket.send_fds(sock, [data], fds)
        else:
            sock.send(data)
    finally:
        for fd in fds:
            os.close(fd)


def peer_closed(sock):
    """True if the peer hung up (as opposed to sending an empty message)."""
    p = select.poll()
    p.register(sock, select.POLLRDHUP)
    return any(ev & (select.POLLRDHUP | select.POLLHUP) for _, ev in p.poll(0))


def forward(listener, server, lock):
    """Relay each control connection's request to bwrap and pass back the reply,
    with any fds attached to either."""
    while True:
        conn, _ = listener.accept()
        with conn:
            try:
                request, fds = recv_packet_fds(conn)
                # a zero-length read is either an empty message or a client that
                # connected and closed (e.g. the in-use probe); only relay the former
                if not request and not fds and peer_closed(conn):
                    continue
                with lock:
                    send_packet_fds(server, request, fds)
                    reply, reply_fds = recv_packet_fds(server)
                if reply:
                    send_packet_fds(conn, reply, reply_fds)
                else:
                    for fd in reply_fds:
                        os.close(fd)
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
    print(f"[mount-shell] inject with: {sys.argv[0]} ro-bind|bind SRC DEST, or exec CMD..."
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


def give_up_terminal():
    """If we lead the session that owns our terminal, detach the session from it,
    so the sandboxed program can make it its controlling terminal."""
    if os.getsid(0) != os.getpid() or not os.isatty(0):
        print("[mount-shell] not the terminal's session leader: the program gets "
              "the terminal's fds but cannot make it its controlling terminal",
              file=sys.stderr)
        return
    # As session leader, TIOCNOTTY sends SIGHUP to the foreground group: us.
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    fcntl.ioctl(0, termios.TIOCNOTTY)


def notices(f):
    """Yield each "EVENT\0VALUE\0" notice from the notify pipe as it arrives,
    until EOF."""
    buf = b""
    while chunk := f.read(64):
        buf += chunk
        while buf.count(b"\0") >= 2:
            event, value, buf = buf.split(b"\0", 2)
            if not value.isdigit():
                sys.exit(f"malformed notice: {[event, value]!r}")
            yield event, int(value)
    if buf:
        sys.exit(f"truncated notice: {buf!r}")


def wait_exit(fd):
    """Follow the spawner's notices: "started\0PID\0" (we print PID), then
    "exited\0CODE\0" or "killed\0SIGNAL\0", which is the last. Return the
    exit code to use: CODE, or 128+SIGNAL."""
    with open(fd, "rb", buffering=0) as f:
        it = notices(f)
        match next(it, None):
            case None:
                sys.exit("not started: the spawner closed the pipe without a notice")
            case (b"started", pid):
                print(f"[mount-shell] started: pid {pid} in the sandbox", file=sys.stderr)
            case notice:
                sys.exit(f"expected a started notice, got {notice!r}")
        match next(it, None):
            case None:
                sys.exit("lost: the spawner closed the pipe without an exit notice")
            case (b"exited", code):
                return code
            case (b"killed", n):
                name = signal.strsignal(n) or f"signal {n}"
                print(f"[mount-shell] killed: {name}", file=sys.stderr)
                return 128 + n
            case notice:
                sys.exit(f"expected an exit notice, got {notice!r}")


def exec_(args):
    """Ask the sandbox to run FIELDS with the fds given with --fd as the same
    fds of the program (/dev/null for the rest) and a notify pipe, then wait for
    the program to finish and exit with its status."""
    usage = "usage: exec [--fd 0|1|2]... [--] FIELD..."
    fds = []
    while args[:1] == ["--fd"]:
        if len(args) < 2 or args[1] not in ("0", "1", "2"):
            sys.exit(usage)
        fds.append(int(args[1]))
        args = args[2:]
    fields = args[1:] if args[:1] == ["--"] else args
    if not fields:
        sys.exit(usage)
    request = b"\0".join(os.fsencode(f) for f in ["exec", os.getcwd(), *fields]) + b"\0"

    sock = connect()
    if 0 in fds:
        give_up_terminal()
    devnull = os.open(os.devnull, os.O_RDWR)
    notify_r, notify_w = os.pipe()
    try:
        # fixed order: stdin, stdout, stderr, notify; /dev/null for any not given
        stdio = [n if n in fds else devnull for n in range(3)]
        socket.send_fds(sock, [request], [*stdio, notify_w])
    finally:
        os.close(devnull)
        os.close(notify_w)  # the spawner holds the only write end: EOF when it closes
    parts = recv_packet(sock).split(b"\0")[:-1]

    if parts == [b"ok"]:
        sys.exit(wait_exit(notify_r))
    os.close(notify_r)
    if len(parts) == 3 and parts[0] == b"error":
        sys.exit(f"exec {' '.join(fields)}: {parts[2].decode(errors='replace')} "
                 f"(errno {parts[1].decode()})")
    if not parts:
        sys.exit("no reply: the control server is not running (sandbox exited?)")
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
    elif args[:1] == ["exec"]:
        exec_(args[1:])
    elif args[:1] == ["raw"]:
        raw(args[1:])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
