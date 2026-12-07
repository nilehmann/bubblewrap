#!/usr/bin/env python3
"""Manual test for bwrap --control-socket.

Usage: tests/test-mount-socket.py [path/to/bwrap]   (default: _build/bwrap)

Protocol under test (SOCK_SEQPACKET, NUL-terminated fields):
  request:  bind\0<src>\0<dest>\0   |   ro-bind\0<src>\0<dest>\0
            exec\0<cwd>\0<program>\0<arg>\0...
              fds attached, in this fixed order: stdin, stdout, stderr, the
              write end of a notify pipe; a prefix may be sent, so a notify
              fd comes with all three stdio fds
  reply:    ok\0                    |   error\0<errno>\0<message>\0
  notify:   started\0<pid>\0, then exited\0<code>\0 or killed\0<signal>\0
"""

import errno
import os
import select
import socket
import subprocess
import sys
import tempfile
import time

BWRAP = sys.argv[1] if len(sys.argv) > 1 else "_build/bwrap"


class MountSocket:
    def __init__(self, sock):
        self.sock = sock
        self.sock.settimeout(10)

    def send_raw(self, data, fds=()):
        """Send raw bytes with FDS attached, return (errno, message); errno 0
        means ok."""
        if fds:
            socket.send_fds(self.sock, [data], list(fds))
        else:
            self.sock.send(data)
        reply = self.sock.recv(8192)
        if not reply:
            raise RuntimeError("mount server closed the connection")
        parts = reply.split(b"\0")[:-1]
        if parts == [b"ok"]:
            return 0, ""
        if len(parts) == 3 and parts[0] == b"error":
            return int(parts[1]), parts[2].decode(errors="replace")
        raise RuntimeError(f"malformed reply: {reply!r}")

    def request(self, *fields):
        return self.send_raw(b"".join(f.encode() + b"\0" for f in fields))


class SandboxShell:
    """An sh running inside the sandbox, driven through stdin/stdout."""

    MARK = "__RC__"

    def __init__(self, proc):
        self.proc = proc

    def run(self, cmd):
        self.proc.stdin.write(f"( {cmd} ) 2>&1; echo {self.MARK}$?\n")
        self.proc.stdin.flush()
        out = []
        while True:
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("sandbox shell exited")
            if line.startswith(self.MARK):
                return int(line[len(self.MARK):]), "".join(out)
            out.append(line)


results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail.strip()})" if detail and not ok else ""))


def test_no_host_escape_with_caps(host):
    """Regression: a sandbox holding capabilities in its own userns must not be
    able to reach the host mount namespace through the mount server.

    The mount server keeps an fd to a copy of the host mount namespace (the
    "staging" ns) and is a member of the sandbox userns. Without --unshare-pid
    it is visible in the sandbox's /proc, and with --cap-add ALL the ptrace
    access checks on /proc/PID/{fd,root} pass unless the server is made
    non-dumpable. --dev is deliberately omitted: it makes bwrap create a nested
    userns, which would hide the problem."""
    marker = os.path.join(host, "escape-marker")  # never bound into the sandbox
    with open(marker, "w") as f:
        f.write("host only\n")

    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    proc = subprocess.Popen(
        [BWRAP,
         "--control-socket", str(child.fileno()),
         "--ro-bind", "/usr", "/usr",
         "--symlink", "usr/bin", "/bin",
         "--symlink", "usr/lib", "/lib64",
         "--dev-bind", "/dev/null", "/dev/null",
         "--proc", "/proc",
         "--unshare-user",
         "--unshare-net",
         "--cap-add", "ALL",
         "--die-with-parent",
         "--chdir", "/",
         "sh"],
        pass_fds=[child.fileno()],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    child.close()
    m = MountSocket(parent)
    sh = SandboxShell(proc)

    # Make sure the mount server is up and has handled a request (so it has
    # been through both namespaces) before probing for it.
    err, msg = m.request("ro-bind", os.path.join(host, "ro"), "/mnt/probe")
    check("escape setup: mount server answers", err == 0, msg)

    rc, out = sh.run(f"test -e {marker}")
    check("escape setup: marker not visible in sandbox", rc != 0, out)

    if sh.run("command -v nsenter")[0] != 0:
        print("SKIP  staging mount ns not enterable from sandbox (no nsenter in /usr)")
    else:
        # Enter every mount namespace fd we can see in /proc and look for the
        # host-only marker.
        rc, out = sh.run(
            "for f in /proc/[0-9]*/fd/*; do"
            "  case \"$(readlink $f 2>&1)\" in mnt:*)"
            f"    nsenter --mount=$f test -e {marker} 2>&1 && echo \"ESCAPED via $f\";;"
            "  esac;"
            "done; true")
        check("staging mount ns not enterable from sandbox", "ESCAPED" not in out, out)

    # Same thing through the server's root directory. A request that fails in
    # open_tree_attr leaves the server sitting in the staging ns, so its root
    # is the host's root.
    err, msg = m.request("ro-bind", "/nonexistent/path", "/mnt/missing")
    check("escape setup: failing request -> ENOENT", err == errno.ENOENT, f"{err} {msg}")
    rc, out = sh.run(
        "for d in /proc/[0-9]*; do"
        f"  test -e $d/root{marker} 2>&1 && echo \"ESCAPED via $d/root\";"
        "done; true")
    check("host fs not reachable via /proc/PID/root", "ESCAPED" not in out, out)

    parent.close()
    proc.stdin.close()
    proc.wait(timeout=10)


# Run inside the sandbox: try PTRACE_ATTACH on every visible process that is
# not part of the sandbox's own process tree. argv[1] is a sandbox process that
# must be attachable, to show ptrace works at all. No single quotes: passed in
# a '...' sh string.
PTRACE_PROBE = """
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
PTRACE_ATTACH, PTRACE_DETACH, WALL = 16, 17, 0x40000000

def attach(pid):
    if libc.ptrace(PTRACE_ATTACH, pid, 0, 0) != 0:
        return False
    os.waitpid(pid, WALL)
    libc.ptrace(PTRACE_DETACH, pid, 0, 0)
    return True

def ppid(pid):
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("PPid:"):
                return int(line.split()[1])
    return 0

def mnt_ns(pid):
    try:
        return os.readlink(f"/proc/{pid}/ns/mnt")
    except OSError:
        return None

# Top process of the sandbox: walk up while the parent shares our mount ns.
# The attacher shares our namespaces too, but its parent is the bwrap monitor,
# so it is not below this process.
own_mnt = mnt_ns(os.getpid())
top = os.getpid()
while ppid(top) > 0 and mnt_ns(ppid(top)) == own_mnt:
    top = ppid(top)

def in_sandbox_tree(pid):
    while pid > 0:
        if pid == top:
            return True
        pid = ppid(pid)
    return False

print("CONTROL", "ok" if attach(int(sys.argv[1])) else "failed")
for d in os.listdir("/proc"):
    if not d.isdigit() or int(d) == os.getpid():
        continue
    try:
        if in_sandbox_tree(int(d)):
            continue
    except OSError:
        continue  # exited meanwhile
    if attach(int(d)):
        print("ESCAPED: attached to pid", d)
"""
assert "'" not in PTRACE_PROBE, "PTRACE_PROBE is passed in a '...' sh string"


def test_no_ptrace_into_host_namespaces(host):
    """Regression: the attacher stays in the host pid ns, outside the
    sandbox's seccomp filter, LSM label and --new-session. A sandbox with
    --cap-add ALL and no --unshare-pid can see it, and since both are in the
    same userns, ptrace's capability-subset check passes. Unless the attacher
    is non-dumpable, the sandbox can then make it run arbitrary syscalls with
    none of those restrictions."""
    os.makedirs(os.path.join(host, "ro"), exist_ok=True)

    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    proc = subprocess.Popen(
        [BWRAP,
         "--control-socket", str(child.fileno()),
         "--ro-bind", "/usr", "/usr",
         "--symlink", "usr/bin", "/bin",
         "--symlink", "usr/lib", "/lib64",
         "--proc", "/proc",
         "--unshare-user",
         "--unshare-net",
         "--cap-add", "ALL",
         "--die-with-parent",
         "--chdir", "/",
         "sh"],
        pass_fds=[child.fileno()],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    child.close()
    m = MountSocket(parent)
    sh = SandboxShell(proc)

    # The attacher joins the sandbox's namespaces once setup finishes; a
    # handled request shows it is in place.
    err, msg = m.request("ro-bind", os.path.join(host, "ro"), "/mnt/probe")
    check("ptrace setup: mount server answers", err == 0, msg)

    if sh.run("command -v python3")[0] != 0:
        print("SKIP  attacher not ptraceable from sandbox (no python3 in /usr)")
    else:
        # <&0: an explicit stdin keeps sh from opening /dev/null, absent here
        rc, out = sh.run("sleep 1000 <&0 & ctl=$!; "
                         f"python3 -c '{PTRACE_PROBE}' $ctl; kill $ctl")
        if "CONTROL ok" not in out:
            print(f"SKIP  attacher not ptraceable from sandbox (ptrace unavailable: {out.strip()})")
        else:
            check("attacher not ptraceable from sandbox", "ESCAPED" not in out, out)

    parent.close()
    proc.stdin.close()
    proc.wait(timeout=10)


class Program:
    """A program started with an exec request: its terminal, a fresh pty
    passed as stdin, stdout and stderr (stdin is /dev/null with
    stdin_null), and the read end of its notify pipe (if asked for)."""

    def __init__(self, m, argv, cwd="/", notify=True, stdin_null=False):
        self.notify = None
        self.master, slave = os.openpty()
        stdin = os.open(os.devnull, os.O_RDONLY) if stdin_null else slave
        fds = [stdin, slave, slave]
        if notify:
            self.notify, notify_w = os.pipe()
            fds.append(notify_w)
        request = b"".join(os.fsencode(f) + b"\0" for f in ["exec", cwd, *argv])
        try:
            self.err, self.msg = m.send_raw(request, fds)
        finally:
            for fd in set(fds):
                os.close(fd)

    def notices(self, timeout=10):
        """Read the notify pipe until EOF: [(event, value), ...]."""
        data = b""
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            if left <= 0 or not select.select([self.notify], [], [], left)[0]:
                raise TimeoutError("notify pipe still open")
            chunk = os.read(self.notify, 4096)
            if not chunk:
                break
            data += chunk
        os.close(self.notify)
        fields = data.split(b"\0")[:-1]
        return [(fields[i].decode(), int(fields[i + 1]))
                for i in range(0, len(fields) - 1, 2)]

    def output(self, timeout=10):
        """Everything written to the terminal, once every program holding it
        has exited (the master then reads EIO)."""
        out = b""
        while select.select([self.master], [], [], timeout)[0]:
            try:
                chunk = os.read(self.master, 4096)
            except OSError as e:
                if e.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            out += chunk
        os.close(self.master)
        return out.decode(errors="replace").replace("\r\n", "\n")

    def run(self):
        """(notices, terminal output) once the program has exited."""
        return self.notices(), self.output()


def test_spawner(host):
    """exec requests: programs start in the sandbox with the terminal and
    working directory they are given, and their pid and exit are reported on
    the notify pipe."""
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    proc = subprocess.Popen(
        [BWRAP,
         "--control-socket", str(child.fileno()),
         "--ro-bind", "/usr", "/usr",
         "--symlink", "usr/bin", "/bin",
         "--symlink", "usr/lib", "/lib64",
         "--dev", "/dev",
         "--proc", "/proc",
         "--unshare-all",
         "--die-with-parent",
         "--chdir", "/",
         "sh"],
        pass_fds=[child.fileno()],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    child.close()
    m = MountSocket(parent)
    sh = SandboxShell(proc)

    def attempt(name, fn):
        """Run one test; a hang or a crash fails it instead of the suite."""
        try:
            fn()
        except (TimeoutError, RuntimeError, OSError, ValueError) as e:
            check(name, False, f"{type(e).__name__}: {e}")

    def runs_on_terminal():
        p = Program(m, ["sh", "-c", "echo hello"])
        check("exec replies ok", p.err == 0, p.msg)
        notices, out = p.run()
        check("exec: output on the given terminal", out == "hello\n", out)
        check("exec: started, then exited 0",
              [e for e, _ in notices] == ["started", "exited"] and notices[-1][1] == 0,
              repr(notices))
    attempt("exec on a terminal", runs_on_terminal)

    def started_pid():
        p = Program(m, ["sh", "-c", "echo $$"])
        notices, out = p.run()
        check("exec: started pid is the program's pid in the sandbox",
              notices[:1] == [("started", int(out))], f"{notices!r} {out!r}")
    attempt("exec: started pid", started_pid)

    def in_sandbox():
        rc, want = sh.run("readlink /proc/self/ns/mnt /proc/self/ns/pid /proc/self/ns/user")
        # through a pipe: on a terminal readlink quotes its output
        p = Program(m, ["sh", "-c", "readlink /proc/self/ns/mnt /proc/self/ns/pid "
                                    "/proc/self/ns/user | cat"])
        _, out = p.run()
        check("exec: program shares the sandbox's namespaces", rc == 0 and out == want,
              f"want {want!r} got {out!r}")
    attempt("exec: in the sandbox", in_sandbox)

    def cwd():
        _, out = Program(m, ["pwd"], cwd="/usr").run()
        check("exec: runs in the requested directory", out == "/usr\n", out)
    attempt("exec: cwd", cwd)

    def controlling_terminal():
        # fields 6 and 7 of /proc/PID/stat: session id, controlling tty
        _, out = Program(m, ["sh", "-c", "set -- $(cat /proc/$$/stat); echo $$ $6 $7"]).run()
        pid, sid, tty_nr = out.split()
        check("exec: program leads its own session", pid == sid, out)
        check("exec: terminal is its controlling terminal", tty_nr != "0", out)
    attempt("exec: controlling terminal", controlling_terminal)

    def exit_code():
        notices, _ = Program(m, ["sh", "-c", "exit 7"]).run()
        check("exec: exit code reported", notices[-1:] == [("exited", 7)], repr(notices))
    attempt("exec: exit code", exit_code)

    def killed():
        notices, _ = Program(m, ["sh", "-c", "kill -KILL $$"]).run()
        check("exec: death by signal reported", notices[-1:] == [("killed", 9)], repr(notices))
    attempt("exec: killed", killed)

    def missing_program():
        notices, _ = Program(m, ["/nonexistent/program"]).run()
        check("exec: missing program -> exited 127",
              notices[-1:] == [("exited", 127)], repr(notices))
        notices, _ = Program(m, ["/usr"]).run()  # a directory: EACCES
        check("exec: program not executable -> exited 126",
              notices[-1:] == [("exited", 126)], repr(notices))
    attempt("exec: missing program", missing_program)

    def concurrent():
        # a waits for a line on its terminal while b runs and exits
        a = Program(m, ["sh", "-c", "read line; echo got $line"])
        b = Program(m, ["sh", "-c", "echo b"])
        notices_b, out_b = b.run()
        check("exec: second program runs while the first one waits",
              out_b == "b\n" and notices_b[-1:] == [("exited", 0)], f"{notices_b!r} {out_b!r}")
        os.write(a.master, b"x\n")
        notices_a, out_a = a.run()
        check("exec: first program finishes after", "got x" in out_a
              and notices_a[-1:] == [("exited", 0)], f"{notices_a!r} {out_a!r}")
    attempt("exec: two programs", concurrent)

    def no_notify():
        p = Program(m, ["sh", "-c", "echo no notify"], notify=False)
        check("exec without a notify fd replies ok", p.err == 0, p.msg)
        out = p.output()  # EIO once the program has exited
        check("exec without a notify fd: program runs", out == "no notify\n", out)
    attempt("exec without a notify fd", no_notify)

    def stdin_not_a_tty():
        p = Program(m, ["sh", "-c", "tty; exit 4"], stdin_null=True)
        check("exec with /dev/null stdin replies ok", p.err == 0, p.msg)
        notices, out = p.run()
        check("exec with /dev/null stdin: program runs without a terminal",
              notices[-1:] == [("exited", 4)] and out == "not a tty\n",
              f"{notices!r} {out!r}")
    attempt("exec with a stdin that is not a terminal", stdin_not_a_tty)

    def malformed():
        err, msg = m.send_raw(b"exec\0/\0")
        check("exec without a program -> EBADMSG", err == errno.EBADMSG, f"{err} {msg}")
        err, msg = m.request("exec", "/", "echo", *"abcdefgh")
        check("exec with too many fields -> EBADMSG", err == errno.EBADMSG, f"{err} {msg}")
    attempt("exec: malformed", malformed)

    def dies_with_sandbox():
        p = Program(m, ["sleep", "1000"])
        parent.close()
        proc.stdin.close()
        proc.wait(timeout=10)
        notices = p.notices()  # EOF, rather than a timeout, is the check
        check("exec: program ends with the sandbox (pid ns)",
              not any(e == "exited" for e, _ in notices), repr(notices))
        os.close(p.master)
    attempt("exec: dies with sandbox", dies_with_sandbox)

    if proc.poll() is None:
        parent.close()
        proc.stdin.close()
        proc.wait(timeout=10)


def test_control_socket_rejects_as_pid_1():
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    r = subprocess.run(
        [BWRAP, "--control-socket", str(child.fileno()),
         "--ro-bind", "/usr", "/usr", "--unshare-pid", "--as-pid-1", "true"],
        pass_fds=[child.fileno()], capture_output=True, text=True, timeout=10)
    child.close()
    parent.close()
    check("--control-socket with --as-pid-1 is refused",
          r.returncode != 0 and "--as-pid-1" in r.stderr, r.stderr)


def main():
    host = tempfile.mkdtemp(prefix="bwrap-mount-test-")
    ro_dir = os.path.join(host, "ro")
    rw_dir = os.path.join(host, "rw")
    one_file = os.path.join(host, "file.txt")
    os.mkdir(ro_dir)
    os.mkdir(rw_dir)
    with open(os.path.join(ro_dir, "hello"), "w") as f:
        f.write("from host\n")
    with open(one_file, "w") as f:
        f.write("single file\n")

    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    proc = subprocess.Popen(
        [BWRAP,
         "--control-socket", str(child.fileno()),
         "--ro-bind", "/usr", "/usr",
         "--symlink", "usr/bin", "/bin",
         "--symlink", "usr/lib", "/lib64",
         "--dev", "/dev",
         "--proc", "/proc",
         "--unshare-all",
         "--die-with-parent",
         "--chdir", "/",
         "sh"],
        pass_fds=[child.fileno()],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    )
    child.close()
    m = MountSocket(parent)
    sh = SandboxShell(proc)

    # 1. ro-bind a directory
    err, msg = m.request("ro-bind", ro_dir, "/mnt/ro")
    check("ro-bind replies ok", err == 0, msg)
    rc, out = sh.run("cat /mnt/ro/hello")
    check("ro-bind content visible", rc == 0 and out == "from host\n", out)
    rc, out = sh.run("touch /mnt/ro/new")
    check("ro-bind is read-only", rc != 0 and "Read-only" in out, out)

    # 2. bind a directory, writable, writes reach the host
    err, msg = m.request("bind", rw_dir, "/mnt/rw")
    check("bind replies ok", err == 0, msg)
    rc, out = sh.run("echo written > /mnt/rw/out")
    check("bind is writable", rc == 0, out)
    check("write visible on host", os.path.exists(os.path.join(rw_dir, "out")))

    # 3. nosuid/nodev on both
    rc, out = sh.run("grep ' /mnt/rw ' /proc/self/mountinfo")
    check("bind has nosuid,nodev", rc == 0 and "nosuid" in out and "nodev" in out, out)

    # 4. single file, nested destination with missing parents
    err, msg = m.request("ro-bind", one_file, "/deep/nested/dir/file.txt")
    check("file ro-bind replies ok", err == 0, msg)
    rc, out = sh.run("cat /deep/nested/dir/file.txt")
    check("file content visible", rc == 0 and out == "single file\n", out)
    rc, out = sh.run("test -f /deep/nested/dir/file.txt")
    check("mount point is a file", rc == 0, out)

    # 5. errors that must not kill the server
    err, msg = m.request("ro-bind", "/nonexistent/path", "/mnt/missing")
    check("missing src -> ENOENT", err == errno.ENOENT, f"{err} {msg}")
    err, msg = m.request("frobnicate", ro_dir, "/mnt/x")
    check("unknown command -> EBADMSG", err == errno.EBADMSG, f"{err} {msg}")
    err, msg = m.request("ro-bind", ro_dir, "/mnt/after-errors")
    check("server still works after errors", err == 0, msg)

    # 6. malformed messages (missing fields / missing terminator)
    for name, data in [("too few fields", b"ro-bind\0" + ro_dir.encode() + b"\0"),
                       ("no terminator", b"ro-bind\0" + ro_dir.encode() + b"\0/mnt/y"),
                       ("empty message", b"\0")]:
        try:
            err, msg = m.send_raw(data)
            check(f"malformed ({name}) -> error reply", err != 0, f"{err} {msg}")
        except (RuntimeError, OSError) as e:
            check(f"malformed ({name}) -> error reply", False, f"server died: {e}")
            break

    # 7. closing the socket ends the server, sandbox keeps running
    parent.close()
    rc, out = sh.run("cat /mnt/ro/hello")
    check("sandbox unaffected by socket close", rc == 0, out)

    proc.stdin.close()
    rc = proc.wait(timeout=10)
    check("bwrap exits with the shell's status", rc == 0, f"exit {rc}")

    # 8. sandbox with capabilities can't use the mount server to reach the host
    test_no_host_escape_with_caps(host)

    # 9. ... nor take over the attacher, which lives in the host's net/pid ns
    #    (or the spawner, which shares the sandbox's namespaces)
    test_no_ptrace_into_host_namespaces(host)

    # 10. exec requests and the spawner
    test_spawner(host)
    test_control_socket_rejects_as_pid_1()

    print(f"\n{sum(results)}/{len(results)} passed")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
