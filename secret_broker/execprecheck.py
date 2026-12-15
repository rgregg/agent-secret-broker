"""Before asking anyone about a remote command: does the server accept this key for this account? (design:
docs/proposals/approval-options.md, 9.3.)

SSH public-key authentication has a query step (RFC 4252, section 7). The client offers the public key without a
signature, and the server answers SSH_MSG_USERAUTH_PK_OK only if that key is authorized for that user. Stock OpenSSH
makes that query before it asks its agent to sign. So the broker runs `ssh` with the same fixed options as a real run,
against the pinned host key, through a PRIVATE agent that lists the login key's PUBLIC half and refuses every sign
request:

  - the agent receives a sign request -> the server answered PK_OK -> `accepted`. The agent refuses, so no signature
    exists, no login happens and no command runs (the agent holds no private key at all);
  - ssh ends with "Permission denied" and no sign request reached the agent -> `rejected`;
  - anything else -> `unknown` (the request goes on to the human; a failure after approval is reported then).

The server logs one failed publickey attempt per check (it counts toward MaxAuthTries and fail2ban), so results are
cached by the caller. Everything that touches the system is injectable for tests.
"""
import os
import shutil
import socket
import struct
import subprocess
import tempfile
import threading

from . import execrun

RESULTS = ("accepted", "rejected", "unknown")
_FAILURE, _REQUEST_IDENTITIES, _IDENTITIES_ANSWER, _SIGN_REQUEST, _SUCCESS, _EXTENSION = 5, 11, 12, 13, 6, 27
WALL_TIMEOUT_S = 20
STDERR_CAP = 16384          # what ssh may write to stderr before it is stopped: a hostile banner cannot fill memory


def _s(b):
    return struct.pack(">I", len(b)) + b


class RefusingAgent:
    """An ssh-agent on a unix socket that offers one public key and answers every sign request with a failure. It
    records that a sign request arrived (that is the answer the check wants). It never holds a private key."""

    def __init__(self, path, public_blob):
        self.path, self._blob = path, public_blob
        self.sign_requested = threading.Event()
        self.signatures = 0                     # always 0: asserted by the tests
        self._sock = socket.socket(socket.AF_UNIX)
        # never os.umask: it is process-wide, and other threads create files meanwhile (review M4). The socket is
        # made inside a fresh 0700 directory, so nobody else can reach it before this chmod.
        self._sock.bind(path)
        os.chmod(path, 0o600)
        self._sock.listen(4)
        self._sock.settimeout(0.2)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=self._conn, args=(conn,), daemon=True).start()

    def _read(self, conn, n):
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return None
            buf += chunk
        return buf

    def _conn(self, conn):
        conn.settimeout(WALL_TIMEOUT_S)
        try:
            while True:
                head = self._read(conn, 4)
                if head is None:
                    return
                n = struct.unpack(">I", head)[0]
                if not 0 < n <= 256 * 1024:
                    return
                msg = self._read(conn, n)
                if msg is None:
                    return
                if msg[0] == _REQUEST_IDENTITIES:
                    reply = bytes([_IDENTITIES_ANSWER]) + struct.pack(">I", 1) + _s(self._blob) + _s(b"asb-precheck")
                elif msg[0] == _SIGN_REQUEST:
                    self.sign_requested.set()   # the server said PK_OK for this key and account
                    reply = bytes([_FAILURE])
                elif msg[0] == _EXTENSION:
                    reply = bytes([_SUCCESS])   # session-bind: accepted and ignored
                else:
                    reply = bytes([_FAILURE])
                conn.sendall(_s(reply))
        except (OSError, struct.error):
            return
        finally:
            conn.close()

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(2)


def check(spec, public_blob, known_hosts_lines, cfg, *, connect_ip=None, workdir_base=None, popen=subprocess.Popen,
          wall_timeout=WALL_TIMEOUT_S):
    """Is `public_blob` (the login key's public key blob) accepted for spec["user"] on spec["host"]:spec["port"]?
    -> (result, detail): result in RESULTS; detail is a fixed word (`pk_ok`, `permission_denied`, `no_ssh`,
    `host_not_pinned`, `ssh_failed`, `timeout`, `internal`). Never raises."""
    if not known_hosts_lines:
        return "unknown", "host_not_pinned"
    ssh = execrun._binary(cfg, "ssh")
    if not ssh:
        return "unknown", "no_ssh"
    workdir, agent, proc = None, None, None
    try:
        if workdir_base:
            os.makedirs(workdir_base, mode=0o700, exist_ok=True)
        workdir = tempfile.mkdtemp(prefix="p-", dir=workdir_base)
        if len(os.path.join(workdir, "a")) > execrun._SOCK_MAX:
            shutil.rmtree(workdir, ignore_errors=True)
            workdir = tempfile.mkdtemp(prefix="asbp-")
        os.chmod(workdir, 0o700)
        sock, known = os.path.join(workdir, "a"), os.path.join(workdir, "known_hosts")
        fd = os.open(known, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(known_hosts_lines) + "\n")
        agent = RefusingAgent(sock, public_blob)
        env = {**execrun._minimal_env(workdir), "SSH_AUTH_SOCK": sock}
        argv = ([ssh] + [o.format(known_hosts=known) for o in execrun.FIXED_OPTIONS]
                + (["-o", f"HostName={connect_ip}", "-o", f"HostKeyAlias={execrun._known_name(spec)}"]
                   if connect_ip else [])
                + ["-N", "-l", spec["user"], "-p", str(spec["port"]), "--", spec["host"]])   # -N: never a session
        try:
            proc = popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        except FileNotFoundError:
            return "unknown", "no_ssh"
        err = execrun._Capped(proc.stderr, STDERR_CAP, proc.kill)     # bounded, unlike communicate() (S10)
        try:
            proc.wait(timeout=wall_timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(5)
            err.thread.join(2)
            return ("accepted", "pk_ok") if agent.sign_requested.is_set() else ("unknown", "timeout")
        err.thread.join(2)
        if agent.sign_requested.is_set():
            return "accepted", "pk_ok"
        if err.over:
            return "unknown", "ssh_failed"
        text = bytes(err.buf).decode("utf-8", "replace")
        if proc.returncode == 255 and execrun._AUTH.search(text) and not execrun._MISMATCH.search(text):
            return "rejected", "permission_denied"
        return "unknown", "ssh_failed"
    except Exception:  # noqa: BLE001 -- a check that cannot run says "unknown" and the human is asked as before
        return "unknown", "internal"
    finally:
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
                proc.wait(5)
            except (OSError, subprocess.SubprocessError):
                pass
        if agent is not None:
            agent.close()
        if workdir:
            shutil.rmtree(workdir, ignore_errors=True)
