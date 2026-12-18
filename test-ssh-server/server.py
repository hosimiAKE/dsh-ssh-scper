#!/usr/bin/env python3
"""
Self-contained local SSH/SFTP test harness for an ssh2-based Node plugin.

This is a *test double*, not a real SSH server: it listens on 127.0.0.1 only,
uses an obviously fake password, and executes commands with the current user's
privileges. NEVER expose it on a non-loopback interface.

Features
--------
* Password auth (tester / test-pass-123) and Ed25519 public-key auth (keyuser).
* Persistent Ed25519 host key (falls back to RSA if Ed25519 is unavailable).
* Prints the OpenSSH-style SHA256 host-key fingerprint at startup and writes it
  to <dir>/host_key_fingerprint.txt for automated clients.
* exec requests run through Git-for-Windows bash if present, otherwise
  PowerShell (detected at startup and reported).
* SFTP subsystem (paramiko SFTPServer + custom SFTPServerInterface) confined to
  a workspace directory; path traversal is rejected.  The SFTP namespace uses the
  same absolute forward-slash Windows paths as the exec shell, so
  ``realpath(".")`` == the workspace path that shell commands see
  (``C:/Users/.../workspace``); shell ``pwd`` is shimmed to ``pwd -W`` to match.
* PTY flags (`pty-req`, window changes) are accepted for exec channels, with
  stderr merged into the channel. No OS-level ConPTY/POSIX PTY is allocated;
  direct interactive `shell` channels are not implemented (see README).
* Clean shutdown on Ctrl+C (also supports --shutdown-file for automation).

Usage:
    .venv\\Scripts\\python.exe server.py [--port 2222]

Requires: paramiko (and its cryptography dependency).
"""

from __future__ import annotations

import argparse
import base64
import errno
import hashlib
import logging
import os
import posixpath
import queue
import re
import shutil
import signal
import socket
import stat as statmod
import subprocess
import sys
import threading
import time
import traceback

import paramiko

HOST = "127.0.0.1"  # hard-coded: loopback only, never change this.

TEST_USER = "tester"
TEST_PASSWORD = "test-pass-123"
KEY_USER = "keyuser"

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------


def log(msg: str) -> None:
    print("[server %s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def fingerprint_sha256(key: paramiko.PKey) -> str:
    """OpenSSH-style fingerprint: SHA256:<base64(sha256(public key blob))>."""
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def ensure_ed25519_host_key(path: str) -> paramiko.PKey:
    """Load the persistent host key, generating an Ed25519 one on first run.

    Falls back to RSA only if Ed25519 cannot be created/loaded.
    """
    if os.path.isfile(path):
        try:
            return paramiko.Ed25519Key.from_private_key_file(path)
        except Exception:
            try:
                return paramiko.RSAKey.from_private_key_file(path)
            except Exception as exc:  # pragma: no cover - corrupt key file
                raise SystemExit(
                    "host key %r exists but cannot be loaded: %s" % (path, exc)
                )
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519

        priv = ed25519.Ed25519PrivateKey.generate()
        pem = priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
        with open(path, "wb") as fh:
            fh.write(pem)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return paramiko.Ed25519Key.from_private_key_file(path)
    except Exception as exc:
        log("Ed25519 host key generation failed (%s); falling back to RSA 2048" % exc)
        key = paramiko.RSAKey.generate(2048)
        key.write_private_key_file(path)
        return key


def ensure_ed25519_client_key(path: str) -> paramiko.PKey:
    """Load/generate the test client key in OpenSSH private-key format."""
    if os.path.isfile(path):
        try:
            return paramiko.Ed25519Key.from_private_key_file(path)
        except Exception:
            try:
                return paramiko.RSAKey.from_private_key_file(path)
            except Exception:
                # regenerate a broken key file instead of failing the harness
                log("client key %r unreadable; regenerating" % path)
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519

        priv = ed25519.Ed25519PrivateKey.generate()
        pem = priv.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        )
        with open(path, "wb") as fh:
            fh.write(pem)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        return paramiko.Ed25519Key.from_private_key_file(path)
    except Exception as exc:
        log("Ed25519 client key generation failed (%s); falling back to RSA 2048" % exc)
        key = paramiko.RSAKey.generate(2048)
        key.write_private_key_file(path)
        return key


def write_authorized_keys(path: str, key: paramiko.PKey, comment: str = "ssh-test-harness") -> None:
    line = "%s %s %s\n" % (key.get_name(), key.get_base64(), comment)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(line)


# ---------------------------------------------------------------------------
# SFTP: workspace-confined interface
# ---------------------------------------------------------------------------


class HarnessSFTPHandle(paramiko.SFTPHandle):
    """File handle exposing fstat/chattr on top of the standard read/write files."""

    def stat(self):
        try:
            if self.readfile is not None:
                return paramiko.SFTPAttributes.from_stat(os.fstat(self.readfile.fileno()))
            if self.writefile is not None:
                return paramiko.SFTPAttributes.from_stat(os.fstat(self.writefile.fileno()))
            return paramiko.SFTPServer.convert_errno(errno.EBADF)
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)

    def chattr(self, attr):
        try:
            fobj = self.readfile or self.writefile
            if fobj is None:
                return paramiko.SFTPServer.convert_errno(errno.EBADF)
            fd = fobj.fileno()
            if attr.st_mode is not None:
                os.chmod(fd, statmod.S_IMODE(attr.st_mode))
            if attr.st_uid is not None or attr.st_gid is not None:
                pass  # ownership changes are not supported on Windows
            if attr.st_atime is not None or attr.st_mtime is not None:
                os.utime(fd, (attr.st_atime, attr.st_mtime))
            return paramiko.SFTP_OK
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)


class WorkspaceSFTPInterface(paramiko.SFTPServerInterface):
    """SFTPServerInterface whose root is a single directory.

    Namespace: the SFTP namespace uses the *same absolute paths* as the exec
    shell.  ``realpath(".")`` returns the workspace as a forward-slash Windows
    absolute path (e.g. ``C:/Users/me/project/workspace``), which both Git bash
    and Windows Python accept.  Accepted path forms are:

    * the absolute Windows workspace form and anything below it,
      e.g. ``C:/Users/me/project/workspace/hello.txt``;
    * legacy ``/``-rooted paths, which are mapped into the workspace,
      e.g. ``/hello.txt`` -> ``<workspace>/hello.txt``;
    * plain relative paths, e.g. ``hello.txt`` or ``./sub/x``.

    ``..`` is never allowed to climb above the workspace root, and absolute
    paths (drive-letter or otherwise) outside the workspace are rejected with
    SFTP_PERMISSION_DENIED.
    """

    def __init__(self, server, root, *args, **kwargs):
        super().__init__(server, *args, **kwargs)
        self.root = os.path.abspath(root)
        self.root_win = self.root.replace("\\", "/")
        if len(self.root_win) > 3:  # keep a bare "C:/" intact
            self.root_win = self.root_win.rstrip("/")
        self._root_cmp = self.root_win.lower()
        self._root_norm = os.path.normcase(self.root)
        self._root_real = os.path.normcase(os.path.realpath(self.root))

    # -- path handling ------------------------------------------------------

    @staticmethod
    def _win_absolute(path):
        """Return 'C:/foo/bar' for drive-letter paths, else None."""
        match = re.match(r"^([A-Za-z]):(.*)$", path)
        if not match:
            return None
        drive = match.group(1).upper()
        rest = match.group(2)
        if rest.startswith("/"):
            rest = rest[1:]
        return drive + ":/" + rest

    def _relative_parts(self, path):
        """Resolve a client path to workspace-relative components.

        Raises paramiko.SFTPError(SFTP_PERMISSION_DENIED) for traversal or for
        absolute paths outside the workspace.
        """
        if path is None:
            path = "."
        raw = str(path)
        if "\x00" in raw:
            raise paramiko.SFTPError(
                paramiko.SFTP_PERMISSION_DENIED, "NUL byte in path"
            )
        posix = raw.replace("\\", "/")
        # Tolerate a client that prepends '/' to a Windows absolute path:
        # "/C:/Users/..." -> "C:/Users/...".
        if re.match(r"^/[A-Za-z]:/", posix):
            posix = posix[1:]

        win = self._win_absolute(posix)
        if win is not None:
            lowered = win.lower()
            if lowered == self._root_cmp:
                rel = ""
            elif lowered.startswith(self._root_cmp + "/"):
                rel = win[len(self._root_cmp) + 1 :]
            else:
                raise paramiko.SFTPError(
                    paramiko.SFTP_PERMISSION_DENIED,
                    "absolute path is outside the workspace: %s" % win,
                )
        elif posix.startswith("/"):
            # Legacy "/"-rooted namespace: map into the workspace.
            rel = posix[1:]
        else:
            rel = posix

        parts = []
        for seg in rel.split("/"):
            if seg in ("", "."):
                continue
            if seg == "..":
                if not parts:
                    raise paramiko.SFTPError(
                        paramiko.SFTP_PERMISSION_DENIED,
                        "path traverses above the SFTP root",
                    )
                parts.pop()
                continue
            if ":" in seg:
                raise paramiko.SFTPError(
                    paramiko.SFTP_PERMISSION_DENIED,
                    "colon in path segment is not allowed",
                )
            parts.append(seg)
        return parts

    def _display(self, parts):
        """Canonical forward-slash Windows path for a workspace-relative path."""
        return posixpath.join(self.root_win, *parts) if parts else self.root_win

    def _resolve(self, path):
        """Map a client path to (real Windows path, canonical display path)."""
        parts = self._relative_parts(path)
        real = os.path.join(self.root, *parts) if parts else self.root
        norm = os.path.normcase(os.path.abspath(real))
        if norm != self._root_norm and not norm.startswith(self._root_norm + os.sep):
            raise paramiko.SFTPError(
                paramiko.SFTP_PERMISSION_DENIED, "path escapes the SFTP root"
            )
        # Reject symlinks pointing outside the workspace (for paths that exist).
        if os.path.exists(norm):
            real_norm = os.path.normcase(os.path.realpath(norm))
            if real_norm != self._root_real and not real_norm.startswith(
                self._root_real + os.sep
            ):
                raise paramiko.SFTPError(
                    paramiko.SFTP_PERMISSION_DENIED, "symlink escapes the SFTP root"
                )
        return real, self._display(parts)

    def _map(self, path):
        return self._resolve(path)[0]

    def _canonical(self, path):
        return self._resolve(path)[1]

    # -- SFTPServerInterface ------------------------------------------------

    def canonicalize(self, path):
        try:
            return self._canonical(path)
        except paramiko.SFTPError as exc:
            return exc

    def realpath(self, path):
        try:
            return self._canonical(path)
        except paramiko.SFTPError as exc:
            return exc

    def list_folder(self, path):
        try:
            real = self._map(path)
            out = []
            for name in sorted(os.listdir(real)):
                full = os.path.join(real, name)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                attr = paramiko.SFTPAttributes.from_stat(st)
                attr.filename = name
                out.append(attr)
            return out
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)
        except paramiko.SFTPError as exc:
            return exc

    def stat(self, path):
        try:
            return paramiko.SFTPAttributes.from_stat(os.stat(self._map(path)))
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)
        except paramiko.SFTPError as exc:
            return exc

    def lstat(self, path):
        try:
            return paramiko.SFTPAttributes.from_stat(os.lstat(self._map(path)))
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)
        except paramiko.SFTPError as exc:
            return exc

    def open(self, path, flags, attr):
        try:
            real = self._map(path)
        except paramiko.SFTPError as exc:
            return exc
        accmode = flags & (os.O_RDONLY | os.O_WRONLY | os.O_RDWR)
        writable = accmode in (os.O_WRONLY, os.O_RDWR)
        readable = accmode != os.O_WRONLY
        existed = os.path.exists(real)
        try:
            if writable and readable:
                mode = "r+b" if existed else "w+b"
            elif writable:
                mode = "r+b" if existed else "wb"
            else:
                mode = "rb"
            fobj = open(real, mode)
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)
        handle = HarnessSFTPHandle(flags)
        handle.filename = path
        if readable:
            handle.readfile = fobj
        if writable:
            handle.writefile = fobj
        # apply requested attributes for newly created files
        try:
            if attr is not None and attr.st_mode is not None and writable:
                os.chmod(real, statmod.S_IMODE(attr.st_mode))
        except OSError:
            pass
        return handle

    def remove(self, path):
        try:
            os.remove(self._map(path))
            return paramiko.SFTP_OK
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)
        except paramiko.SFTPError as exc:
            return exc

    def mkdir(self, path, attr):
        try:
            os.mkdir(self._map(path))
            return paramiko.SFTP_OK
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)
        except paramiko.SFTPError as exc:
            return exc

    def rmdir(self, path):
        try:
            os.rmdir(self._map(path))
            return paramiko.SFTP_OK
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)
        except paramiko.SFTPError as exc:
            return exc

    def rename(self, oldpath, newpath):
        try:
            os.replace(self._map(oldpath), self._map(newpath))
            return paramiko.SFTP_OK
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)
        except paramiko.SFTPError as exc:
            return exc

    def chattr(self, path, attr):
        try:
            real = self._map(path)
            if attr.st_mode is not None:
                os.chmod(real, statmod.S_IMODE(attr.st_mode))
            if attr.st_atime is not None or attr.st_mtime is not None:
                os.utime(real, (attr.st_atime, attr.st_mtime))
            return paramiko.SFTP_OK
        except OSError as exc:
            return paramiko.SFTPServer.convert_errno(exc.errno)
        except paramiko.SFTPError as exc:
            return exc

    def symlink(self, target_path, path):
        # Symlinks are intentionally not supported: they are an easy way to
        # escape the workspace on some platforms.
        return paramiko.SFTP_PERMISSION_DENIED

    def readlink(self, path):
        return paramiko.SFTP_PERMISSION_DENIED


# ---------------------------------------------------------------------------
# SSH server interface (auth + channels)
# ---------------------------------------------------------------------------


class HarnessServerInterface(paramiko.ServerInterface):
    def __init__(self, harness):
        super().__init__()
        self.harness = harness
        self.exec_queue = queue.Queue()
        self.auth_event = threading.Event()
        self._auth_ok_logged = set()

    def _log_auth_ok(self, username, method):
        # ssh2 probes publickey auth twice (unsigned "test" then signed); log
        # the success only once per connection/method to keep stdout readable.
        key = (username, method)
        if key in self._auth_ok_logged:
            return
        self._auth_ok_logged.add(key)
        log("auth ok user=%s method=%s" % (username, method))

    # -- auth ---------------------------------------------------------------

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_auth_password(self, username, password):
        if username == TEST_USER and password == TEST_PASSWORD:
            self.auth_event.set()
            self._log_auth_ok(username, "password")
            return paramiko.AUTH_SUCCESSFUL
        log("auth failed user=%s method=password" % username)
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        if username == KEY_USER:
            presented = key.get_base64()
            expected = self.harness.client_key.get_base64()
            if presented == expected and key.get_name() == self.harness.client_key.get_name():
                self.auth_event.set()
                self._log_auth_ok(username, "publickey")
                return paramiko.AUTH_SUCCESSFUL
        log("auth failed user=%s method=publickey keytype=%s" % (username, key.get_name()))
        return paramiko.AUTH_FAILED

    def check_auth_none(self, username):
        return paramiko.AUTH_FAILED

    # -- channels -----------------------------------------------------------

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        log("channel request rejected kind=%s" % kind)
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_exec_request(self, channel, command):
        command = command if isinstance(command, str) else command.decode("utf-8", "replace")
        self.exec_queue.put((channel, command))
        return True

    def check_channel_shell_request(self, channel):
        # Direct interactive `shell` requests are not implemented. Terminal
        # adapters (and DSH) can execute an interactive shell with a PTY.
        return False

    def check_channel_pty_request(self, channel, term, width, height, pixelwidth, pixelheight, modes):
        # The test double accepts the PTY request for exec channels. It merges
        # stderr into the channel like a real PTY and records the window size,
        # but it does not allocate an OS-level ConPTY/POSIX PTY.
        channel._harness_pty = {
            "term": term,
            "width": width,
            "height": height,
            "pixelwidth": pixelwidth,
            "pixelheight": pixelheight,
        }
        log("pty request term=%s width=%s height=%s" % (term, width, height))
        return True

    def check_channel_window_change_request(self, channel, width, height, pixelwidth, pixelheight):
        channel._harness_window = (width, height, pixelwidth, pixelheight)
        log("window change width=%s height=%s" % (width, height))
        return True

    def check_channel_signal_request(self, channel, sig):
        proc = getattr(channel, "_harness_proc", None)
        signum = getattr(signal, "SIG" + str(sig).upper(), None)
        if proc is None or signum is None or proc.poll() is not None:
            return False
        try:
            proc.send_signal(signum)
            log("signal %s delivered to pid=%s" % (sig, proc.pid))
            return True
        except Exception:
            return False

# ---------------------------------------------------------------------------
# The harness itself
# ---------------------------------------------------------------------------


class SSHTestHarness:
    def __init__(self, args):
        self.args = args
        self.base_dir = os.path.abspath(BASE_DIR)
        self.host_key_path = os.path.abspath(args.host_key)
        self.client_key_path = os.path.abspath(args.client_key)
        self.workspace = os.path.abspath(args.workspace)
        self.workspace_win = self.workspace.replace("\\", "/")
        if len(self.workspace_win) > 3:
            self.workspace_win = self.workspace_win.rstrip("/")
        self.fingerprint_path = os.path.join(self.base_dir, "host_key_fingerprint.txt")
        self.stop_event = threading.Event()
        self.client_sockets = set()
        self.client_sockets_lock = threading.Lock()
        self.transports = set()
        self.transports_lock = threading.Lock()
        self.active_procs = set()
        self.procs_lock = threading.Lock()
        self.listener = None
        self.threads = []
        self.bash_path, self.pwsh_path, self.shell_kind, self.shell_path = self._detect_shell(
            args.shell
        )
        os.makedirs(self.workspace, exist_ok=True)
        self._seed_workspace()
        self.host_key = ensure_ed25519_host_key(self.host_key_path)
        self.client_key = ensure_ed25519_client_key(self.client_key_path)
        write_authorized_keys(
            os.path.join(self.base_dir, "client_key.pub"), self.client_key, "keyuser@ssh-test-harness"
        )
        self.fingerprint = fingerprint_sha256(self.host_key)

    # -- setup helpers ------------------------------------------------------

    def _seed_workspace(self):
        seed = os.path.join(self.workspace, "welcome.txt")
        if not os.listdir(self.workspace):
            with open(seed, "w", encoding="utf-8", newline="\n") as fh:
                fh.write("This directory is the SFTP root of the local test harness.\n")

    def _detect_shell(self, requested):
        candidates = [
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files (x86)\Git\bin\bash.exe",
            shutil.which("bash"),
        ]
        bash = next((p for p in candidates if p and os.path.isfile(p)), None)
        pwsh_candidates = [
            shutil.which("pwsh"),
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            shutil.which("powershell"),
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        ]
        pwsh = next((p for p in pwsh_candidates if p and os.path.isfile(p)), None)

        if requested == "bash":
            if not bash:
                raise SystemExit("--shell bash requested but no Git bash was found")
            return bash, pwsh, "bash", bash
        if requested == "pwsh":
            if not pwsh:
                raise SystemExit("--shell pwsh requested but no PowerShell was found")
            return bash, pwsh, "pwsh", pwsh
        if bash:
            return bash, pwsh, "bash", bash
        if pwsh:
            return bash, pwsh, "pwsh", pwsh
        raise SystemExit("neither Git bash nor PowerShell could be found")

    def _env(self):
        env = dict(os.environ)
        env.setdefault("TERM", "dumb")
        env["HARNESS"] = "ssh-test-harness"
        if self.shell_kind == "bash":
            git_root = os.path.dirname(os.path.dirname(self.shell_path))
            extra = [
                os.path.join(git_root, "usr", "bin"),
                os.path.join(git_root, "mingw64", "bin"),
                os.path.join(git_root, "bin"),
            ]
            existing = env.get("PATH", "")
            env["PATH"] = os.pathsep.join([p for p in extra if os.path.isdir(p)] + [existing])
            env.setdefault("LANG", "C.UTF-8")
            env.setdefault("LC_ALL", "C.UTF-8")
        return env

    def _argv_for(self, command):
        if self.shell_kind == "bash":
            # Namespace consistency with SFTP: realpath(".") is the forward-slash
            # Windows workspace path, and `pwd` must print the same string. Git
            # bash's builtin `pwd` prints the MSYS "/c/..." form, so shim `pwd`
            # to `pwd -W` for the duration of this exec.  Commands themselves are
            # untouched; `cd -- 'C:/.../workspace'` works natively in Git bash.
            shim = "pwd() { builtin pwd -W; }; "
            return [self.shell_path, "--noprofile", "--norc", "-c", shim + command]
        return [self.shell_path, "-NoProfile", "-NonInteractive", "-Command", command]

    # -- lifecycle ----------------------------------------------------------

    def banner(self):
        print("", flush=True)
        print("=" * 72, flush=True)
        print(" SSH test harness (LOCAL TEST DOUBLE - 127.0.0.1 only)", flush=True)
        print("=" * 72, flush=True)
        print("  listen        : %s:%d" % (HOST, self.args.port), flush=True)
        print("  host key      : %s" % self.host_key_path, flush=True)
        print("  fingerprint   : %s" % self.fingerprint, flush=True)
        print("  fingerprint in: %s" % self.fingerprint_path, flush=True)
        print(
            "  users         : %s (password %s), %s (public key)"
            % (TEST_USER, TEST_PASSWORD, KEY_USER),
            flush=True,
        )
        print("  client key    : %s" % self.client_key_path, flush=True)
        print("  workspace     : %s" % self.workspace, flush=True)
        print("  sftp root     : %s" % self.workspace_win, flush=True)
        print(
            "  shell         : %s (%s)" % (self.shell_kind, self.shell_path),
            flush=True,
        )
        print("=" * 72, flush=True)
        print("READY %s:%d %s" % (HOST, self.args.port, self.fingerprint), flush=True)
        print("", flush=True)

    def write_fingerprint_file(self):
        with open(self.fingerprint_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(self.fingerprint + "\n")

    def run(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if os.name == "nt":
            # Windows SO_REUSEADDR lets a second process silently bind the same
            # port (and steal/hide traffic); use exclusive binding so a stale
            # harness instance fails loudly instead.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((HOST, self.args.port))
        except OSError as exc:
            sock.close()
            raise SystemExit(
                "cannot listen on %s:%d (%s). Is another harness instance already "
                "running? Stop it or pass a different --port." % (HOST, self.args.port, exc)
            )
        sock.listen(16)
        sock.settimeout(0.5)
        self.listener = sock
        self.write_fingerprint_file()
        self.banner()
        while not self.stop_event.is_set():
            try:
                client, addr = sock.accept()
            except socket.timeout:
                if self.args.shutdown_file and os.path.exists(self.args.shutdown_file):
                    log("shutdown file detected (%s)" % self.args.shutdown_file)
                    break
                continue
            except OSError as exc:
                if self.stop_event.is_set():
                    break
                log("accept failed: %s" % exc)
                continue
            thread = threading.Thread(
                target=self._handle_client, args=(client, addr), daemon=True
            )
            thread.start()
            self.threads.append(thread)

    def shutdown(self):
        if self.stop_event.is_set():
            return
        self.stop_event.set()
        log("shutting down")
        if self.listener is not None:
            try:
                self.listener.close()
            except OSError:
                pass
            self.listener = None
        with self.procs_lock:
            procs = list(self.active_procs)
        for proc in procs:
            try:
                proc.terminate()
            except Exception:
                pass
        with self.transports_lock:
            transports = list(self.transports)
        for transport in transports:
            try:
                transport.close()
            except Exception:
                pass
        with self.client_sockets_lock:
            sockets = list(self.client_sockets)
        for client in sockets:
            try:
                client.close()
            except OSError:
                pass
        deadline = time.time() + 3
        for thread in self.threads:
            remain = max(0.0, deadline - time.time())
            if remain <= 0:
                break
            thread.join(remain)
        log("stopped")

    # -- connection handling ------------------------------------------------

    def _handle_client(self, client, addr):
        log("connection from %s:%s" % (addr[0], addr[1]))
        with self.client_sockets_lock:
            self.client_sockets.add(client)
        transport = None
        try:
            client.settimeout(15)
            transport = paramiko.Transport(client)
            transport.add_server_key(self.host_key)
            transport.set_subsystem_handler(
                "sftp", paramiko.SFTPServer, WorkspaceSFTPInterface, root=self.workspace
            )
            server = HarnessServerInterface(self)
            transport.start_server(server=server)
            with self.transports_lock:
                self.transports.add(transport)
            dispatcher = threading.Thread(
                target=self._exec_dispatcher, args=(server,), daemon=True
            )
            dispatcher.start()
            while transport.is_active() and not self.stop_event.is_set():
                time.sleep(0.2)
        except Exception as exc:
            if not self.stop_event.is_set():
                log("connection error from %s:%s: %s" % (addr[0], addr[1], exc))
        finally:
            if transport is not None:
                with self.transports_lock:
                    self.transports.discard(transport)
                try:
                    transport.close()
                except Exception:
                    pass
            with self.client_sockets_lock:
                self.client_sockets.discard(client)
            try:
                client.close()
            except OSError:
                pass
            log("connection closed %s:%s" % (addr[0], addr[1]))

    def _exec_dispatcher(self, server):
        while not self.stop_event.is_set():
            try:
                channel, command = server.exec_queue.get(timeout=0.5)
            except queue.Empty:
                continue
            thread = threading.Thread(
                target=self._run_exec, args=(channel, command), daemon=True
            )
            thread.start()

    # -- command execution --------------------------------------------------

    def _run_exec(self, channel, command):
        log("exec: %s" % command)
        argv = self._argv_for(command)
        try:
            proc = subprocess_popen(
                argv,
                cwd=self.workspace,
                env=self._env(),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except Exception as exc:
            log("exec spawn failed: %s" % exc)
            try:
                channel.send_stderr(("harness: could not start shell: %s\n" % exc).encode())
                channel.send_exit_status(127)
                channel.close()
            except Exception:
                pass
            return
        with self.procs_lock:
            self.active_procs.add(proc)
        channel._harness_proc = proc
        is_pty = getattr(channel, "_harness_pty", None) is not None
        stdout_thread = threading.Thread(
            target=self._pump_out, args=(proc.stdout, channel.send, False), daemon=True
        )
        stderr_thread = threading.Thread(
            target=self._pump_out, args=(proc.stderr, channel.send if is_pty else channel.send_stderr, not is_pty), daemon=True
        )
        stdin_thread = threading.Thread(
            target=self._pump_in, args=(channel, proc), daemon=True
        )
        stdout_thread.start()
        stderr_thread.start()
        stdin_thread.start()
        try:
            rc = proc.wait()
        except Exception as exc:
            log("exec wait failed: %s" % exc)
            rc = 1
        stdout_thread.join(5)
        stderr_thread.join(5)
        with self.procs_lock:
            self.active_procs.discard(proc)
        try:
            if proc.returncode is not None and proc.returncode < 0:
                rc = 128 - proc.returncode
            channel.send_exit_status(rc)
        except Exception:
            pass
        try:
            channel.close()
        except Exception:
            pass
        log("exec done rc=%s command=%s" % (rc, command))

    @staticmethod
    def _pump_out(pipe, send, is_stderr):
        try:
            while True:
                try:
                    data = os.read(pipe.fileno(), 8192)
                except (OSError, ValueError):
                    break
                if not data:
                    break
                try:
                    send(data)
                except Exception:
                    break
        finally:
            try:
                pipe.close()
            except Exception:
                pass

    @staticmethod
    def _pump_in(channel, proc):
        try:
            while True:
                try:
                    data = channel.recv(4096)
                except Exception:
                    break
                if not data:
                    break
                try:
                    proc.stdin.write(data)
                    proc.stdin.flush()
                except Exception:
                    break
        finally:
            try:
                proc.stdin.close()
            except Exception:
                pass


def subprocess_popen(argv, **kwargs):
    """subprocess.Popen with CREATE_NO_WINDOW on Windows (no console pops)."""
    import subprocess

    if os.name == "nt":
        kwargs.setdefault("creationflags", getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return subprocess.Popen(argv, **kwargs)


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Local SSH/SFTP test harness (127.0.0.1 only)."
    )
    parser.add_argument("--port", type=int, default=2222, help="TCP port (default 2222)")
    parser.add_argument(
        "--host-key",
        default=os.path.join(BASE_DIR, "host_key"),
        help="persistent host key path (default <dir>/host_key)",
    )
    parser.add_argument(
        "--client-key",
        default=os.path.join(BASE_DIR, "client_key"),
        help="test client private key path (default <dir>/client_key)",
    )
    parser.add_argument(
        "--workspace",
        default=os.path.join(BASE_DIR, "workspace"),
        help="SFTP root and exec working directory (default <dir>/workspace)",
    )
    parser.add_argument(
        "--shell",
        choices=["auto", "bash", "pwsh"],
        default="auto",
        help="command shell: auto (Git bash, else PowerShell), bash, or pwsh",
    )
    parser.add_argument(
        "--shutdown-file",
        default=None,
        help="gracefully stop when this file appears (useful for scripts/tests)",
    )
    parser.add_argument(
        "--verbose",
        action="store_true",
        help="show paramiko's internal DEBUG logging on stderr",
    )
    return parser.parse_args(argv)


def configure_logging(verbose):
    if verbose:
        logging.basicConfig(
            level=logging.DEBUG, format="[paramiko %(levelname)s] %(message)s"
        )
    else:
        # paramiko logs routine socket teardown noise at ERROR level; keep
        # stdout/stderr focused on the harness' own connection log.
        logging.getLogger("paramiko").setLevel(logging.CRITICAL)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    configure_logging(args.verbose)
    harness = SSHTestHarness(args)

    def _on_sigterm(signum, frame):
        log("signal %s received" % signum)
        harness.stop_event.set()

    try:
        signal.signal(signal.SIGTERM, _on_sigterm)
    except Exception:
        pass

    try:
        harness.run()
    except KeyboardInterrupt:
        log("Ctrl+C received")
    except Exception:
        traceback.print_exc()
        return 1
    finally:
        harness.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
