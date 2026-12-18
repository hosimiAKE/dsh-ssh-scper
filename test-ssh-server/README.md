# Local SSH/SFTP test harness (127.0.0.1 only)

A self-contained SSH + SFTP **test double** for exercising an ssh2-based Node
plugin. It is built with Python 3.9 + paramiko 5.1.0 and is verified with Node
20 + ssh2 1.17.0.

> **Security notice — this is a test double, not a hardened server.**
> It binds to `127.0.0.1` only, the password and keys are obviously fake, and
> every command runs with *your* Windows user privileges. Never bind it to a
> non-loopback interface or use it outside local testing.

---

## Files

| Path | Purpose |
| --- | --- |
| `server.py` | The SSH/SFTP server (host key, auth, exec, SFTP subsystem, logs). |
| `verify.js` | Node + ssh2 end-to-end verification (host-key check, exec, SFTP, pubkey auth). |
| `host_key` | Persistent Ed25519 host private key (OpenSSH format, generated on first run). |
| `host_key_fingerprint.txt` | The host key fingerprint as `SHA256:<base64 no padding>`; rewritten on every start. |
| `client_key` | Test client private key for user `keyuser` (Ed25519, OpenSSH format, generated on first run). |
| `client_key.pub` | The matching `authorized_keys` line. |
| `workspace/` | SFTP root **and** exec working directory (created automatically; starts with `welcome.txt`). |

## Credentials (fake)

| User | Auth | Secret |
| --- | --- | --- |
| `tester` | password | `test-pass-123` |
| `keyuser` | public key | `client_key` (Ed25519, OpenSSH format) |

## Start the server

From this directory (`test-ssh-server/`), with Python 3 and `paramiko` available
(`python -m pip install paramiko`):

```powershell
# default: 127.0.0.1:2222
python server.py

# custom port
python server.py --port 2222

# force a shell backend / verbose paramiko logging
python server.py --shell bash      # auto | bash | pwsh
python server.py --verbose

# stop automatically when a marker file appears (for scripts/CI)
python server.py --shutdown-file C:\Temp\ssh.stop
```

Startup output (the fingerprint is also written to `host_key_fingerprint.txt`):

```text
========================================================================
 SSH test harness (LOCAL TEST DOUBLE - 127.0.0.1 only)
========================================================================
  listen        : 127.0.0.1:2222
  host key      : C:\...\test-ssh-server\host_key
  fingerprint   : SHA256:nXgkKvphzIyDvsqTI107xEr5MvMg4jpqMW4imK7ad+Y
  fingerprint in: C:\...\test-ssh-server\host_key_fingerprint.txt
  users         : tester (password test-pass-123), keyuser (public key)
  client key    : C:\...\test-ssh-server\client_key
  workspace     : C:\...\test-ssh-server\workspace
  sftp root     : C:/Users/you/dsh-ssh-scper/test-ssh-server/workspace
  shell         : bash (C:\Program Files\Git\bin\bash.exe)
========================================================================
READY 127.0.0.1:2222 SHA256:nXgkKvphzIyDvsqTI107xEr5MvMg4jpqMW4imK7ad+Y
```

The `host_key` file is persistent, so the fingerprint stays stable across
restarts. Delete `host_key` (and `host_key_fingerprint.txt`) to rotate it.

On Windows the listener uses `SO_EXCLUSIVEADDRUSE`, so starting a second
harness on an already-used port fails loudly with
`cannot listen on 127.0.0.1:<port> ... Is another harness instance already running?`
instead of silently sharing the port. If a stale harness is still running (for
example after a code change), stop it before starting the fixed one.

### Stop the server

* Interactive: press **Ctrl+C** in the server console — it prints
  `Ctrl+C received` / `shutting down` / `stopped` and exits with code 0.
* Scripted: start with `--shutdown-file <path>` and create that file; the
  accept loop notices it within ~0.5 s and shuts down the same way.

## Shell used for `exec`

At startup the server detects the command backend and **reports it**:

1. `C:\Program Files\Git\bin\bash.exe` (or `C:\Program Files (x86)\Git\bin\bash.exe`,
   or `bash` on `PATH`) — preferred when present. Commands run as
   `bash.exe --noprofile --norc -c "<command>"`.
2. Otherwise PowerShell: `pwsh.exe` / `powershell.exe -NoProfile -NonInteractive -Command "<command>"`.

The working directory for exec is `workspace/`, so files created by exec are
immediately visible over SFTP (and vice versa). Exit codes, stdout, stderr, and
stdin are all forwarded. With Git bash, commands such as `echo`, `printf`,
`cat`, `ls`, `find`, `grep`, and `sleep` work normally. With the PowerShell
fallback those POSIX commands are *not* available verbatim — `printf`, `cat`,
`ls`, `sleep` are PowerShell aliases/cmdlets with different syntax, and
`find`/`grep` do not exist. This machine uses Git bash, which is why all
requirements above are satisfied.

Example exec through the harness:

```text
echo hello                         -> stdout "hello\n", exit 0
printf 'a\nb\n'; echo oops >&2; exit 3 -> stdout "a\nb\n", stderr "oops\n", exit 3
```

## Path namespace: SFTP paths == exec paths

The SFTP namespace deliberately uses the **same absolute Windows paths as the
exec shell**, so a client can derive its remote root from SFTP and hand it
straight to shell commands.

* `sftp.realpath('.')` (and `realpath('/')`, and `normalize('.')`) returns the
  workspace as a forward-slash Windows absolute path, **no trailing slash**:

  ```text
  C:/Users/you/dsh-ssh-scper/test-ssh-server/workspace
  ```

* Accepted SFTP path forms:
  * that absolute form and anything below it, e.g.
    `C:/Users/you/.../workspace/hello.txt`;
  * legacy `/`-rooted paths that map into the workspace, e.g. `/hello.txt` →
    `<workspace>/hello.txt`, `/` → the workspace;
  * a client that prepends `/` to a drive path (`/C:/Users/.../workspace`);
  * plain relative paths (`hello.txt`, `./sub/x`).
* Rejected with `SFTP_PERMISSION_DENIED` (client sees `Failure`):
  `..` above the workspace root, Windows absolute paths outside the workspace
  (e.g. `C:/Windows/win.ini`), drive/colon segments outside it, and symlinks
  resolving outside the workspace.

Exec requests still run with cwd = the real workspace directory. Git bash
natively accepts `cd -- 'C:/Users/.../workspace' && ...`, so a client can do:

```bash
cd -- 'C:/Users/you/dsh-ssh-scper/test-ssh-server/workspace' && pwd && ls
```

Because Git bash's builtin `pwd` normally prints the MSYS `/c/...` form, the
harness shell defines a tiny `pwd` shim for each exec:
`pwd() { builtin pwd -W; }`. That makes `pwd` print exactly the same
forward-slash Windows path that SFTP `realpath` returns (`pwd -W` form), so
`SFTP realpath('.') == shell pwd`. Everything else about the command is
untouched. Windows-native programs also accept that path — e.g.
`python -c "import os;print(os.path.abspath('C:/.../workspace'))"` prints
`C:\...\workspace`, and the files it sees are the same files SFTP sees.

## Host-key fingerprint handling + ssh2 1.17.0 verification

`server.py` prints the OpenSSH-style fingerprint
`SHA256:<base64(sha256(public key blob)), '=' padding stripped>`, which is
exactly what `ssh-keygen -lf` shows. `verify.js` reads
`host_key_fingerprint.txt` (or `--fingerprint SHA256:...`) and verifies it.

**Exact working API for ssh2 1.17.0:** if you do **not** set `hostHash`, the
`hostVerifier` callback receives the **raw host-key `Buffer`** (the SSH public
key blob) as its first argument. Hash that buffer yourself:

```js
const crypto = require('crypto');
const fs = require('fs');
const { Client } = require('ssh2');

const expected = fs.readFileSync('host_key_fingerprint.txt', 'utf8').trim();

const conn = new Client();
conn.on('ready', () => console.log('ready'))
    .on('error', (err) => console.error('error:', err.message))
    .connect({
      host: '127.0.0.1',
      port: 2222,
      username: 'tester',
      password: 'test-pass-123',
      // ssh2 1.17.0 + hostHash unset => `key` is the raw host-key Buffer
      hostVerifier: (key) => {
        const fp = 'SHA256:' +
          crypto.createHash('sha256').update(key).digest('base64').replace(/=+$/, '');
        return fp === expected; // return false => handshake aborts ("Host denied")
      },
    });
```

Notes:

* With `hostHash: 'sha256'` set, ssh2 instead passes a **lowercase hex string**
  of the hash (not `SHA256:...` base64) — do not mix the two forms.
* The callback form also works: `hostVerifier: (key, cb) => cb(fp === expected)`
  (return `undefined` when using `cb`, otherwise ssh2 treats a non-undefined
  return value as the synchronous answer).
* A wrong fingerprint causes ssh2 to emit
  `Host denied (verification failed)`; `verify.js` asserts that too.
* `host_key_fingerprint.txt` is regenerated on every server start and always
  matches the current `host_key`.

For public-key auth with ssh2:

```js
conn.connect({
  host: '127.0.0.1', port: 2222, username: 'keyuser',
  privateKey: fs.readFileSync('client_key'), // Ed25519, OpenSSH format
  hostVerifier, // same as above
});
```

## Run the verification

`verify.js` needs the `ssh2` npm package. It tries `$SSH2_MODULE`, then
`require('ssh2')` resolved from its own location — which finds the plugin's
`node_modules` one directory up — then `./node_modules/ssh2` beside it, then a
scratch install under `%TEMP%`. A plain `npm install` at the repository root is
enough:

```powershell
npm install                    # at the repository root
```

Then, with the server running:

```powershell
node test-ssh-server/verify.js
# optional: --port 2222 --host 127.0.0.1 --fingerprint SHA256:... --fp-file <path> --client-key <path>
```

Expected result (`node test-ssh-server/verify.js`):

```text
PASS  password auth + host key verified  [type=ssh-ed25519 observed=SHA256:nXgk...ad+Y]
PASS  mismatched host key is rejected  [rejected as expected (Host denied (verification failed); ...)]
PASS  exec echo hello (stdout + exit code)  [code=0 stdout="hello\n" stderr=""]
PASS  exec stdout/stderr separation + exit code 3  [code=3 stdout="line1\nline2\n" stderr="to-stderr\n"]
PASS  SFTP list/write/read/stat/readdir  [before=[.dsh-ssh,dsh-test.txt,new.txt,welcome.txt] after=[...,hello.txt,...] size=21 listed=true cleanup=unlinked]
PASS  SFTP path traversal / outside paths rejected  [../outside-workspace.txt (Failure); C:/Windows/win.ini (Failure)]
PASS  SFTP realpath == shell pwd (plain + cd)  [realpath="C:/Users/you/dsh-ssh-scper/test-ssh-server/workspace" pwd="C:/.../workspace" cd_pwd="C:/.../workspace" abs_stat=59 legacy_stat=59 slash_stat=4096]
PASS  python abspath(path) sees SFTP files  [interpreter=python py_abspath="C:/Users/you/dsh-ssh-scper/test-ssh-server/workspace" ... welcome_visible=true entries=4]
PASS  public-key auth (keyuser) + host key verified  [keyType=ssh-ed25519 code=0 stdout="keyuser-ok\n"]
------------------------------------------------------------------------------
RESULT: PASS (9/9 steps)
```

`verify.js` exits `0` only when all steps pass. Notes:

* Step 4 uses POSIX shell syntax, so it assumes the Git-bash backend; with
  `--shell pwsh` the harness still serves auth/exec/SFTP, but `printf ... >&2`
  is not PowerShell syntax.
* The Python step tries `python3` first, then `python`. On this machine
  `python3` on PATH is the non-functional Windows Store alias (it prints
  nothing), so the step uses the real Windows Python 3.9 via `python`; the
  interpreter used is reported in the PASS line.
* Step 5 adapts to whatever is already in `workspace/` (the lead/plugin test
  may leave files there); it only creates/removes `hello.txt`.

## Supported / not supported

Supported:

* Password auth (`tester` / `test-pass-123`) and Ed25519 public-key auth (`keyuser`).
* Ed25519 host key with persistent key file and OpenSSH SHA256 fingerprint.
* `session` channel `exec` requests via Git bash (preferred) or PowerShell:
  stdout/stderr separation, exit codes, stdin forwarding, sensible environment,
  cwd = `workspace/`.
* PTY flags around `exec`: `pty-req` is accepted, `window-change` is
  recorded, and stderr is merged into the channel as on a real PTY. This lets
  the tests exercise the plugin's SSH terminal transport without installing an
  OS-level pseudo-console.
* SFTP subsystem (paramiko `SFTPServer` + custom `SFTPServerInterface`) rooted
  at `workspace/`: `list_folder`/`readdir`, `stat`, `lstat`, `open` (read/write),
  `remove`/`unlink`, `mkdir`, `rmdir`, `rename`, `realpath`, `canonicalize`,
  `chattr`, plus fsync/close handling from paramiko's handle base class.
  `realpath`/`canonicalize` return the absolute forward-slash Windows form
  (e.g. `C:/Users/.../workspace`) and accept the path forms listed above.
* Path-traversal rejection: `..` above the root, absolute/drive paths outside
  the workspace (e.g. `C:/Windows/...`), colon segments, and symlinks resolving
  outside `workspace/` are rejected with `SFTP_PERMISSION_DENIED` (client sees
  `Failure`).
* SFTP writes/deletes are confined to `workspace/`; symlink creation over SFTP
  is refused.
* Connection/auth/exec logging on stdout (never logs the password or key
  material — only `auth ok user=... method=...`).
* Clean shutdown on Ctrl+C (verified with a real `CTRL_C_EVENT`), and
  `--shutdown-file` for non-interactive scripts.

Not supported (intentional):

* Direct interactive `shell` requests and real OS-level PTY allocation. The
  test double uses pipes even when `pty-req` is accepted, so terminal job
  control and signal-to-process-group behavior are not simulated; real hosts
  provide a real PTY.
* Port forwarding, agent forwarding, X11 forwarding.
* `scp` protocol (legacy `scp -t`/`scp -f` exec); use SFTP instead.
* Containment for `exec`: commands run as your Windows user and can read/write
  anywhere your user can. Only the SFTP subsystem is confined to `workspace/`.
* Any non-loopback binding: the host is hard-coded to `127.0.0.1`.
