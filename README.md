# dsh-ssh-scper

SSH / SCP-er remote workspace for DeepSeek Harness.

Turn a saved SSH connection into the agent's workspace: while a channel is on,
**every workspace tool of the standard DSH tool set** — `read`, `write`, `edit`,
`apply_patch`, `read_image`, `grep`, `glob`, `bash` and `pwsh` — runs natively
on the remote host instead of the local machine, and new sessions get a prompt
section that names the remote root. The tool names, arguments and result
envelopes stay the ones the model already knows. The local session directory is
untouched, so no local file is read or written by those tools. The plugin is
built on the same connection model as the SSH/SCP-er desktop app and can import
its vault.

The right Sidebar can also preview remote files. Clicking a file path in the
conversation (a read/write/edit row, a diff card, a search result) opens the
shipped preview tab; for a Session in a remote workspace the plugin reads the
file over SSH instead of from the empty local placeholder, so the click no
longer ends in "file not found".

The same remote selection applies to DeepSeek Harness's interactive terminals.
Opening a terminal in the right Sidebar from a Session in a remote Workspace
starts a shell over SSH on the remote host, in that Workspace's remote
directory. The shipped terminal tab, shell picker, resize/reconnect behavior and
model-facing `terminal_*` tools are kept; the plugin replaces only the
execution provider behind them for remote Sessions. A local Session's terminal
still starts on this machine.

## Compatibility

This release (`1.1.0`) targets the DeepSeek Harness 0.3 release line and declares
`engines.dsh: ^0.3.0-rc.2`. It was developed and verified against `0.3.0-rc.4`.
The plugin relies on that release line's WebServer admission/owner-Peer
contract, current slot shadowing semantics, and Agent-scoped terminal execution
provider resolution (`agent.ctx.get('subprocess')` and `workingDirectory`). It
does not claim compatibility with the DSH 0.2.x line.

## Install

Install the package; a checkout is only needed to develop it.

1. In dshmarket search for `dsh-ssh-scper` (the card for **SSH remote
   workspace**) and choose **Install**. The catalog entry points at this
   repository, and the catalog links its npm package automatically.
2. Alternatively, in DeepSeek Harness open **Settings → Plugins → Add plugin**
   (or use `plugin_manager install_bundle`) and enter `dsh-ssh-scper`, its
   `name@version`, or the absolute path of a packed `.tgz` built with
   `npm pack`.
3. Let the plugin manager recompose (or restart DeepSeek Harness when it asks),
   then refresh the Web page.
4. Open **Settings → SSH / SCP-er**.

The npm tarball bundles `ssh2` and its runtime dependencies, so installing a
published release neither fetches them nor runs dependency build scripts. This
avoids the pnpm `ERR_PNPM_IGNORED_BUILDS` / `allowBuilds` approval step (and
npm 12's install-script default). The optional native crypto accelerator is
not built; `ssh2` uses its pure-JavaScript implementation, which is how the
checks below were run.

### Source install (development)

Clone the repository, run `npm install` in it (a linked directory resolves
`ssh2` from its own `node_modules`), then add the folder itself as the plugin.
pnpm records a directory dependency as `link:`, so the checkout is live (after a
restart or reload) and edits need no repacking. No build approval is involved in
this form.

Installing straight from the Git repository URL instead needs **`git` on `PATH`
of the process that launches DeepSeek Harness**. Without it the install stops at
`ERR_PNPM_GIT_RESOLVE_FAILED` even when git works in a terminal that adds it. A
published package or tarball does not need git.

## Configure a channel

1. **New connection**: host, port, username, authentication (password or private
   key file), and the remote directory that should act as the workspace root
   (`.` means the login home directory). The private-key field has a
   **Browse…** button that opens the host's native file chooser (Windows
   `OpenFileDialog`) and fills in the absolute path; the path can also be typed
   or pasted.
2. **Test** verifies reachability and reports the host's SHA256 fingerprint.
   On first contact the fingerprint is shown in a dialog; confirm it only after
   comparing it with the server administrator's value. From then on the key is
   pinned, and a changed key aborts the connection before credentials are sent.
3. **Enable channel** connects and turns remote mode on for sessions created
   afterwards. Existing sessions keep their local tools; that is deliberate.
4. **Read-only mode** reconnects the channel and exposes only reading tools
   (`read`, `grep`, `glob`, `remote_download`).

**Import from SSH-SCP-er** reads `%LOCALAPPDATA%\SSHSCPEr\vault.json` with the
same DPAPI protection, lists the saved connections, and copies the selected
ones into this plugin's own encrypted vault. The desktop app is never modified.

## Remote Workspaces (the "New workspace" flow)

The plugin replaces the workspace-directory flow with a first step that asks
**Local folder** or **Remote SSH**:

- **Local folder** offers **Browse in Explorer…**, which opens the host's native
  folder chooser through `uiWorkspace.pickDirectory()`. The same tab keeps the
  in-app directory list, breadcrumbs, an editable path field (Enter = go), and
  **Use this folder**, so a composition whose picker cannot open an OS dialog
  still works.
- **Remote SSH** picks one of the saved connections, a remote directory, and an
  optional workspace name. **Test connection** probes reachability and opens the
  fingerprint dialog for an unconfirmed host, and **New SSH server** embeds the
  full connection form right in the dialog — save it there, it is tested
  immediately, and the confirmed connection is selected for the workspace.
  The plugin then creates a DSH Workspace backed by a small local placeholder directory
  (`$DSH_HOME/dsh-ssh-scper/workspaces/…`) and stores the binding
  `workspace path → SSH connection + remote root` in its encrypted vault.
  A session started in that workspace records the placeholder as its DSH
  working directory, while the agent's `read`/`write`/`edit`/`grep`/`glob`/
  `bash` tools resolve paths against the **remote** root and execute over SSH.

The sidebar marks remote Workspaces with a distinct **folder-plus-globe** icon
(accent-colored, theme-aware) and the plugin's own remote-workspace list shows
the same glyph and an **SSH** badge. Local Workspaces keep the shipped plain
folder icon. The marker is derived from the persisted workspace binding and the
sidebar row's stable `data-row-key="workspace:<workspaceId>"` identity; it needs
no modification to DSH's workspace components.

Bindings are resolved from the session's immutable `cwd` at `agent/created`, so
forked and resumed sessions in the workspace stay remote automatically. Sessions
outside a remote workspace (and every workspace created before this plugin was
enabled) are untouched.

The same remote-workspace form is also available from **Settings → SSH 远程 →
远程工作区**, which creates the workspace and opens it directly — a fallback if
another plugin or theme module wins the directory-flow slot.

DSH ships its own adaptive directory picker in the same three
`*.directoryFlow` slots. Those are `single` slots: the lowest-priority live
registration renders, and a second registration at the same priority throws and
fails the whole client half — the page then reports that the plugin's sync did
not finish while the server-side enablement stays unchanged. This plugin
registers the flow at priority **-1** to shadow the shipped picker at 0; a
plugin claiming an even lower priority takes the slot, and the Settings form
above remains the way to create a remote workspace then.

### What is local and what is remote

- Local: the DSH Workspace row and its placeholder directory, session logs,
  the sidebar file tree, workspace-files browsing and workspace diff cards.
- Remote: every model-facing workspace tool in sessions of that workspace
  (`read`, `write`, `edit`, `apply_patch`, `read_image`, `grep`, `glob`,
  `bash`, `pwsh`), the interactive sidebar terminal, the Agent `terminal_*`
  tools, and the content of a file previewed from that Session's
  conversation. Read-only mode exposes only `read`, `read_image`, `grep`,
  `glob` and `remote_download`; inherited local `write`, `edit`,
  `apply_patch`, `str_replace_editor`, `bash`, `pwsh`, `remote_upload` and
  the Agent terminal write tools (`terminal_open`, `terminal_send`,
  `terminal_signal`) are hidden through a tool restriction, never left
  callable against the local placeholder or as an unrestricted remote shell.
- The sidebar file tree therefore shows the empty placeholder, not the remote
  directory; use the agent's tools, a conversation file link, or the Settings
  page to inspect remote files.
- `remote_upload` / `remote_download` are the only tools that touch the local
  machine, and only the local DSH workspace directory: put a file into the
  workspace folder (the placeholder shown in the sidebar) to upload it;
  downloaded files land there.
- Non-workspace tools (web search, skills, schedules, subagents, UI helpers,
  and so on) are not workspace-bound and stay local. The adaptation covers the
  complete file/search/shell tool family shipped for a Workspace.

## Remote host environments

The same remote Workspace works against POSIX (Linux, macOS, BSD, and other
Unix-like SSH servers) and native Windows OpenSSH servers. After the SSH
handshake the plugin detects the remote OS, the login shell, and the shells
actually available there. No configuration switch is needed.

| Remote host | Default shell behavior | `bash` tool | `pwsh` tool |
| --- | --- | --- | --- |
| Linux/macOS/BSD | POSIX `sh`/`bash`; `uname` probe | runs through `bash -c` (falls back to `/bin/sh`) | uses remote `pwsh` if installed; otherwise a clear `SHELL_UNAVAILABLE` error |
| Windows with OpenSSH + cmd | `cmd.exe` | `SHELL_UNAVAILABLE` unless the login shell is Git Bash/MSYS | runs Windows PowerShell, or pwsh 7 when present |
| Windows with OpenSSH + PowerShell | Windows PowerShell | `SHELL_UNAVAILABLE` unless Git Bash/MSYS is the login shell | runs directly in the remote PowerShell |
| Windows with Git Bash/MSYS login | Git Bash | runs through remote Git Bash | runs Windows PowerShell/pwsh through a BOM-prefixed script |

**Zero remote prerequisites.** No helper is uploaded at connect time anymore:
Python, Node.js, ripgrep, git, curl and package managers are not needed. File
reads/writes/transfers use the standard SFTP subsystem; recursive `glob` and
`grep` walk the SFTP namespace from the Node process on this computer. Shell
commands use only the host's own login shell/PowerShell. Windows PowerShell
commands are transferred as a temporary UTF-8-with-BOM `.ps1` file below
`.dsh-ssh/` (created through SFTP and deleted after the call), so quotation,
non-ASCII paths and command text are never reinterpreted by an outer shell;
`.dsh-ssh/` is added to `.git/info/exclude` in a checkout. Windows OpenSSH SFTP
spellings of both `/C:/...` and `C:/...` are accepted, and Windows paths are
resolved case-insensitively with drive/UNC confinement to the workspace root.

`remote_upload` preserves the local mode when it has execute bits; for a
shebang script, an ELF binary, or a `*.sh`/`*.bash` file uploaded from Windows it
adds execute permission where read permission exists, so a transferred program
can be run on a POSIX host without a separate `chmod`. The setting is applied
to the SFTP-published file and does not require a remote `chmod` command.

## Remote file preview

A file path in the conversation opens the right Sidebar's text preview, which
normally reads the Session's local filesystem. In a remote workspace that
filesystem is only the empty placeholder, so the click used to fail. The plugin
registers an `extension`-band tab type that claims
`dsh-resource://file/session/<sessionId>/<path>` addresses only for remote
Sessions:

- a remote-workspace Session is recognized from its bound placeholder `cwd`;
- a Session on the legacy global channel is recognized from the Host's set of
  Sessions that registered the remote tool set;
- every other Session keeps the shipped local preview, unchanged.

Claiming happens without a round trip: the workspace bindings are fetched at
load, cached in browser storage, and refreshed when the Session catalog changes
or the Settings page opens. The tab body then reads through the same SSH
connection and the same workspace-root confinement as the `read` tool. The
viewer shows line numbers, wrapping, copy, and a reload action; a tool row's
line reference scrolls to and briefly highlights that line. Raster images
(PNG, JPEG, GIF, WebP, BMP, ICO, AVIF) render inline. Text above 2 MiB shows
its head, the viewer builds at most 5000 lines at a time with a **Show more
lines** control, images above 8 MiB are refused whole, and binary or
invalid-UTF-8 files say why they cannot be shown. Nothing read for a preview is
written to the local disk.

The Host route behind it is `POST /api/dsh-ssh-scper/preview/read`; it passes
the same web-server admission and owner check as the other plugin routes and
never returns a credential.

## Remote interactive terminals

DSH's terminal controller resolves its execution providers from the owning
Agent. For a Session in a remote Workspace the plugin installs Agent-scoped
remote `subprocess`, `workingDirectory` and `sandbox` facades over the same SSH
connection used by tools. Local Sessions and other Agents keep the shipped
local providers.

- **Sidebar terminal (user):** opens the selected remote shell in the remote
  Workspace root on the remote host. The initial directory, shell picker, tab
  title and resize/reconnect flow come from DSH's stock terminal UI. Shell
  discovery (`zsh`, `bash`, `fish`, `pwsh`, `powershell`, `cmd`, as available)
  runs on the remote host, not this machine.
- **Agent terminals:** `terminal_open`, `terminal_send`, `terminal_read`,
  `terminal_signal`, `terminal_close` and `terminal_list` use the same remote
  PTY and working directory. A `cwd` passed by `terminal_open` is mapped from
  the local placeholder path into the remote workspace (workspace-relative
  paths stay relative to the root).
- **Environment and shell:** the shell is started with DSH's requested `TERM`
  (`xterm-256color`), dimensions, Agent environment (for example
  `DSH_SESSION_ID`, `PAGER`, `GIT_PAGER`) and the remote user's own
  environment. No local shell or helper process is started for the terminal.
- **Exit and cleanup:** closing a tab closes the SSH PTY channel; closing the
  remote shell reports its exit code in DSH. If the SSH transport drops, the
  terminal shows DSH's failed state; it is not silently restarted locally.

Remote terminals have the SSH user's full privileges on the remote host. They
are not wrapped by DSH's local sandbox:

- Agent-opened terminals in a restricted DSH sandbox mode (`read-only` or
  `workspace-write`) fail with `REMOTE_SANDBOX_UNAVAILABLE` instead of running
  unconfined under a sandbox badge. Use a remote Session in
  `danger-full-access`, or open a user terminal in the sidebar (DSH user
  terminals are independent of the Agent sandbox by design).
- SSH exec channels do not expose the remote foreground process group. DSH's
  terminal remains fully interactive, but Agent `terminal_send` readiness falls
  back to output silence/timeout instead of `stdin_read`; hand-back may ask for
  confirmation. Signals are sent through the SSH signal request.
- Read-only remote Workspaces hide the Agent terminal writing tools. A sidebar
  terminal opened by the person still runs with the remote user's privileges,
  like other user terminals in DSH.

## Security model

- Passwords and key passphrases are stored in `$DSH_HOME/dsh-ssh-scper/vault.json`,
  sealed with Windows DPAPI in the current user's scope. The file cannot be
  decrypted by another Windows account or on another machine. On non-Windows
  platforms the vault uses AES-256-GCM with an owner-only key file, which is
  obfuscation rather than a hardware-backed boundary.
- Host keys are trust-on-first-use with SHA-256 pinning. An unknown key is
  collected and refused before authentication; a changed key is a hard abort.
- Credentials never reach the Web client, the model, or logs. The plugin opens
  no network listener: the Web routes are served by the existing DSH loopback
  server. The route is admitted by that server before the plugin handler runs
  (`auth: 'required'`, the default since 0.2.2-rc.2), so a loopback request
  without a valid DSH browser session is refused by the authentication provider
  (401/503) even though it arrives on 127.0.0.1. The handler then requires the
  owner Peer, so a viewer in the same page cannot save or test connections, and
  keeps a same-origin loopback check as defense in depth.
- `remote_upload` / `remote_download` keep their local side inside the session's
  local DSH workspace directory. Paths are canonicalized with `realpath`; `..`
  escapes, absolute paths outside the workspace, symlinked sources/targets and
  reserved Windows device names are refused. Uploads are capped at 64 MiB and
  download targets must be plain files whose parent directory already exists.
  Untrusted content seen through the SSH channel therefore cannot use these
  tools to read local secrets or write arbitrary local files.
- The key-file **Browse…** button spawns one bundled PowerShell script
  (`lib/pick-file.ps1`) that shows a Win32 `OpenFileDialog` on the host. The
  dialog title, filter and initial directory arrive through environment
  variables (never as PowerShell source), and only the selected path is read
  back. The script is a local chooser: no file content leaves the machine.
- Remote file tools are confined to the configured workspace root, including
  case-insensitive Windows containment and both Windows SFTP path spellings.
  `bash`/`pwsh` and remote terminals are normal shells on the remote host and
  are not confined by the DSH local sandbox; they run with the SSH user's
  privileges. Use read-only mode when the session should not run commands;
  read-only mode removes inherited local workspace tools, hides the Agent
  terminal writing tools, and registers only the remote read set. A terminal
  opened by the person in the sidebar remains a user action.

## How remote tools work

The plugin keeps DSH's native tool names through per-agent scope shadowing; it
does not require DSH's optional execution-host daemon or a remote Node runtime.
On first use of a remote Workspace it opens one SSH/SFTP connection, probes the
OS and shells, and then serves all tools over that connection:

- `read`, `write`, `edit`, `apply_patch` and `read_image` use SFTP file reads
  and atomic temp-file/rename writes. `apply_patch` interprets the Codex-style
  patch locally, preflights the complete patch before changing anything, and
  then commits operations in order (a failure leaves truthful partial results).
- `grep` and `glob` walk directories over SFTP in Node. They include hidden
  entries, skip common VCS/vendor directories (`.git`, `node_modules`, virtual
  environments, caches), skip files over 4 MiB for content search, and cover
  the usual `**`, `*`, `?`, `{a,b}` and `[abc]` glob forms. No remote `rg`,
  `grep`, `find`, Python or PowerShell search helper is used.
- `bash` runs a fresh remote POSIX shell; `pwsh` runs a fresh remote PowerShell
  (Windows PowerShell 5.1 by default, or `pwsh` 7 when available). Both return
  the same foreground result envelope as DSH's shipped shell tools. Shell calls
  are foreground-only; DSH background jobs (`run_in_background`/`job_*`) remain
  local.
- `remote_upload` / `remote_download` move file bytes over SFTP, preserving the
  executable bit as described above.
- Interactive terminals allocate a PTY on that same SSH connection for the Agent's
  scoped subprocess provider. The terminal controller receives the remote
  `subprocess` and `workingDirectory` facades from the Agent context, so its
  stock shell picker, screen buffer, resize, reconnect and terminal tools keep
  working unchanged. Local Sessions never see these facades.

No `.dsh-ssh/agent.py` is installed now. Existing copies from ≤0.5.0 are
harmless and can be deleted manually; they are never started by this release.

## Limits

- Remote mode applies to sessions created after the channel is enabled.
- DSH's sidebar file tree, workspace-files browser and workspace picker still
  show the local placeholder, and their file rows open the placeholder. Only the
  conversation's file links preview the remote content, together with the
  model-facing tools and their prompt section. (A placeholder file row whose
  relative path exists on the remote host resolves to the remote file, because
  the tab type keys on the Session, not on where the link came from.)
- A remote preview is a snapshot re-read on demand; there is no automatic file
  watch over SSH. The pane's reload action re-reads the file.
- Remote previews stay inside the configured workspace root, like the `read`
  tool; an absolute path outside it is refused.
- A Session created on the legacy global channel is recognized as remote only
  after its agent registers the remote tool set. A Host restart therefore
  forgets that mapping until the Session is prompted again, while a
  remote-workspace Session is recognized from its bound `cwd` regardless.
- `bash` / `pwsh` run with the SSH user's full privileges on the remote host.
- Interactive remote terminals reuse the Session's SSH connection. If it drops,
  the open terminal enters DSH's failed state; reopening creates a new remote
  terminal (there is no local fallback).
- SSH exec channels do not expose the remote foreground process group, so Agent
  terminal readiness falls back to output silence/timeout and hand-back may ask
  for confirmation. The sidebar terminal UI itself remains fully interactive.
- Agent terminals in restricted DSH sandbox modes fail with
  `REMOTE_SANDBOX_UNAVAILABLE`; the sidebar user terminal and
  `danger-full-access` Agent terminals run with the remote user's privileges.
- The local side of `remote_upload` / `remote_download` is limited to the
  session's local DSH workspace directory — for a remote workspace that is the
  local placeholder directory `$DSH_HOME/dsh-ssh-scper/workspaces/…` that the
  sidebar shows as the workspace. There is no way to transfer an arbitrary
  local path from the agent; move files in or out of that folder with the
  host's own file manager.
- One channel can be active at a time.
- Windows host keys are displayed in OpenSSH `SHA256:<base64>` form.
- The native key-file chooser is Windows-only. On other platforms **Browse…**
  reports that the system dialog is unavailable and the path stays editable.
- After installing or updating the plugin, restart DeepSeek Harness (or let the
  plugin manager recompose) so the Host half and the browser bundle are reloaded.
- SFTP is required by all remote file tools. The plugin reports a clear
  `SFTP_FAILED` error when the server has SFTP disabled; it does not fall back
  to shell-based file copies.

## Verification performed

- `test/integration.mjs` — 37 checks against the bundled loopback paramiko
  SSH/SFTP server. The suite was run on Windows against both the Git Bash login
  harness (port 2222) and `--shell pwsh` (port 2223, Windows PowerShell login);
  both runs passed. Coverage includes the vault/host-key flow, dead-transport
  rebuild, native platform and shell detection, SFTP read/write/list,
  `glob`/`grep`, the complete native tool set (`read`, `write`, `edit`,
  `apply_patch`, `read_image`, `glob`, `grep`, `bash`, `pwsh`, `remote_upload`,
  `remote_download`), patch preflight/atomic refusal and add/update/move/delete
  commits, shell timeout and exit markers, read-only tool omission plus the
  inherited-tool restriction, key auth, vault import and reload,
  remote-workspace binding, transfer confinement, remote preview reads, and
  remote terminals: environment/root resolution, PTY shell I/O, resize and
  environment propagation, exit codes and termination for Git Bash and Windows
  PowerShell shells, plus Agent-scoped service isolation and restore.
- `test/remote-terminal.mjs` — 12 no-server checks for terminal command
  construction (POSIX, PowerShell, cmd and Git Bash quoting), PTY handle I/O,
  resize, signals, exit and error settlement, idempotent termination, remote
  shell-environment and executable discovery (including PowerShell
  `Get-Command` and cmd absolute paths), remote cwd mapping and confinement,
  directory validation, the restricted-sandbox guard, and Agent-scope service
  isolation including overlapping reload cleanup.
- `test/remote-env.mjs` — 11 no-server checks for POSIX and Windows workspace
  paths (including `/C:/...` and `C:/...` SFTP forms and case-insensitive
  Windows containment), shell quoting, PowerShell and POSIX `pwsh` wrappers,
  Linux platform detection, DSH-style glob semantics, execute-bit preservation
  for shebang uploads, and the Codex-style patch parser/applier. The POSIX
  branches are also covered by these deterministic
  path/wrapper checks; the paramiko harness on this Windows host exercises the
  Windows-native server paths end to end.
- `test/preview-routing.mjs` — the browser bundle's tab-type claim, driven against
  the real client factory with a fake loader, Session catalog and plugin routes:
  a bound remote-workspace Session and a legacy global-channel Session are
  claimed, while local, unknown, absolute and non-address strings stay with the
  shipped preview; the tab body registers under the definition id. It also
  drives the sidebar icon decoration: a row with `workspace:<remoteWorkspaceId>`
  receives the remote marker and masked folder-plus-globe style while a local
  row does not.
- `test/local-paths.mjs` — the transfer boundary in isolation: canonical root,
  `..` and absolute escapes, sibling-directory prefix confusion, symlinked
  source/target, missing parents, directories, reserved Windows device names
  and the upload size cap.
- `test/preview.mjs` — the preview classifier: UTF-8 text and line counts, empty
  files, NUL and invalid-UTF-8 rejection, raster-image MIME and caps, and SVG
  staying source text.
- `test/validate-schemas.mjs` — every tool output schema validated by the
  harness's own `assertSupportedJsonSchema` inside the DSH runtime: 11/11
  accepted (`read_image` included).
- `test/render-check.mjs` — the browser bundle evaluates as a lazy factory,
  registers the Settings page, all three workspace-flow holes and the remote
  preview type/body, renders the Settings page and the preview's loading state,
  and renders the Local/Remote new-workspace dialog (including the Explorer
  action and the theme-aware button label). It models the slot core's
  single-slot rule — the shipped picker starts at priority 0 in each hole — so
  registering the flow at priority 0 fails the test instead of the live page.
- `test/routes.mjs` — mounts the real `apply()` on the shipped web-server route
  contract and speaks HTTP to it: prefix registration, `state`, `fs/list`,
  `connection/save` (secrets stay out of the response), `fs/pick-file`,
  `preview/sessions`, `preview/read` refusing a non-remote Session, JSON 404
  for unknown actions, the route's required admission refusing an unauthenticated
  request before the handler (503), the owner-only Peer gate (403), and the
  cross-origin fence.
  This is the regression test for the "HTTP 404" every plugin request used to
  receive when the prefix path carried a trailing slash.
- `test/seed-enabled.mjs` is a development helper, not a test.

### Reproduce the checks

`test/integration.mjs` and `test-ssh-server/verify.js` run against the bundled
SSH/SFTP test double: a loopback-only (`127.0.0.1:2222`) paramiko server with
fake credentials, never a real host. It needs Python + paramiko for the test
double only (never on the remote host). Start it first — it generates its own
host key, client key and fingerprint on first run:

```sh
npm install                                 # ssh2, for both suites
python test-ssh-server/server.py            # Git Bash login, 127.0.0.1:2222
node --test test/integration.mjs            # 37 checks, including remote terminals
node test-ssh-server/verify.js              # 9 steps at the ssh2 layer
node test/remote-env.mjs                    # 11 POSIX/Windows adapter checks
node test/remote-terminal.mjs                # 12 remote-terminal unit checks (no server)
```

To exercise a Windows-native PowerShell login, start a second copy on another
port and point the suite at it:

```sh
python test-ssh-server/server.py --port 2223 --shell pwsh --workspace ./test-ssh-server/workspace-pwsh
TEST_SSH_PORT=2223 node --test test/integration.mjs
```

`test/render-check.mjs` renders the browser bundle and needs react and
react-dom, which are not plugin dependencies:

```sh
npm install --no-save react react-dom
node test/render-check.mjs
```

`test/seed-enabled.mjs` is a helper rather than a test: with `DSH_HOME` pointing
at a harness home, it stores an enabled channel to the test server so a live
session can exercise the remote tools.
