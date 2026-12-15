# dsh-ssh-scper

SSH / SCP-er remote workspace for DeepSeek Harness.

Turn a saved SSH connection into the agent's workspace: while a channel is on,
the standard `read`, `write`, `edit`, `grep`, `glob` and `bash` tools run on the
remote host instead of the local machine, and new sessions get a prompt section
that names the remote root. The local session directory is untouched, so no
local file is read or written by those tools. The plugin is built on the same
connection model as the SSH/SCP-er desktop app and can import its vault.

The right Sidebar can also preview remote files. Clicking a file path in the
conversation (a read/write/edit row, a diff card, a search result) opens the
shipped preview tab; for a Session in a remote workspace the plugin reads the
file over SSH instead of from the empty local placeholder, so the click no
longer ends in "file not found".

## Compatibility

This release (`0.5.0`) targets DeepSeek Harness `0.3.0-rc.2` and declares
`engines.dsh: ^0.3.0-rc.2` — the 0.3 release line, including `0.3.0` final and
later 0.3 patches. The plugin relies on that release's WebServer
admission/owner-Peer contract and on the current slot shadowing semantics. It
does not claim compatibility with the DSH 0.2.x line.

## Install

Install the package; a checkout is only needed to develop it.

1. In DeepSeek Harness open **Settings → Plugins → Add plugin** (or use
   `plugin_manager install_bundle`) and name `dsh-ssh-scper` (from npm, once
   published), its `name@version`, or the absolute path of a packed `.tgz`
   built with `npm pack`.
2. The first run of a **package** install (npm name or `.tgz`) stops with
   `ERR_PNPM_IGNORED_BUILDS` naming `ssh2` and `cpu-features`. pnpm 11 blocks
   dependency build scripts until the profile allows them, and DSH treats that
   run as a failed install: it restores the profile's `package.json` and
   `pnpm-lock.yaml` and reports both names as pending builds. Approve them and
   retry once; the second run succeeds. dshmarket offers the same step as
   **Allow build scripts and retry**.
3. Let the plugin manager recompose (or restart DeepSeek Harness when it asks),
   then refresh the Web page.
4. Open **Settings → SSH / SCP-er**.

### Why the build approval

`ssh2` builds an optional native crypto accelerator, and `cpu-features` is its
optional dependency; neither is required. When the approval is granted on a
machine without a matching compiler toolchain, both scripts log a failure and
`ssh2` runs in pure JavaScript — which is how the checks below were run.
Approval is a profile-level permission (`allowBuilds` in the profile's
`pnpm-workspace.yaml`), not a plugin setting, so it is asked once per profile.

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
- Remote: every model-facing file/shell tool in sessions of that workspace, and
  the content of a file previewed from that Session's conversation.
- The sidebar file tree therefore shows the empty placeholder, not the remote
  directory; use the agent's tools, a conversation file link, or the Settings
  page to inspect remote files.
- `remote_upload` / `remote_download` are the only tools that touch the local
  machine, and only the local DSH workspace directory: put a file into the
  workspace folder (the placeholder shown in the sidebar) to upload it;
  downloaded files land there.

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
- Remote file tools are confined to the configured workspace root. `bash` is a
  normal shell on the remote host and is not confined; use read-only mode when
  the session should not run commands.

## How remote tools work

On first connection a single-file Python 3 helper is uploaded to
`<workspace>/.dsh-ssh/agent.py` and registered in `.git/info/exclude`, so it
never appears in `git status`. The helper serves fast recursive `grep` and
`glob` over one SSH channel (using `rg` when installed, otherwise a bounded
Python scanner). If the remote host has no usable `python3`, the plugin falls
back to SFTP and shell utilities; file reads and writes always use SFTP.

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
- `bash` runs with the SSH user's full privileges on the remote host.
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

## Verification performed

- `test/integration.mjs` — 28 checks against a local paramiko SSH/SFTP server:
  DPAPI vault round-trip, unknown host key refused with a fingerprint, pinned
  connect, dead-transport rebuild, exec stdout/stderr/exit codes, SFTP
  read/write/list, helper glob/grep, every tool's exact result envelope, timeout
  marker, read-only tool set, key auth, SSH-SCP-er vault import, vault reload,
  remote-Workspace placeholder + DSH workspace + session-cwd binding, the
  Local-tab directory listing, the transfer boundary (a workspace file uploads;
  a path outside the local workspace is refused for both upload and download),
  and remote preview reads (UTF-8 text with line count, an absolute path inside
  the root, an inline PNG, a binary file, refusal outside the root, and a local
  Session refused).
- `test/preview-routing.mjs` — the browser bundle's tab-type claim, driven against
  the real client factory with a fake loader, Session catalog and plugin routes:
  a bound remote-workspace Session and a legacy global-channel Session are
  claimed, while local, unknown, absolute and non-address strings stay with the
  shipped preview; the tab body registers under the definition id.
- `test/local-paths.mjs` — the transfer boundary in isolation: canonical root,
  `..` and absolute escapes, sibling-directory prefix confusion, symlinked
  source/target, missing parents, directories, reserved Windows device names
  and the upload size cap.
- `test/preview.mjs` — the preview classifier: UTF-8 text and line counts, empty
  files, NUL and invalid-UTF-8 rejection, raster-image MIME and caps, and SVG
  staying source text.
- `test/validate-schemas.mjs` — every tool output schema validated by the
  harness's own `assertSupportedJsonSchema` inside the DSH runtime.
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
- Live reachability probe: the saved SSH-SCP-er connection (key auth, pinned
  SHA-256) connected through `RemoteWorkspace.test()` in 2.3 s, its fingerprint
  matched the pin, its remote root resolved, and `echo dsh-scper-ok` returned
  exit 0 — that server is reachable; the reported failure was the Web route,
  not SSH.
- Manual end-to-end check in a live DSH session: `bash`/`read`/`grep`/`glob`
  executed inside the SSH workspace root, not the local session directory.
- In the live DSH `0.3.0-rc.2` Web GUI with this checkout linked as the profile
  bundle, the client half was checked through the accessibility tree: all three
  `*.directoryFlow` slots report `dsh-ssh-scper` at priority -1 as the active
  occupant with the shipped picker shadowed at 0, and `settings.section` plus
  `sidebar.right.pane.tab` carry this plugin's entries. **Settings → SSH 远程**
  rendered live state from the Host route; its **创建远程工作区** dialog showed
  the saved connections, and the sidebar **添加工作区** action opened the
  Local/Remote flow whose Local tab listed the host directory through the
  plugin route. Both dialogs were cancelled without changing data. The remote
  preview pane and pixel-level layout were not visually inspected; check them
  after installation. If another plugin wins a directory-flow slot, use
  **Settings → SSH 远程 → 远程工作区** to create and open a remote workspace.

### Reproduce the checks

`test/integration.mjs` and `test-ssh-server/verify.js` run against the bundled
SSH/SFTP test double: a loopback-only (`127.0.0.1:2222`) paramiko server with
fake credentials, never a real host. Start it first — it generates its own host
key, client key and fingerprint on first run:

```sh
npm install                                 # ssh2, for both suites
python test-ssh-server/server.py            # listens on 127.0.0.1:2222
node --test test/integration.mjs            # 28 checks
node test-ssh-server/verify.js              # 9 steps at the ssh2 layer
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
