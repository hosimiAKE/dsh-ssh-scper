# Publishing and marketplace listing

The DSH-specific facts below were first measured on the DSH 0.2.2-rc.5
installation and its dshmarket 1.73.8 package. The current plugin manifest
targets DSH 0.3.0-rc.2; re-check these facts after a DSH upgrade.

## Quick path (verified on this machine, DSH 0.2.2-rc.5)

```sh
npm login                  # browser flow; the token lands in ~/.npmrc
npm whoami                 # must print your npm user name
npm pack --dry-run         # 16 files
npm publish                # add --otp=<code> if the account uses auth-and-writes
npm view dsh-ssh-scper version engines.dsh
```

The name is unscoped, so no `--access public`; `registry.npmjs.org/dsh-ssh-scper`
answered 404 before the first release, which is what keeps it available. Do not
run these from a profile directory.

### What the install pipeline does with the tarball (measured)

A scratch profile (`dsh plugin --profile scpertest add <abs>/dsh-ssh-scper-0.4.0.tgz`)
failed once, then succeeded:

1. First run: exit 1 with `[ERR_PNPM_IGNORED_BUILDS] Ignored build scripts:
   cpu-features@0.0.10, ssh2@1.17.0`. This path leaves the dependency and the
   lockfile in place — it does not roll back.
2. Add to that profile's `pnpm-workspace.yaml`, then rerun the same command:
   ```yaml
   allowBuilds:
     ssh2: true
     cpu-features: true
   ```
   The rerun exits 0. Both native builds fail (no usable toolchain here:
   `cpu-features` cannot detect a compiler, `ssh2`'s gyp sees
   `enable_thin_lto is not defined`) and both failures are tolerated — ssh2
   falls back to its pure-JavaScript crypto.
3. With `dsh-ssh-scper` in `dsh.profile.bundles`,
   `dsh --profile scpertest --dump-config` prints the composed row:
   ```yaml
   # == dsh-ssh-scper
   - id: dsh-ssh-scper
     name: dsh-ssh-scper
   ```
4. Importing the installed copy (`import('<profile>/node_modules/dsh-ssh-scper/index.js')`)
   exposes named `RemoteWorkspace`, `apply`, `inject`, `name`, with
   `inject: ['tools', 'systemPrompt', 'workingDirectory']`.

The Plugins page and the agent's `plugin_manager` `install_bundle` reach the same
package-manager code, but they add the two extra behaviours this CLI path lacks:
they roll the profile back on failure, and they record `ssh2` / `cpu-features` as
`pendingBuilds` so the page can ask for the build approval instead of leaving it
in YAML. Desktop's profile belongs to the running app, so install into it from
the Plugins page or `install_bundle`, not from `dsh plugin --profile desktop`.

## 1. Before publishing

- The npm name `dsh-ssh-scper` is unclaimed (registry 404) and the package is
  unscoped, so `npm publish` needs no `--access public`.
- `engines.dsh` declares the supported host line (`^0.3.0-rc.2`, verified on
  DSH 0.3.0-rc.2). DSH reads only
  this field, or `@deepseek-ai/dsh-*` peer ranges when it is absent, at install
  time and at every bundle selection; a host outside the range is refused. Bump
  it when a release is verified on a new DSH line.
- The package still declares `dsh.bundle.patch`, `./client`, `./icon` and
  `./locale/*.json`. DSH refuses a package without `dsh.bundle.patch`
  (`not-bundle`), and the plugin manager and Settings page read the title,
  description and icon from the exported locale files and `icon.svg` without
  activating the plugin.
- `npm pack --dry-run` must list 16 files: `index.js`, `client.js`, `lib/*`
  (including `remote-helper.py` and `pick-file.ps1`), `cordis.patch.yml`,
  `locale/en.json`, `locale/zh.json`, `icon.svg`, `README.md`, `LICENSE`,
  `package.json`. A file outside `files` is not part of a published install even
  though a `link:` source install can still reach it.

```sh
npm pack --dry-run          # inspect the list before every release
npm publish                 # needs npm credentials
```

## 2. What DSH does with the spec

`plugin_manager install_bundle` (Plugins page, agent tool, or `dsh plugin add`)
accepts an npm `name@range`, an absolute directory, a `.tgz` path or URL, and a
Git URL. It runs `pnpm add` in the profile and then checks, in order:

1. exactly one direct dependency changed (`ambiguous-install`);
2. the package declares `dsh.bundle.patch` (`not-bundle`);
3. the installed manifest satisfies `engines.dsh` (`incompatible-version`);
4. every patch file parses as a loader overlay.

In `install_bundle` any failure restores the profile's `package.json` and
`pnpm-lock.yaml`; a rejected post-install check reinstalls the previous lockfile.
This is why a partially installed plugin never stays half-selected. The
`dsh plugin` CLI path shares the package-manager code but not that rollback: after
a pnpm failure the dependency record stays, as the measured run above shows.

### The build-approval step

`ssh2` and its optional `cpu-features` declare install scripts, and pnpm 11 runs
no dependency script until the profile allows it. The first install therefore
fails with `ERR_PNPM_IGNORED_BUILDS`; DSH records both names in the profile's
`pnpm-workspace.yaml` as `allowBuilds: {ssh2: "set this to true or false", ...}`
and returns them as `pendingBuilds`. The second call with those names approved
persists `allowBuilds: {ssh2: true, cpu-features: true}` and succeeds. The native
crypto build is optional: when it fails (no matching compiler toolchain), ssh2
falls back to pure JavaScript, which is how this plugin is tested.

A `link:` source install does not go through this: pnpm installs nothing for the
linked directory, and `ssh2` resolves from the checkout's own `node_modules`.

## 3. The two marketplaces

### dshmarket (installed in this profile)

The market is the `dshmarket` bundle. Its catalog is the curated
`awesome-dsh-plugin` list, fetched live from `awesome-dsh-plugin.com/plugins.json`
(or a mirror); the install route accepts only sources present in that catalog.
An entry is a PR to
[awesome-dsh-plugin](https://github.com/awesome-dsh-plugin/awesome-dsh-plugin),
not to the market repository. The catalog's format-1 entry for this plugin would
look like:

```json
{
  "name": "dsh-ssh-scper",
  "title": "hosimiAKE/dsh-ssh-scper",
  "description": {
    "en": "SSH remote workspace: the agent reads, edits, searches and runs commands on the remote host, and file links preview remote files.",
    "zh": "SSH 远程工作区：会话在远端读取、编辑、搜索文件并执行命令，点击文件路径直接预览远端文件。"
  },
  "homepage": "https://github.com/hosimiAKE/dsh-ssh-scper#readme",
  "repository": { "url": "https://github.com/hosimiAKE/dsh-ssh-scper" },
  "metadata": { "category": "remote" },
  "versions": [
    { "version": "0.5.0", "source": { "type": "npm" }, "engines": { "dsh": "^0.3.0-rc.2" } }
  ]
}
```

The catalog maintainers own the final shape (category ids, `publishTimestamp`,
labels); the fields above are the ones the market reads. Installs prefer the npm
package, then a GitHub Release tarball, then the repository source, so publishing
to npm first is what keeps the market install quick and git-free. Update checks
compare npm versions, or the pinned commit for Git-sourced entries.

### DSH Discover (experimental plugin-market bundle)

`@deepseek-ai/dsh-experimental-plugin-market-bundle` adds a **Discover** tab
backed by self-hosted indexes. It ships with no index URL and no central
submission: the user adds an index under **Plugins → Discover → Index sources**.
An index is one JSON document in the format-1 shape:

```json
{
  "format": 1,
  "title": "hosimiAKE plugins",
  "plugins": [
    {
      "name": "dsh-ssh-scper",
      "description": { "en": "SSH remote workspace for DeepSeek Harness." },
      "icon": "https://raw.githubusercontent.com/hosimiAKE/dsh-ssh-scper/main/icon.svg",
      "repository": { "url": "https://github.com/hosimiAKE/dsh-ssh-scper" },
      "versions": [
        {
          "version": "0.5.0",
          "publishTimestamp": 1795000000,
          "source": { "type": "npm" },
          "engines": { "dsh": "^0.3.0-rc.2" }
        }
      ]
    }
  ]
}
```

Constraints worth knowing before hosting one:

- `publishTimestamp` is Unix **seconds**, and versions are sorted by semver
  descending by the reader, so entries may be listed in any order.
- The install target is derived, never authored: npm versions install as
  `name@version`, Git versions as `git+<https url>#<40-hex commit>` with an
  optional `path:` fragment.
- A Git version needs a canonical https URL and a lowercase full commit SHA.
- Icons are either an https URL (or an index-origin URL) or a `data:` URL of at
  most 32 KiB decoded, restricted to SVG, PNG, JPEG and WebP.
- Fetching rejects redirects and has a 15-second deadline; failing / offline
  indexes are reported per URL, with no stale fallback.
- The detail pane reads the package's locale `meta.detail` document, then its
  `README.md`, then the repository README; the document is capped at 1 MiB and
  relative images at 5 MiB.
- Discover installs the exact version but leaves it disabled: the dialog's done
  screen offers the enable action, and the saved dependency is pnpm's default
  range, not `--save-exact`.

An index can live anywhere public that the Host process can reach (a raw
GitHub file, jsDelivr, a static site); the Host fetch sends no CORS requirement.

## 4. Release checklist

1. `npm pack --dry-run` — 16 files, sizes sane.
2. `node --check index.js` and `node --check client.js`.
3. Install the packed `.tgz` in a scratch profile:
   `dsh plugin --profile <scratch> add <abs path>.tgz` fails once with ignored
   builds, approve `ssh2` + `cpu-features` in that profile's
   `pnpm-workspace.yaml`, rerun; then add the bundle to
   `dsh.profile.bundles` and `dsh --profile <scratch> --dump-config` must show
   the `dsh-ssh-scper` row.
4. Import the installed copy (`import('<profile>/node_modules/dsh-ssh-scper/index.js')`)
   and confirm `apply`, `name`, `inject`.
5. Publish, then submit the catalog PR / host the Discover index.
6. After a DSH β/rc upgrade: reinstall from npm, restart, and widen
   `engines.dsh` only after the plugin is verified on that line.
