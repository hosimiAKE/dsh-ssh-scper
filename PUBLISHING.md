# Publishing and marketplace listing

Verified on 2026-12-15 against DSH 0.3.0-rc.2, dshmarket 1.88.1,
pnpm 11.28.5, and npm 12.2.3. Re-check these steps after a DSH, pnpm, or npm
major upgrade.

Current checkout version: `dsh-ssh-scper@1.0.0`. The last published release at
the time of writing was `0.5.0` (633,011-byte tarball, integrity verified);
publish 1.0.0 with the steps below after the release review.

## Publish a release

Prerequisites: publish access to the npm package and an npm account with
two-factor authentication enabled for authorization and publishing. Current npm
releases authenticate an interactive publish through a browser passkey /
security key; `npm login --auth-type=web` starts that flow and writes the token
to the user npmrc. Use npm 12 or newer (it requires Node 24.15+; DSH 0.3's
bundled Node 24.22.3 is sufficient). A package-scoped credential or an old
bypass-2FA token is not needed.

```sh
npm login --auth-type=web
npm whoami                    # must print the publishing account
npm ci --ignore-scripts       # clean, lockfile-pinned dependencies, no native builds
node --check index.js
node --check client.js
node --test test/local-paths.mjs test/preview.mjs test/preview-routing.mjs
node --test test/routes.mjs
node test/render-check.mjs   # needs react + react-dom available
npm pack --dry-run --json
npm publish
npm view dsh-ssh-scper version engines.dsh repository.url dist.tarball
```

Do not run these from a profile directory. The package is unscoped, so
`npm publish` needs no `--access public`. Bump `version` for another release;
never reuse a version that is already in the registry. When npm prints
`Authenticate your account at`, press Enter to open the browser page, choose
the passkey/security key, and approve it there; npm retries and prints
`+ dsh-ssh-scper@<version>`.

### A new package name on the first publish

For a brand-new package name, npm can answer `+ dsh-ssh-scper@0.5.0` while the
registry document first contains only a `0.0.0-stage` placeholder, then fill in
the real version a couple of minutes later. In the 2026-12-15 run this window
was about 2.5 minutes, and a retry during it returned
`E409 Cannot publish over previously staged version "0.5.0"` (do not bump the
version to work around that). Treat the release as ready only when the
registry document has `dist-tags.latest` equal to the new version, the matching
tarball downloads, and its shasum/integrity match. If it still does not appear,
run `npm stage list`; a staged version can be approved with 2FA on npmjs.com's
Staged Packages page or with `npm stage approve <stage-id>`. Staging is not a
reason to resubmit the catalog entry or change the version immediately.

### The published tarball

`package.json` declares `"bundledDependencies": ["ssh2"]`. `npm pack` therefore
adds ssh2 and all of its transitive runtime dependencies to the tarball, in
addition to the files listed in the package's `files` array. On a clean
`npm ci --ignore-scripts` install this is 375 entries (about 634 KB compressed):
the plugin's 16 own files plus `node_modules/{ssh2,asn1,bcrypt-pbkdf,tweetnacl,
safer-buffer,cpu-features,nan,buildcheck}`.

Bundling is deliberate. ssh2 declares an optional native crypto build in its
`install` script; pnpm 11 blocks that script with
`ERR_PNPM_IGNORED_BUILDS`, and npm 12 turns dependency scripts off by default.
The plugin only needs ssh2's pure-JavaScript implementation. Bundling it lets
an npm install finish in a fresh DSH profile without `allowBuilds`, a compiler,
or an install-script approval. Using a clean install with scripts disabled
before packing also ensures no local native `.node` binary for the publisher's
platform leaks into the published tarball. If ssh2 is upgraded, run
`npm ci --ignore-scripts`, review the new packed file list, and test the tarball
again. This is also why the npm tarball is larger than an old source-only
release.

Other manifest invariants:

- `engines.dsh` declares the supported host line (`^0.3.0-rc.2`, verified on
  DSH 0.3.0-rc.2). DSH checks it at install time and at every bundle selection;
  widen it only after verifying a newer host line.
- `dsh.bundle.patch`, `./client`, `./icon` and `./locale/*.json` are exported.
  DSH refuses a package without `dsh.bundle.patch` (`not-bundle`). The plugin
  manager and Settings page read `meta.title`, `meta.description` and
  `icon.svg` from these exports without activating the plugin.
- `files` covers the runtime: `index.js`, `client.js`, `lib/*` (including
  `patch.js` and `pick-file.ps1`; no remote helper script is shipped or
  uploaded anymore), `cordis.patch.yml`,
  `locale/{en,zh}.json`, `icon.svg`, `README.md` and `LICENSE`. Tests, assets
  and this file are not in the npm package.

## Verify an installation

`plugin_manager install_bundle` (Plugins page, agent tool, or `dsh plugin add`)
accepts an npm `name@range`, an absolute directory, a `.tgz` path or URL, and a
Git URL. It runs `pnpm add` in the profile and then checks that one direct
dependency changed, the package declares `dsh.bundle.patch`, its `engines.dsh`
satisfies the host, and its patch parses as a loader overlay. The Plugins page
rolls the profile back on failure. The CLI path shares the package-manager code
but not that rollback; use a scratch profile for release checks.

A publish is not verified by its success message alone:

1. Confirm `npm view` shows the version and a downloadable `dist.tarball`, and
   that `repository.url` points to `hosimiAKE/dsh-ssh-scper`.
2. Build a fresh scratch profile (for a CLI check, point `DSH_HOME` at a
   temporary directory and put DSH's bundled pnpm on `PATH`):
   `dsh plugin --profile releasecheck add dsh-ssh-scper@0.5.0`.
   The scratch profile must not already have an `allowBuilds` entry, and the
   command must exit 0. The published install is an npm package, so pinning the
   just-published version avoids pnpm's release-age delay for a fresh `latest`.
3. `dsh --profile releasecheck --dump-config` must print the bundle row:
   ```yaml
   # == dsh-ssh-scper
   - id: dsh-ssh-scper
     name: dsh-ssh-scper
   ```
4. Import the installed copy
   (`import('<profile>/node_modules/dsh-ssh-scper/index.js')`) and confirm
   `RemoteWorkspace`, `apply`, `inject` and `name`, with
   `inject: ['tools', 'systemPrompt', 'workingDirectory']`. Resolve
   `ssh2/package.json` from the installed package and confirm its bundled
   version.
5. Existing profiles that installed an older `.tgz` or Git link should switch
   to the npm package in the Plugins page/market; a linked checkout does not
   exercise the published tarball.

Measured for 0.5.0 on 2026-12-15: a fresh scratch profile installed
`dsh-ssh-scper@0.5.0` from npm in 15.6 s with exit code 0, no `allowBuilds`
entry, one added package, and the automatic
`minimumReleaseAgeExclude: [dsh-ssh-scper@0.5.0]` entry from pnpm. The
composed config printed the bundle row, the installed import exposed
`RemoteWorkspace, apply, inject, name`, and `ssh2` resolved inside the installed
package at 1.17.0.

Desktop's running profile belongs to the app. Install into it from the Plugins
page or dshmarket, not with `dsh plugin --profile desktop`.

## dshmarket listing and npm mapping

dshmarket's catalog is the curated
[awesome-dsh-plugin](https://github.com/awesome-dsh-plugin/awesome-dsh-plugin)
repository, not the dshmarket repository. An entry is one YAML file under
`data/plugins/`; this plugin's entry is
`data/plugins/hosimiAKE__dsh-ssh-scper.yml`. It was added in PR
[#19225](https://github.com/awesome-dsh-plugin/awesome-dsh-plugin/pull/19225)
and merged on 2026-11-29, with category `remote` and its icon at
`assets/icon-180.png`. No second catalog PR is needed for the npm release, and
the entry must not contain a hand-written `npm:` field.

The catalog discovers the npm package automatically by reading the published
package's `repository` field and matching it to the repository listed in the
YAML. Once a catalog refresh includes the package, `plugins.json` fills in
`npm`, `version` and download statistics; dshmarket's source chooser then
prefers that repo-verified npm package over a release tarball or GitHub source.
For future releases keep `repository.url` pointed at this repository, bump
`version`, publish, and let the catalog rebuild pick up the version. Writing a
custom registry JSON or format-1 Discover index is not part of this listing.
The catalog's `build-site.yml` workflow runs on a daily schedule at 02:23 UTC
(10:23 Asia/Shanghai) as well as on repository pushes and workflow runs, so
allow for the next catalog refresh after publishing. The catalog site reported
`npm: null` immediately after the 2026-12-15 release, before that refresh.

For reference, the merged entry is:

```yaml
url: https://github.com/hosimiAKE/dsh-ssh-scper
name: hosimiAKE/dsh-ssh-scper
category: remote
description:
  en: Runs read, write, edit, grep, glob and bash on a remote host over a saved SSH connection, with an encrypted local vault, pinned host keys and a Sidebar preview of remote files.
  zh: 把保存的 SSH 连接变成工作区：read、write、edit、grep、glob 与 bash 都在远端主机执行，凭据加密保存、主机密钥固定，并可在侧边栏预览远端文件。
icon: https://raw.githubusercontent.com/hosimiAKE/dsh-ssh-scper/main/assets/icon-180.png
```
