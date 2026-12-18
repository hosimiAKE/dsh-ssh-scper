/**
 * Integration test for the dsh-ssh-scper plugin modules against the local
 * paramiko test server (test-ssh-server/). Not shipped with the bundle.
 *
 * Run: node --test test/integration.mjs  (or node test/integration.mjs)
 */
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'
import { Vault, readSSHSCPerVault, vaultPath } from '../lib/vault.js'
import { RemoteConnection } from '../lib/ssh.js'
import { createRemoteTools } from '../lib/tools.js'
import { createRemoteTerminalStack, RemoteSubprocessRuntime } from '../lib/terminal.js'
import { RemoteWorkspace } from '../index.js'

const HOST = '127.0.0.1'
const PORT = Number(process.env.TEST_SSH_PORT || 2222)
const PASSWORD = 'test-pass-123'
// The harness writes its host key, client key and fingerprint on first start,
// so it has to be running (or to have run once) before this suite is imported.
const harnessFile = (name) => new URL(`../test-ssh-server/${name}`, import.meta.url)
const EXPECTED_FINGERPRINT = await readFile(harnessFile('host_key_fingerprint.txt'), 'utf8')
  .then((text) => text.trim())
  .catch(() => {
    throw new Error(
      'test-ssh-server/host_key_fingerprint.txt is missing — start the harness first '
      + '(cd test-ssh-server && python server.py), then re-run this suite.',
    )
  })
const KEY_PATH = harnessFile('client_key').pathname.replace(/^\/([A-Za-z]:)/, '$1')

const results = []
async function check(label, fn) {
  try {
    await fn()
    results.push({ label, ok: true })
    console.log(`PASS  ${label}`)
  } catch (error) {
    results.push({ label, ok: false, error })
    console.log(`FAIL  ${label} -> ${error?.stack ?? error}`)
  }
}

const home = await mkdtemp(join(tmpdir(), 'dsh-scper-test-'))
process.env.DSH_HOME = home
// Local transfer tools may only touch this session's local DSH workspace.
const localWorkspace = join(home, 'local-workspace')
await mkdir(localWorkspace, { recursive: true })
const file = vaultPath(home)
const vault = new Vault(file)
let profileId
let readOnlyId
let connection

await check('vault: save password connection (DPAPI)', async () => {
  const saved = await vault.upsert({
    name: 'local test',
    host: HOST,
    port: PORT,
    username: 'tester',
    authType: 'password',
    remoteRoot: '.',
    password: PASSWORD,
  })
  profileId = saved.id
  const record = await vault.get(profileId)
  assert.equal(record.password, PASSWORD)
  assert.equal(saved.hasPassword, true)
  assert.equal(JSON.stringify(saved).includes(PASSWORD), false)
})

await check('ssh: unknown host key is refused with a fingerprint', async () => {
  const profile = await vault.get(profileId)
  connection = new RemoteConnection(profile, { localWorkspaceRoot: process.cwd() })
  await assert.rejects(() => connection.connect(), (error) => {
    assert.equal(error.code, 'HOST_KEY_UNKNOWN')
    assert.equal(error.fingerprint.value, EXPECTED_FINGERPRINT)
    return true
  })
  await connection.dispose()
})

await check('vault: pin fingerprint', async () => {
  await vault.pinFingerprint(profileId, { algorithm: 'sha256', value: EXPECTED_FINGERPRINT })
  const record = await vault.get(profileId)
  assert.equal(record.fingerprint.value, EXPECTED_FINGERPRINT)
})

await check('ssh: connect with pinned key + sftp + native platform detection', async () => {
  const profile = await vault.get(profileId)
  connection = new RemoteConnection(profile, { localWorkspaceRoot: process.cwd() })
  await connection.connect()
  assert.equal(connection.fingerprint, EXPECTED_FINGERPRINT)
  assert.ok(connection.remoteRoot && connection.remoteRoot.length > 1, `remoteRoot=${JSON.stringify(connection.remoteRoot)}`)
  assert.equal(connection.remoteRoot.endsWith('/'), false)
  assert.ok(['posix', 'windows'].includes(connection.platform), `platform=${connection.platform}`)
  assert.ok(connection.bashAvailable || connection.pwshCommand !== null, 'at least one native shell must be detected')
})

await check('ssh: exec stdout/stderr/exit code', async () => {
  const ok = connection.bashAvailable
    ? await connection.exec('printf "hello\\n"; printf "warn\\n" >&2; exit 3')
    : await connection.exec("Write-Output 'hello'; [Console]::Error.WriteLine('warn'); exit 3", { dialect: 'pwsh' })
  assert.equal(ok.code, 3)
  assert.match(ok.stdout, /hello/)
  assert.match(ok.stderr, /warn/)
})

await check('ssh: a dead transport is detected and connect() rebuilds it', async () => {
  const profile = await vault.get(profileId)
  const probe = new RemoteConnection(profile, { localWorkspaceRoot: process.cwd() })
  await probe.connect()
  assert.equal(probe.isAlive(), true)
  // Simulate the transport loss that follows an idle NAT/sshd timeout or the
  // machine sleeping: ssh2 keeps the client object, but every call throws
  // "Not connected" from now on.
  probe.client._sock.destroy()
  await new Promise((resolve) => setTimeout(resolve, 200))
  assert.equal(probe.isAlive(), false)
  const started = Date.now()
  await probe.connect()
  assert.equal(probe.isAlive(), true)
  const result = await probe.exec('echo reconnected')
  assert.equal(result.stdout.trim(), 'reconnected')
  assert.ok(Date.now() - started >= 1, 'a rebuild must perform a real handshake')
  await probe.dispose()
})

const writeLocal = async (relative, content) => {
  const absolute = `${connection.remoteRoot.replace(/\/$/, '')}/${relative}`
  await connection.writeFile(absolute, Buffer.from(content, 'utf8'))
  return absolute
}

await check('sftp: write/read/list/stat', async () => {
  await connection.writeFile(`${connection.remoteRoot}/dsh-test.txt`, Buffer.from('alpha\nbeta\n'))
  const read = await connection.readFile(`${connection.remoteRoot}/dsh-test.txt`)
  assert.equal(read.buffer.toString('utf8'), 'alpha\nbeta\n')
  const entries = await connection.readdir(connection.remoteRoot)
  assert.ok(entries.some((entry) => entry.name === 'dsh-test.txt'))
})

await check('native SFTP search: glob finds files modification-ordered', async () => {
  await writeLocal('src/deep/one.js', 'export const one = 1\n')
  await writeLocal('src/two.ts', 'export const two = 2\n')
  const files = await connection.globFiles({ path: connection.remoteRoot, pattern: '**/*.js', hidden: true, maxResults: 50 })
  assert.ok(files.some((entry) => entry.path.endsWith('one.js')), JSON.stringify(files))
})

await check('native SFTP search: grep returns line matches', async () => {
  const result = await connection.grep({ pattern: 'export const two', path: connection.remoteRoot, maxMatches: 100 })
  assert.ok((result.matches || []).some((match) => /two\.ts$/.test(match.path)), JSON.stringify(result))
})

function tool(name, extra = {}) {
  const tools = createRemoteTools({
    connection: () => (connection && !connection.closed ? connection : null),
    readOnly: () => false,
    getAgentCwd: async () => localWorkspace,
    ...extra,
  })
  const found = tools.find((definition) => definition.name === name)
  assert.ok(found, `tool ${name} missing`)
  return found
}

const exec = { signal: new AbortController().signal }

await check('tool read: line envelope + windows', async () => {
  const result = await tool('read').execute({ file_path: 'dsh-test.txt', offset: 1, limit: 10 }, exec)
  assert.equal(result.path, connection.resolvePath('dsh-test.txt'))
  assert.deepEqual(result.lines, [{ number: 1, text: 'alpha' }, { number: 2, text: 'beta' }])
  const content = tool('read').output.render({}, result)[0].text
  assert.match(content, /^<path>.*<\/path>\n<type>file<\/type>\n<content>\n1: alpha/)
  assert.match(content, /\(End of file - total 2 lines\)/)
})

await check('tool write/edit: envelope + literal edit', async () => {
  const written = await tool('write').execute({ file_path: 'new.txt', content: 'hello world\r\n' }, exec)
  assert.ok(['create', 'update'].includes(written.operation))
  const edited = await tool('edit').execute({ file_path: 'new.txt', old_string: 'hello', new_string: 'hi' }, exec)
  const read = await tool('read').execute({ file_path: 'new.txt' }, exec)
  assert.equal(read.lines[0].text.trim(), 'hi world')
  assert.equal(tool('edit').output.render({ replace_all: false }, edited)[0].text, `The file ${edited.path} has been updated successfully.`)
})

await check('tool apply_patch: add/update/move/delete in one native patch', async () => {
  for (const leftover of ['patch-a.txt', 'patch-delete.txt', 'patch-new.txt', 'patch-moved.txt']) {
    await connection.unlink(connection.resolvePath(leftover)).catch(() => {})
  }
  await tool('write').execute({ file_path: 'patch-a.txt', content: 'one\ntwo\nthree\n' }, exec)
  await tool('write').execute({ file_path: 'patch-delete.txt', content: 'bye\n' }, exec)
  const patchTool = tool('apply_patch')
  const result = await patchTool.execute({
    input: [
      '*** Begin Patch',
      '*** Update File: patch-a.txt',
      '@@',
      ' one',
      '-two',
      '+TWO',
      ' three',
      '*** Add File: patch-new.txt',
      '+new',
      '*** Update File: patch-delete.txt',
      '*** Move to: patch-moved.txt',
      '@@',
      '-bye',
      '+moved',
      '*** End Patch',
    ].join('\n'),
  }, exec)
  assert.equal(result.phase, 'commit')
  assert.deepEqual(result.operations.map((operation) => operation.status), ['completed', 'completed', 'completed'])
  assert.match(patchTool.output.render({}, result)[0].text, /^Success\. Updated the following files:/)
  assert.equal((await tool('read').execute({ file_path: 'patch-a.txt' }, exec)).lines[1].text, 'TWO')
  assert.equal((await tool('read').execute({ file_path: 'patch-new.txt' }, exec)).lines[0].text, 'new')
  assert.equal((await tool('read').execute({ file_path: 'patch-moved.txt' }, exec)).lines[0].text, 'moved')
  await assert.rejects(() => tool('read').execute({ file_path: 'patch-delete.txt' }, exec), /not found/)
  const removed = await patchTool.execute({ input: '*** Begin Patch\n*** Delete File: patch-moved.txt\n*** End Patch\n' }, exec)
  assert.equal(removed.operations[0].status, 'completed')
})

await check('tool apply_patch: preflight rejects atomically before any write', async () => {
  await connection.unlink(connection.resolvePath('atomic-should-not-exist.txt')).catch(() => {})
  const patchTool = tool('apply_patch')
  await assert.rejects(() => patchTool.execute({
    input: [
      '*** Begin Patch',
      '*** Add File: atomic-should-not-exist.txt',
      '+never',
      '*** Update File: atomic-missing.txt',
      '@@',
      '-missing',
      '+changed',
      '*** End Patch',
    ].join('\n'),
  }, exec), /Patch rejected before any change/)
  await assert.rejects(() => tool('read').execute({ file_path: 'atomic-should-not-exist.txt' }, exec), /not found/)
  await assert.rejects(() => patchTool.execute({
    input: '*** Begin Patch\n*** Update File: patch-a.txt\n@@\n-not-there\n+x\n*** End Patch\n',
  }, exec), /hunk at patch line/)
})

await check('tool grep/glob render', async () => {
  const grep = await tool('grep').execute({ pattern: 'hi world', path: '.' }, exec)
  assert.ok(grep.matches.length >= 1)
  const text = tool('grep').output.render({}, grep)[0].text
  assert.match(text, /^Found \d+ match/)
  assert.match(text, /Line \d+: hi world/)
  const glob = await tool('glob').execute({ pattern: '**/*.txt', path: '.' }, exec)
  assert.ok(glob.paths.some((path) => path.endsWith('new.txt')), JSON.stringify(glob.paths))
  assert.equal(tool('glob').output.render({}, { root: '.', paths: [] })[0].text, 'No files found')
})

await check('tool remote_upload: confines the local source to the local workspace', async () => {
  const outsideFile = join(home, 'outside.txt')
  await writeFile(outsideFile, 'secret')
  await assert.rejects(
    () => tool('remote_upload').execute({ local_path: outsideFile, remote_path: 'leak.txt' }, exec),
    /本地路径不在 DSH 工作区/,
  )
  await assert.rejects(() => connection.readFile(`${connection.remoteRoot}/leak.txt`), 'outside file must not be uploaded')
})

await check('tool remote_upload: copies a workspace file to the remote host', async () => {
  await writeFile(join(localWorkspace, 'upload.txt'), 'from-local')
  const result = await tool('remote_upload').execute({ local_path: 'upload.txt', remote_path: 'from-local.txt' }, exec)
  assert.match(result, /^Uploaded 10 bytes to /)
  const read = await tool('read').execute({ file_path: 'from-local.txt' }, exec)
  assert.equal(read.lines[0].text, 'from-local')
})

await check('tool remote_download: confines the local destination to the local workspace', async () => {
  await assert.rejects(
    () => tool('remote_download').execute({ remote_path: 'dsh-test.txt', local_path: join(home, 'escape.txt') }, exec),
    /本地路径不在 DSH 工作区/,
  )
})

await check('tool remote_download: writes into the local workspace', async () => {
  const result = await tool('remote_download').execute({ remote_path: 'dsh-test.txt', local_path: 'downloaded.txt' }, exec)
  assert.match(result, /^Downloaded \d+ bytes to /)
  assert.equal(await readFile(join(localWorkspace, 'downloaded.txt'), 'utf8'), 'alpha\nbeta\n')
})

await check('tool bash: stdout, stderr, exit marker', async () => {
  if (!connection.bashAvailable) return
  const result = await tool('bash').execute({ description: 'echo test', command: 'printf "out\\n"; printf "err\\n" >&2; exit 7' }, exec)
  assert.equal(result.exitCode, 7)
  const text = tool('bash').output.render({}, result)[0].text
  assert.match(text, /out\n\[stderr\]\nerr/)
  assert.match(text, /\[exit code: 7\]/)
})

await check('tool bash: timeout marker', async () => {
  if (!connection.bashAvailable) return
  const result = await tool('bash').execute({ description: 'sleep', command: 'sleep 5', timeoutMs: 1000 }, exec)
  assert.equal(result.timedOut, true)
  assert.match(tool('bash').output.render({}, result)[0].text, /\[timed out after 1000ms\]/)
})

await check('tool pwsh: native PowerShell runs and returns its exit code', async () => {
  if (connection.pwshCommand === null) return
  const pwshTool = tool('pwsh')
  const result = await pwshTool.execute({
    description: 'powershell check',
    command: "Write-Output 'ps-hello'; Write-Output '中文-ok'; exit 5",
  }, exec)
  assert.equal(result.exitCode, 5)
  assert.match(result.stdout.text, /ps-hello/)
  assert.match(result.stdout.text, /中文-ok/)
  assert.match(pwshTool.output.render({}, result)[0].text, /\[exit code: 5\]/)
})

await check('tool read: out-of-range offset error', async () => {
  await assert.rejects(() => tool('read').execute({ file_path: 'dsh-test.txt', offset: 99 }, exec), /out of range/)
})

await check('read-only channel omits writing tools', async () => {
  const tools = createRemoteTools({
    connection: () => connection,
    readOnly: () => true,
    getAgentCwd: async () => localWorkspace,
  })
  const names = tools.map((definition) => definition.name)
  assert.ok(names.includes('read') && names.includes('grep') && names.includes('glob') && names.includes('remote_download'))
  assert.ok(!names.includes('write') && !names.includes('edit') && !names.includes('bash') && !names.includes('remote_upload'))
})

await check('key auth profile connects', async () => {
  const saved = await vault.upsert({
    name: 'key test',
    host: HOST,
    port: PORT,
    username: 'keyuser',
    authType: 'key',
    keyPath: KEY_PATH,
    remoteRoot: '.',
  })
  await vault.pinFingerprint(saved.id, { algorithm: 'sha256', value: EXPECTED_FINGERPRINT })
  const profile = await vault.get(saved.id)
  const keyConnection = new RemoteConnection(profile, { localWorkspaceRoot: process.cwd() })
  await keyConnection.connect()
  const result = await keyConnection.exec('echo key-ok')
  assert.match(result.stdout, /key-ok/)
  await keyConnection.dispose()
})

await check('SSH-SCP-er vault import decrypts metadata', async () => {
  const path = join(process.env.LOCALAPPDATA || '', 'SSHSCPEr', 'vault.json')
  try {
    const profiles = await readSSHSCPerVault(path)
    assert.ok(Array.isArray(profiles))
    for (const profile of profiles) {
      assert.equal(typeof profile.host, 'string')
      assert.equal(typeof profile.password, 'string')
      assert.equal(typeof profile.passphrase, 'string')
    }
  } catch (error) {
    if (error.code === 'SSHSCPER_NOT_FOUND') return
    throw error
  }
})

await check('vault: editing host/port clears the pinned fingerprint', async () => {
  const before = await vault.get(profileId)
  assert.ok(before.fingerprint && before.fingerprint.value)
  await vault.upsert({ id: profileId, host: '127.0.0.2' })
  const changed = await vault.get(profileId)
  assert.equal(changed.host, '127.0.0.2')
  assert.equal(changed.fingerprint, null)
  const restored = await vault.upsert({ id: profileId, host: HOST })
  assert.ok(restored.fingerprint === null, 'pin must not come back after moving back; it needs re-confirmation')
  await vault.pinFingerprint(profileId, { algorithm: 'sha256', value: EXPECTED_FINGERPRINT })
})

await check('workspace: placeholder + DSH workspace + session binding', async () => {
  const entities = new Map()
  const registry = {
    create: async (path, title) => {
      const id = `ws-${entities.size + 1}`
      const entity = { id, path, title, setTitle: async (next) => { entity.title = next } }
      entities.set(id, entity)
      return entity
    },
    get: (id) => entities.get(id),
  }
  const fakeCtx = { get: (name) => (name === 'workspaceRegistry' ? registry : undefined), on: () => () => {} }
  const manager = new RemoteWorkspace(fakeCtx, vault)
  const created = await manager.createRemoteWorkspace({ connectionId: profileId, remoteRoot: '/srv/app', name: 'prod app' })
  assert.equal(created.title, 'prod app')
  assert.ok(created.workspaceId.startsWith('ws-'))
  assert.ok(created.path.includes('workspaces'))
  const stat = await (await import('node:fs/promises')).stat(created.path)
  assert.equal(stat.isDirectory(), true)
  const mapping = await vault.findWorkspaceMapping(created.path)
  assert.equal(mapping.connectionId, profileId)
  assert.equal(mapping.remoteRoot, '/srv/app')
  const bound = await manager.bindingForAgent({ session: { header: { cwd: created.path } } })
  assert.equal(bound.workspaceId, created.workspaceId)
  const unbound = await manager.bindingForAgent({ session: { header: { cwd: process.cwd() } } })
  assert.equal(unbound, null)
  const listed = await manager.listRemoteWorkspaces()
  assert.ok(listed.workspaces.some((row) => row.workspaceId === created.workspaceId && row.present === true))
  await manager.removeRemoteWorkspace(created.workspaceId)
  assert.equal(await vault.findWorkspaceMapping(created.path), null)
})

await check('read-only remote workspace hides mutating local tools via restriction', async () => {
  const placeholder = join(home, 'readonly-placeholder')
  await mkdir(placeholder, { recursive: true })
  await vault.addWorkspaceMapping({
    workspaceId: 'ro-ws',
    localPath: placeholder,
    connectionId: profileId,
    remoteRoot: '.',
    title: 'readonly',
    readOnly: true,
  })
  const names = []
  const restrictions = []
  const agent = {
    session: { id: 'ro-session', header: { cwd: placeholder } },
    ctx: {
      effect(factory) {
        const dispose = factory()
        return typeof dispose === 'function' ? dispose : () => {}
      },
      tools: {
        register(definition) {
          names.push(definition.name)
          return () => {}
        },
        restrict(filter) {
          restrictions.push(filter)
          return () => {}
        },
      },
      systemPrompt: { section: () => () => {} },
    },
  }
  const manager = new RemoteWorkspace({ get: () => undefined, on: () => () => {} }, vault)
  await manager.registerForAgent(agent)
  for (const name of ['read', 'grep', 'glob', 'remote_download']) assert.ok(names.includes(name), `${name} missing`)
  for (const name of ['write', 'edit', 'apply_patch', 'bash', 'pwsh', 'remote_upload']) {
    assert.equal(names.includes(name), false, `${name} must be omitted in read-only mode`)
  }
  assert.ok(restrictions.some((filter) => filter.deny?.includes('write') && filter.deny.includes('edit') && filter.deny.includes('apply_patch') && filter.deny.includes('bash') && filter.deny.includes('pwsh')))
  assert.ok(restrictions.some((filter) => ['terminal_open', 'terminal_send', 'terminal_signal'].every((name) => filter.deny?.includes(name))))
  await manager.removeRemoteWorkspace('ro-ws')
  await manager.dispose()
})

await check('workspace: a dead binding connection is replaced by a live one', async () => {
  const entities = new Map()
  const registry = {
    create: async (path, title) => {
      const id = `reconnect-ws-${entities.size + 1}`
      const entity = { id, path, title, setTitle: async (next) => { entity.title = next } }
      entities.set(id, entity)
      return entity
    },
    get: (id) => entities.get(id),
  }
  const manager = new RemoteWorkspace({
    get: (name) => (name === 'workspaceRegistry' ? registry : undefined),
    on: () => () => {},
  }, vault)
  const created = await manager.createRemoteWorkspace({ connectionId: profileId, remoteRoot: '.', name: 'reconnect' })
  const agent = { session: { id: 'reconnect-session', header: { cwd: created.path } } }
  const first = await manager.connectionForAgent(agent)
  assert.equal(first.isAlive(), true)
  first.client._sock.destroy()
  await new Promise((resolve) => setTimeout(resolve, 200))
  assert.equal(first.isAlive(), false)
  // The next tool call must not reuse the cached corpse: it has to handshake
  // again and return a usable channel.
  const second = await manager.connectionForAgent(agent)
  assert.notEqual(second, first)
  assert.equal(second.isAlive(), true)
  const result = await second.exec('echo workspace-reconnected')
  assert.match(result.stdout, /workspace-reconnected/)
  await manager.removeRemoteWorkspace(created.workspaceId)
  await manager.dispose()
})

await check('workspace: local directory listing for the Local tab', async () => {
  const manager = new RemoteWorkspace({ get: () => undefined, on: () => () => {} }, vault)
  const listing = await manager.listLocalDirectory(process.cwd())
  assert.equal(listing.path, process.cwd())
  assert.ok(Array.isArray(listing.crumbs) && listing.crumbs.length >= 1)
  assert.ok(Array.isArray(listing.entries))
  assert.ok(listing.entries.every((entry) => entry.path.startsWith(listing.path)))
  await assert.rejects(() => manager.listLocalDirectory(join(process.cwd(), 'definitely-not-here-12345')), /无法读取目录/)
})

await check('preview: reads text, image and binary over the workspace binding', async () => {
  const entities = new Map()
  const registry = {
    create: async (path, title) => {
      const id = `preview-ws-${entities.size + 1}`
      const entity = { id, path, title, setTitle: async (next) => { entity.title = next } }
      entities.set(id, entity)
      return entity
    },
    get: (id) => entities.get(id),
  }
  let workspacePath = ''
  const sessions = {
    get: (id) => (id === 'preview-session' ? { header: { cwd: workspacePath } } : undefined),
  }
  const previewCtx = {
    get: (name) => (
      name === 'workspaceRegistry' ? registry
        : name === 'sessions' ? sessions
          : undefined
    ),
    on: () => () => {},
  }
  const previewManager = new RemoteWorkspace(previewCtx, vault)
  const workspace = await previewManager.createRemoteWorkspace({ connectionId: profileId, remoteRoot: '.', name: 'preview' })
  workspacePath = workspace.path

  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==', 'base64')
  await connection.writeFile(`${connection.remoteRoot}/preview.txt`, Buffer.from('alpha\nbeta\n'))
  await connection.writeFile(`${connection.remoteRoot}/pixel.png`, png)
  await connection.writeFile(`${connection.remoteRoot}/blob.bin`, Buffer.from([0, 1, 2, 3]))
  const request = { sessionId: 'preview-session', workspaceId: workspace.workspaceId }

  const text = await previewManager.readPreviewFile({ ...request, path: 'preview.txt' })
  assert.equal(text.ok, true)
  assert.equal(text.kind, 'text')
  assert.equal(text.text, 'alpha\nbeta\n')
  assert.equal(text.lines, 2)
  assert.equal(text.path, connection.resolvePath('preview.txt'))
  assert.equal(text.truncated, false)
  assert.equal(text.connection.host, HOST)
  assert.equal(JSON.stringify(text.connection).includes(PASSWORD), false, 'preview must not leak the password')

  const absolute = await previewManager.readPreviewFile({ ...request, path: connection.resolvePath('preview.txt') })
  assert.equal(absolute.kind, 'text')
  assert.equal(absolute.text, 'alpha\nbeta\n')

  const image = await previewManager.readPreviewFile({ ...request, path: 'pixel.png' })
  assert.equal(image.kind, 'image')
  assert.equal(image.mime, 'image/png')
  assert.equal(Buffer.from(image.dataBase64, 'base64').equals(png), true)

  const binary = await previewManager.readPreviewFile({ ...request, path: 'blob.bin' })
  assert.equal(binary.kind, 'binary')
  assert.equal(binary.reason, 'binary')

  await assert.rejects(
    () => previewManager.readPreviewFile({ ...request, path: '/etc/passwd' }),
    (error) => error.code === 'PATH_OUTSIDE_WORKSPACE',
  )
  await assert.rejects(
    () => previewManager.readPreviewFile({ sessionId: 'local-session', path: 'preview.txt' }),
    /不在 SSH 远程工作区/,
  )

  // A plugin reload replaces its fiber, dropping scoped tools; a bound agent
  // must get them back without being recreated.
  let registeredTools = 0
  const agent = {
    session: { id: 'preview-session', header: { cwd: workspacePath } },
    ctx: {
      effect: (factory) => {
        const dispose = factory()
        return typeof dispose === 'function' ? dispose : () => {}
      },
      tools: { register: () => { registeredTools += 1; return () => {} } },
      systemPrompt: { section: () => () => {} },
    },
  }
  previewCtx.get = (name) => (
    name === 'workspaceRegistry' ? registry
      : name === 'sessions' ? sessions
        : name === 'agents' ? { list: () => [agent] }
          : undefined
  )
  await previewManager.restoreBoundAgents()
  assert.equal(previewManager.agentTools.has(agent), true)
  assert.ok(registeredTools >= 6, `expected the remote tool set, got ${registeredTools}`)
  await previewManager.dispose()
})

await check('tool read_image: fetches bytes over SFTP and returns an image content block', async () => {
  const saved = []
  const attachments = {
    imageLimits: {
      mediaTypes: ['image/png', 'image/jpeg', 'image/webp', 'image/gif'],
      maxImageBytes: 8 * 1024 * 1024,
      maxMessageImageBytes: 8 * 1024 * 1024,
    },
    saveImage: async (input) => {
      saved.push(input)
      return { attachmentId: 'att-smoke', mediaType: input.mediaType, bytes: input.data.length, width: 1, height: 1, name: input.name }
    },
  }
  const fakeContext = { get: (name) => (name === 'attachments' ? attachments : undefined) }
  const readImage = tool('read_image', { ctx: fakeContext })
  const value = await readImage.execute({ file_path: 'pixel.png' }, exec)
  assert.equal(value.path, connection.resolvePath('pixel.png'))
  assert.equal(value.image.attachmentId, 'att-smoke')
  assert.equal(value.image.mediaType, 'image/png')
  assert.equal(value.image.name, 'pixel.png')
  const content = readImage.output.render({}, value)
  assert.equal(content[0].type, 'text')
  assert.match(content[0].text, /<type>image<\/type>/)
  assert.equal(content[1].type, 'image')
  assert.equal(content[1].attachment.attachmentId, 'att-smoke')
  assert.equal(saved.length, 1)
  await assert.rejects(
    () => readImage.execute({ file_path: 'preview.txt' }, exec),
    /does not declare a supported image format/,
  )
})

await check('terminal: remote shell environment and workspace directory are resolved', async () => {
  const stack = createRemoteTerminalStack({
    getConnection: async () => connection,
    localRoots: [localWorkspace],
    fallbackRoot: '.',
  })
  const environment = await stack.subprocess.terminalEnvironment()
  assert.equal(environment.platform, connection.platform)
  assert.ok(typeof environment.defaultShell === 'string' && environment.defaultShell.length > 0)
  assert.equal(await stack.workingDirectory.ensure({}, new AbortController().signal), connection.remoteRoot)
  assert.equal(stack.workingDirectory.get({}), connection.remoteRoot)
  await assert.rejects(
    () => stack.subprocess.resolveExecutable('definitely-missing-shell'),
    (error) => error.name === 'SubprocessExecutableNotFoundError',
  )
})

await check('terminal: SSH PTY shell runs in the mapped remote directory with the requested environment', async () => {
  if (connection.loginShell === 'cmd') {
    console.log('      (interactive shell check skipped: cmd login is not exercised by the harness)')
    return
  }
  const stack = createRemoteTerminalStack({
    getConnection: async () => connection,
    localRoots: [localWorkspace],
    fallbackRoot: '.',
  })
  const remoteSubdir = connection.joinRemote(connection.remoteRoot, 'terminal-dir')
  await connection.mkdirp(remoteSubdir)
  const environment = await stack.subprocess.terminalEnvironment()
  const shellPath = environment.defaultShell
  const shellName = shellPath.toLowerCase().replace(/\\/g, '/').split('/').pop()
  const isPowerShell = /^(pwsh|powershell)(\.exe)?$/.test(shellName)
  const handle = await stack.subprocess.spawnTerminal({
    argv: [shellPath, ...(isPowerShell ? ['-NoLogo'] : ['-i'])],
    cwd: join(localWorkspace, 'terminal-dir'),
    env: { PAGER: 'cat' },
    cols: 90,
    rows: 28,
    terminalType: 'xterm-256color',
    graceMs: 250,
  })
  let output = ''
  handle.output.on('data', (chunk) => { output += chunk.toString('utf8') })
  await handle.resize(120, 36)
  await handle.write(isPowerShell
    ? "Write-Output ('DSH_TERM' + '_OK:' + $PWD.Path + '|' + $env:TERM + '|' + $env:PAGER); exit 7\r"
    : "printf 'DSH_TERM%s:%s|%s|%s\\n' '_OK' \"$(pwd -W 2>/dev/null || pwd)\" \"$TERM\" \"$PAGER\"; exit 7\r")
  let timer
  const outcome = await Promise.race([
    handle.done,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`terminal did not exit; output=${JSON.stringify(output)}`)), 10000)
    }),
  ]).finally(() => clearTimeout(timer))
  assert.equal(outcome.exitCode, 7)
  // The command is built so its echoed text never contains the complete marker.
  const marker = /DSH_TERM_OK:([^|\r\n]+)\|([^|\r\n]+)\|([^\r\n]+)/.exec(output)
  assert.ok(marker, `missing terminal output: ${JSON.stringify(output)}`)
  const [, printed, term, pager] = marker
  assert.equal(term, 'xterm-256color')
  assert.equal(pager, 'cat')
  const normalize = (value) => String(value).replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase()
  assert.equal(normalize(printed), normalize(remoteSubdir))
  await handle.terminate()
})

await check('terminal: terminating a live remote shell releases its channel', async () => {
  if (connection.loginShell === 'cmd') return
  const stack = createRemoteTerminalStack({
    getConnection: async () => connection,
    localRoots: [localWorkspace],
    fallbackRoot: '.',
  })
  const environment = await stack.subprocess.terminalEnvironment()
  const shellPath = environment.defaultShell
  const shellArgs = /^(pwsh|powershell)(\.exe)?$/.test(shellPath.toLowerCase().split(/[\\/]/).pop()) ? ['-NoLogo'] : ['-i']
  const handle = await stack.subprocess.spawnTerminal({
    argv: [shellPath, ...shellArgs],
    cwd: localWorkspace,
    env: {},
    cols: 80,
    rows: 24,
    terminalType: 'xterm-256color',
    graceMs: 250,
  })
  handle.output.resume()
  await handle.terminate()
  await handle.done
  await assert.rejects(() => handle.write('after-close'), (error) => error.code === 'TERMINAL_NOT_RUNNING')
})

await check('workspace: terminal services are isolated to the remote Agent and restored on teardown', async () => {
  class MiniContext {
    constructor() {
      this.store = new Map()
      this.labels = {}
    }

    get [Symbol.for('cordis.isolate')]() { return this.labels }

    set [Symbol.for('cordis.isolate')](value) {
      Object.defineProperty(this, Symbol.for('cordis.isolate'), {
        value, configurable: true, writable: true, enumerable: false,
      })
    }

    isolate(name) {
      const child = Object.create(this)
      const shadow = Object.create(this[Symbol.for('cordis.isolate')])
      shadow[name] = Symbol(name)
      Object.defineProperty(child, Symbol.for('cordis.isolate'), {
        value: shadow, configurable: true, writable: true, enumerable: false,
      })
      return child
    }

    provide(name, value) {
      const shadow = this[Symbol.for('cordis.isolate')]
      const label = shadow[name] ?? (shadow[name] = Symbol(name))
      if (this.store.has(label)) throw new Error(`duplicate service ${name}`)
      this.store.set(label, value)
      return () => { if (this.store.get(label) === value) this.store.delete(label) }
    }

    get(name) {
      const label = this[Symbol.for('cordis.isolate')][name]
      return label === undefined ? undefined : this.store.get(label)
    }
  }
  const root = new MiniContext()
  const localSubprocess = { name: 'local-subprocess' }
  const localWorkingDirectory = { name: 'local-working-directory' }
  const localSandbox = { name: 'local-sandbox' }
  root.provide('subprocess', localSubprocess)
  root.provide('workingDirectory', localWorkingDirectory)
  root.provide('sandbox', localSandbox)
  const ctx = root.isolate('agent')
  ctx.effect = (factory) => {
    const cleanup = factory()
    return typeof cleanup === 'function' ? cleanup : () => {}
  }
  ctx.tools = { register: () => () => {}, restrict: () => () => {} }
  ctx.systemPrompt = { section: () => () => {} }
  const placeholder = join(home, 'terminal-agent-placeholder')
  await mkdir(placeholder, { recursive: true })
  await vault.addWorkspaceMapping({
    workspaceId: 'terminal-agent-ws',
    localPath: placeholder,
    connectionId: profileId,
    remoteRoot: '.',
    title: 'terminal agent',
    readOnly: false,
  })
  const agent = { session: { id: 'terminal-agent-session', header: { cwd: placeholder } }, ctx }
  const manager = new RemoteWorkspace({ get: () => undefined, on: () => () => {} }, vault)
  await manager.registerForAgent(agent)
  assert.ok(ctx.get('subprocess') instanceof RemoteSubprocessRuntime)
  assert.notEqual(ctx.get('subprocess'), localSubprocess)
  assert.notEqual(ctx.get('workingDirectory'), localWorkingDirectory)
  assert.notEqual(ctx.get('sandbox'), localSandbox)
  assert.equal(root.get('subprocess'), localSubprocess)
  assert.equal(root.get('workingDirectory'), localWorkingDirectory)
  assert.equal(root.get('sandbox'), localSandbox)
  assert.equal(root.isolate('other-agent').get('subprocess'), localSubprocess)
  await manager.removeRemoteWorkspace('terminal-agent-ws')
  await manager.dispose()
  assert.equal(ctx.get('subprocess'), localSubprocess)
  assert.equal(ctx.get('workingDirectory'), localWorkingDirectory)
  assert.equal(ctx.get('sandbox'), localSandbox)
})

await check('vault: reload from disk decrypts', async () => {
  const second = new Vault(file)
  const rows = await second.list()
  assert.ok(rows.some((row) => row.id === profileId))
  const record = await second.get(profileId)
  assert.equal(record.password, PASSWORD)
})

await connection?.dispose()
await rm(home, { recursive: true, force: true })

const failed = results.filter((result) => !result.ok)
console.log(`\nRESULT: ${results.length - failed.length}/${results.length} checks passed`)
if (failed.length > 0) process.exitCode = 1
