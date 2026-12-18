/**
 * Unit checks for the SSH-backed interactive terminal adapter. No SSH server is
 * required: a fake ssh2 channel exercises PTY I/O, resize, exit and cleanup, and
 * a stub RemoteConnection exercises shell discovery and cwd mapping.
 *
 * Run: node test/remote-terminal.mjs
 */
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { join } from 'node:path'
import { RemoteConnection, RemoteError } from '../lib/ssh.js'
import {
  REMOTE_TERMINAL_SANDBOX,
  RemoteSubprocessRuntime,
  RemoteTerminalHandle,
  RemoteWorkingDirectory,
  buildTerminalCommand,
  createRemoteTerminalStack,
  installRemoteTerminalServices,
} from '../lib/terminal.js'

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

class FakeChannel extends EventEmitter {
  constructor(options = {}) {
    super()
    this.writable = true
    this.destroyed = false
    this.closed = false
    this.writes = []
    this.windows = []
    this.signals = []
    this.options = options
  }

  write(data, callback) {
    if (!this.writable) {
      queueMicrotask(() => callback?.(new Error('not writable')))
      return false
    }
    this.writes.push(String(data))
    queueMicrotask(() => callback?.())
    return true
  }

  setWindow(rows, cols, height, width) {
    this.windows.push([rows, cols, height, width])
  }

  signal(name) {
    this.signals.push(name)
    if (this.options.closeOnSignal === name) {
      this.writable = false
      queueMicrotask(() => this.emit('close', 0, null))
    }
  }

  close() {
    if (this.closed) return
    this.closed = true
    this.writable = false
    queueMicrotask(() => this.emit('close', 0, null))
  }

  destroy() {
    this.destroyed = true
    this.close()
  }
}

function ok(stdout = '') {
  return { code: 0, stdout, stderr: '', signal: null, truncated: false }
}

function missing() {
  return { code: 1, stdout: '', stderr: '', signal: null, truncated: false }
}

function posixStub(overrides = {}) {
  const connection = new RemoteConnection({ remoteRoot: '.', readOnly: false }, { localWorkspaceRoot: null })
  Object.assign(connection, {
    platform: 'posix',
    remoteRoot: '/srv/app',
    remoteHome: '/home/dev',
    loginShell: 'bash',
    pwshCommand: null,
    bashAvailable: true,
    isAlive: () => true,
  })
  connection.sftpStat = async (path) => {
    if (path === '/srv/app' || path === '/srv/app/sub') return { type: 'directory', size: 0, mtime: 0, mode: 0o755 }
    throw new RemoteError(`无法读取远端路径信息 ${path}：No such file`, 'ENOENT')
  }
  connection.execRaw = async (command) => {
    connection.commands.push(command)
    if (command.includes('printenv SHELL')) return ok('/bin/zsh\n')
    if (command === "command -v '/bin/zsh' 2>/dev/null") return ok('/bin/zsh\n')
    if (command.includes("'zsh'")) return ok('/usr/bin/zsh\n')
    if (command.includes("'bash'")) return ok('/usr/bin/bash\n')
    return missing()
  }
  connection.commands = []
  connection.opened = []
  connection.openTerminalChannel = async (command, options) => {
    const channel = new FakeChannel()
    connection.opened.push({ command, options, channel })
    return channel
  }
  Object.assign(connection, overrides)
  return connection
}

await check('POSIX terminal command quotes cwd, args and environment', () => {
  const command = buildTerminalCommand({
    platform: 'posix',
    cwd: "/srv/it's app",
    argv: ['/bin/bash', '-i'],
    env: { PAGER: 'cat', DSH_SESSION_ID: 'session-1' },
    term: 'xterm-256color',
  })
  assert.match(command, /^cd -- '\/srv\/it'\\''s app' && exec env /)
  assert.ok(command.includes("'PAGER=cat'"))
  assert.ok(command.includes("'DSH_SESSION_ID=session-1'"))
  assert.ok(command.includes("'TERM=xterm-256color'"))
  assert.ok(command.endsWith("'/bin/bash' '-i'"))
})

await check('Windows terminal commands use pwsh, cmd and Git Bash syntax', () => {
  const ps = buildTerminalCommand({
    platform: 'windows',
    loginShell: 'pwsh',
    cwd: "C:\\Users\\O'Brien\\app",
    argv: ['C:\\Program Files\\PowerShell\\7\\pwsh.exe', '-NoLogo'],
    env: { DSH_SESSION_ID: 'session-1' },
    term: 'xterm-256color',
  })
  assert.match(ps, /Set-Location -LiteralPath 'C:\\Users\\O''Brien\\app'/)
  assert.match(ps, /\$env:DSH_SESSION_ID = 'session-1'/)
  assert.match(ps, /\$env:TERM = 'xterm-256color'/)
  assert.match(ps, /& 'C:\\Program Files\\PowerShell\\7\\pwsh\.exe' '-NoLogo'/)

  const cmd = buildTerminalCommand({
    platform: 'windows',
    loginShell: 'cmd',
    cwd: 'C:\\work dir',
    argv: ['C:\\Windows\\System32\\cmd.exe'],
    env: { DSH_SESSION_ID: 'session-1' },
  })
  assert.equal(cmd, 'cd /d "C:\\work dir" && set "DSH_SESSION_ID=session-1" && set "TERM=xterm-256color" && "C:\\Windows\\System32\\cmd.exe"')
  assert.throws(() => buildTerminalCommand({
    platform: 'windows', loginShell: 'cmd', cwd: 'C:\\bad"dir', argv: ['cmd.exe'],
  }), (error) => error.code === 'TERMINAL_COMMAND_UNSUPPORTED')

  const gitBash = buildTerminalCommand({
    platform: 'windows',
    loginShell: 'bash',
    cwd: 'C:\\work\\app',
    argv: ['/usr/bin/bash', '-i'],
  })
  assert.equal(gitBash, "cd -- 'C:/work/app' && exec env 'TERM=xterm-256color' '/usr/bin/bash' '-i'")
})

await check('terminal handle forwards input/output, resize and exit status', async () => {
  const channel = new FakeChannel()
  const handle = new RemoteTerminalHandle(channel, { graceMs: 20 })
  const chunks = []
  handle.output.on('data', (chunk) => { chunks.push(chunk.toString('utf8')) })
  channel.emit('data', Buffer.from('hello '))
  await handle.write('echo hi\r')
  await handle.resize(100, 30)
  channel.emit('data', Buffer.from('world'))
  channel.emit('exit', 7, null)
  channel.emit('close', 7, null)
  assert.deepEqual(await handle.done, { exitCode: 7, signal: null })
  assert.equal(chunks.join(''), 'hello world')
  assert.deepEqual(channel.writes, ['echo hi\r'])
  assert.deepEqual(channel.windows, [[30, 100, 480, 800]])
  assert.deepEqual(await handle.inspectActivity(), { state: 'unknown', revision: handle._revision })
  await assert.rejects(() => handle.write('x'), (error) => error.code === 'TERMINAL_NOT_RUNNING')
  await assert.rejects(() => handle.resize(80, 24), (error) => error.code === 'TERMINAL_NOT_RUNNING')
})

await check('terminal handle signals and terminate are idempotent', async () => {
  const channel = new FakeChannel({ closeOnSignal: 'TERM' })
  const handle = new RemoteTerminalHandle(channel, { graceMs: 20 })
  channel.emit('ready')
  assert.equal(await handle.signalForeground('SIGINT'), 0)
  assert.deepEqual(channel.signals, ['INT'])
  const first = handle.terminate()
  const second = handle.terminate()
  assert.equal(first, second)
  await first
  assert.deepEqual(channel.signals, ['INT', 'TERM'])
  assert.deepEqual(await handle.done, { exitCode: 0, signal: null })
  assert.equal(handle._finalized, true)
})

await check('terminal handle reports a channel error instead of a normal exit', async () => {
  const channel = new FakeChannel()
  const handle = new RemoteTerminalHandle(channel, { graceMs: 5 })
  const outcome = handle.done.then(() => null, (error) => error)
  channel.emit('error', new Error('transport broke'))
  const error = await outcome
  assert.equal(error.message, 'transport broke')
  const chunks = []
  for await (const chunk of handle.output) chunks.push(chunk)
  assert.equal(chunks.length, 0)
  await handle.terminate()
})

await check('remote subprocess detects the shell, resolves candidates and maps cwd', async () => {
  const localRoot = join(process.cwd(), 'placeholder-not-created')
  const connection = posixStub()
  const state = { remoteRoot: '.' }
  const runtime = new RemoteSubprocessRuntime({ getConnection: async () => connection, localRoots: [localRoot], state })

  assert.deepEqual(await runtime.terminalEnvironment(), { platform: 'posix', defaultShell: '/bin/zsh' })
  assert.equal(connection.commands.filter((line) => line.includes('printenv SHELL')).length, 1)
  assert.deepEqual(await runtime.terminalEnvironment(), { platform: 'posix', defaultShell: '/bin/zsh' })
  assert.equal(connection.commands.filter((line) => line.includes('printenv SHELL')).length, 1)
  assert.equal(state.remoteRoot, '/srv/app')

  assert.equal(await runtime.resolveExecutable('zsh'), '/usr/bin/zsh')
  await assert.rejects(() => runtime.resolveExecutable('definitely-missing-shell'), (error) => {
    assert.equal(error.name, 'SubprocessExecutableNotFoundError')
    assert.equal(error.code, 'ENOENT')
    return true
  })
  assert.throws(() => runtime.spawn({}), (error) => error.code === 'REMOTE_SUBPROCESS_UNSUPPORTED')

  const handle = await runtime.spawnTerminal({
    argv: ['/bin/zsh', '-i'],
    cwd: join(localRoot, 'sub'),
    env: { PAGER: 'cat', DSH_SESSION_ID: 'session-1' },
    cols: 100,
    rows: 30,
    terminalType: 'xterm-256color',
    graceMs: 20,
  })
  assert.ok(handle instanceof RemoteTerminalHandle)
  const opened = connection.opened.at(-1)
  assert.match(opened.command, /^cd -- '\/srv\/app\/sub' && exec env /)
  assert.ok(opened.command.includes("'PAGER=cat'"))
  assert.ok(opened.command.includes("'DSH_SESSION_ID=session-1'"))
  assert.equal(opened.options.term, 'xterm-256color')
  assert.equal(opened.options.cols, 100)
  assert.equal(opened.options.rows, 30)

  await assert.rejects(() => runtime.spawnTerminal({
    argv: ['/bin/zsh'], cwd: '/etc', cols: 80, rows: 24, terminalType: 'xterm-256color', graceMs: 20,
  }), (error) => error.code === 'PATH_OUTSIDE_WORKSPACE')
  await assert.rejects(() => runtime.spawnTerminal({
    argv: ['/bin/zsh'], cwd: join(localRoot, 'missing'), cols: 80, rows: 24, terminalType: 'xterm-256color', graceMs: 20,
  }), (error) => error.code === 'TERMINAL_CWD_UNAVAILABLE')

  const relative = await runtime.spawnTerminal({
    argv: ['/bin/zsh'], cwd: '/srv/app', cols: 80, rows: 24, terminalType: 'xterm-256color', graceMs: 20,
  })
  assert.match(connection.opened.at(-1).command, /^cd -- '\/srv\/app' && exec env /)
  await relative.terminate()
  if (process.platform === 'win32') {
    // terminal_open resolves an absolute POSIX cwd with the Windows host's
    // path.resolve before our adapter sees it.
    const viaResolve = await runtime.spawnTerminal({
      argv: ['/bin/zsh'], cwd: 'C:\\srv\\app\\sub', cols: 80, rows: 24, terminalType: 'xterm-256color', graceMs: 20,
    })
    assert.match(connection.opened.at(-1).command, /^cd -- '\/srv\/app\/sub' && exec env /)
    await viaResolve.terminate()
  }
  await handle.terminate()
})

await check('Windows PowerShell subprocess detection uses Get-Command', async () => {
  const connection = new RemoteConnection({ remoteRoot: '.', readOnly: false }, {})
  Object.assign(connection, {
    platform: 'windows', remoteRoot: 'C:\\work', loginShell: 'pwsh', pwshCommand: 'pwsh.exe', isAlive: () => true,
  })
  const calls = []
  connection.execRaw = async (command) => {
    calls.push(command)
    return ok('C:\\Program Files\\PowerShell\\7\\pwsh.exe\n')
  }
  const runtime = new RemoteSubprocessRuntime({ getConnection: async () => connection, state: { remoteRoot: '.' } })
  assert.deepEqual(await runtime.terminalEnvironment(), {
    platform: 'windows', defaultShell: 'C:\\Program Files\\PowerShell\\7\\pwsh.exe',
  })
  assert.match(calls[0], /\$c = Get-Command -Name 'pwsh\.exe' -CommandType Application/)
})

await check('Windows cmd-login resolves absolute executable paths through encoded PowerShell', async () => {
  const connection = new RemoteConnection({ remoteRoot: '.', readOnly: false }, {})
  Object.assign(connection, {
    platform: 'windows', remoteRoot: 'C:\\work', loginShell: 'cmd', pwshCommand: 'powershell.exe', isAlive: () => true,
  })
  const calls = []
  connection.execRaw = async (command) => {
    calls.push(command)
    return ok('C:\\Windows\\System32\\cmd.exe\r\n')
  }
  const runtime = new RemoteSubprocessRuntime({ getConnection: async () => connection, state: { remoteRoot: '.' } })
  assert.equal(await runtime.resolveExecutable('C:\\Windows\\System32\\cmd.exe'), 'C:\\Windows\\System32\\cmd.exe')
  assert.match(calls[0], /^powershell\.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand /)
  assert.equal(await runtime.resolveExecutable('cmd.exe'), 'C:\\Windows\\System32\\cmd.exe')
  assert.equal(calls[1], 'where "cmd.exe"')
})

await check('remote working directory validates the root and updates its sync view', async () => {
  const connection = posixStub()
  const state = { remoteRoot: '.' }
  const workingDirectory = new RemoteWorkingDirectory({ getConnection: async () => connection, state })
  assert.equal(workingDirectory.get({}), '.')
  assert.equal(await workingDirectory.ensure({}, new AbortController().signal), '/srv/app')
  assert.equal(workingDirectory.get({}), '/srv/app')
  const missingDirectory = posixStub({ remoteRoot: '/srv/missing' })
  const broken = new RemoteWorkingDirectory({ getConnection: async () => missingDirectory, state: { remoteRoot: '.' } })
  await assert.rejects(() => broken.ensure({}), (error) => error.code === 'TERMINAL_CWD_UNAVAILABLE')
})

await check('remote sandbox guard refuses restricted modes and allows full access', async () => {
  assert.deepEqual(
    await REMOTE_TERMINAL_SANDBOX.confine(['bash'], { mode: 'danger-full-access' }, new AbortController().signal),
    { argv: ['bash'] },
  )
  for (const mode of ['read-only', 'workspace-write']) {
    await assert.rejects(
      () => REMOTE_TERMINAL_SANDBOX.confine(['bash'], { mode }, new AbortController().signal),
      (error) => error.code === 'REMOTE_SANDBOX_UNAVAILABLE',
    )
  }
})

await check('stack creation supplies all three services', async () => {
  const stack = createRemoteTerminalStack({ getConnection: async () => posixStub(), fallbackRoot: '/srv/app' })
  assert.ok(stack.subprocess instanceof RemoteSubprocessRuntime)
  assert.ok(stack.workingDirectory instanceof RemoteWorkingDirectory)
  assert.equal(stack.sandbox, REMOTE_TERMINAL_SANDBOX)
  assert.equal(stack.state.remoteRoot, '/srv/app')
})

class MiniContext {
  constructor(parent = null) {
    if (parent === null) {
      this.store = new Map()
      this.labels = {}
    } else {
      Object.setPrototypeOf(this, parent)
      this.store = parent.store
      this.labels = parent.labels
    }
  }

  get [Symbol.for('cordis.isolate')]() {
    return this.labels
  }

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
    return () => {
      if (this.store.get(label) === value) this.store.delete(label)
    }
  }

  get(name) {
    const shadow = this[Symbol.for('cordis.isolate')]
    const label = shadow[name]
    return label === undefined ? undefined : this.store.get(label)
  }
}

await check('service isolation affects only the remote Agent and is restorable', () => {
  const root = new MiniContext()
  const localSubprocess = { name: 'local-subprocess' }
  const localWorkingDirectory = { name: 'local-working-directory' }
  const localSandbox = { name: 'local-sandbox' }
  root.provide('subprocess', localSubprocess)
  root.provide('workingDirectory', localWorkingDirectory)
  root.provide('sandbox', localSandbox)

  const agentCtx = root.isolate('agent')
  const otherAgentCtx = root.isolate('other-agent')
  const stack = createRemoteTerminalStack({ getConnection: async () => posixStub(), fallbackRoot: '/srv/app' })
  const installed = installRemoteTerminalServices(agentCtx, stack)
  assert.equal(installed.installed, true)
  assert.equal(agentCtx.get('subprocess'), stack.subprocess)
  assert.equal(agentCtx.get('workingDirectory'), stack.workingDirectory)
  assert.equal(agentCtx.get('sandbox'), stack.sandbox)
  assert.equal(otherAgentCtx.get('subprocess'), localSubprocess)
  assert.equal(root.get('subprocess'), localSubprocess)
  assert.equal(root.get('workingDirectory'), localWorkingDirectory)

  // A plugin reload can install a new map before the old manager's async
  // disposal runs. Disposing the older installation must not remove the new one,
  // and disposing the newer one must return to the original local providers.
  const secondStack = createRemoteTerminalStack({ getConnection: async () => posixStub(), fallbackRoot: '/srv/app' })
  const second = installRemoteTerminalServices(agentCtx, secondStack)
  assert.equal(second.installed, true)
  assert.equal(agentCtx.get('subprocess'), secondStack.subprocess)
  installed.dispose()
  installed.dispose()
  assert.equal(agentCtx.get('subprocess'), secondStack.subprocess)
  assert.equal(agentCtx.get('workingDirectory'), secondStack.workingDirectory)
  second.dispose()
  second.dispose()
  assert.equal(agentCtx.get('subprocess'), localSubprocess)
  assert.equal(agentCtx.get('workingDirectory'), localWorkingDirectory)
  assert.equal(agentCtx.get('sandbox'), localSandbox)
  assert.equal(installRemoteTerminalServices({}, stack).installed, false)
})

const failures = results.filter((result) => !result.ok)
console.log(`\n${results.length - failures.length}/${results.length} checks passed`)
if (failures.length > 0) process.exitCode = 1
