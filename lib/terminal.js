/**
 * Remote interactive terminals over SSH.
 *
 * DSH's terminal controller resolves its execution providers from the owning
 * Agent's context (`agent.ctx.get('subprocess')`, `workingDirectory`, and the
 * optional `sandbox`). A remote-workspace Agent gets a Cordis-isolated view of
 * those services, implemented here over the plugin's existing SSH connection.
 * The shipped terminal UI, shell picker, reconnects, screen model and tools
 * stay untouched; only the execution world behind them becomes remote.
 */

import { PassThrough } from 'node:stream'
import { RemoteError, localRelativeTo, shellQuote } from './ssh.js'

const ISOLATE = Symbol.for('cordis.isolate')
const ENV_KEY = /^[A-Za-z_][A-Za-z0-9_]*$/
const CMD_UNSAFE = /["\r\n\0]/
const TERMINAL_SIGNALS = new Set(['SIGINT', 'SIGTERM', 'SIGKILL', 'SIGTSTP', 'SIGHUP'])

/** Error name that DSH's shell discovery treats as an absent candidate. */
function missingExecutable(command) {
  const error = new Error(`远端可执行文件不存在：${command}`)
  error.name = 'SubprocessExecutableNotFoundError'
  error.code = 'ENOENT'
  return error
}

/** Quote one literal for a PowerShell single-quoted string. */
function powerShellQuote(value) {
  return `'${String(value).replace(/'/g, "''")}'`
}

/** Quote one literal for cmd.exe. cmd cannot safely carry embedded quotes here. */
function cmdQuote(value) {
  const text = String(value)
  if (CMD_UNSAFE.test(text)) {
    throw new RemoteError(`远端 cmd.exe 终端参数包含不支持的字符：${JSON.stringify(text)}`, 'TERMINAL_COMMAND_UNSUPPORTED')
  }
  return `"${text}"`
}

/** First non-empty trimmed line of command output. */
function firstLine(value) {
  for (const line of String(value ?? '').split(/\r?\n/)) {
    const trimmed = line.trim()
    if (trimmed !== '') return trimmed
  }
  return ''
}

/**
 * Build the command string passed to the SSH server's exec channel for one
 * interactive shell. The command changes to the remote working directory,
 * exports the requested environment and execs the chosen shell. `argv` and
 * `cwd` are quoted as data, never pasted as shell source.
 * @param {{platform:'posix'|'windows', loginShell?:string|null, cwd:string, argv:readonly string[], env?:Record<string,string>, term?:string}} input - shell launch facts.
 * @returns {string} command for the remote login shell.
 */
export function buildTerminalCommand(input) {
  const { platform, loginShell = null, cwd, argv, env = {}, term = 'xterm-256color' } = input
  if (!Array.isArray(argv) || argv.length === 0 || argv.some((part) => typeof part !== 'string')) {
    throw new RemoteError('远端终端启动参数无效。', 'TERMINAL_INVALID_SPEC')
  }
  if (typeof cwd !== 'string' || cwd === '' || cwd.includes('\0')) {
    throw new RemoteError('远端终端工作目录无效。', 'TERMINAL_INVALID_SPEC')
  }
  const environment = { ...env, TERM: term }
  for (const [key, value] of Object.entries(environment)) {
    if (!ENV_KEY.test(key) || typeof value !== 'string' || value.includes('\0')) {
      throw new RemoteError(`远端终端环境变量无效：${key}`, 'TERMINAL_COMMAND_UNSUPPORTED')
    }
  }
  if (platform === 'posix' || (platform === 'windows' && loginShell === 'bash')) {
    const shellCwd = platform === 'windows' ? cwd.replace(/\\/g, '/') : cwd
    const assignments = Object.entries(environment).map(([key, value]) => shellQuote(`${key}=${value}`))
    return `cd -- ${shellQuote(shellCwd)} && exec env ${assignments.join(' ')} ${argv.map(shellQuote).join(' ')}`
  }
  if (platform === 'windows' && loginShell === 'pwsh') {
    const lines = [`Set-Location -LiteralPath ${powerShellQuote(cwd)}`]
    for (const [key, value] of Object.entries(environment)) lines.push(`$env:${key} = ${powerShellQuote(value)}`)
    lines.push(`& ${powerShellQuote(argv[0])}${argv.slice(1).map((part) => ` ${powerShellQuote(part)}`).join('')}`)
    lines.push('exit $LASTEXITCODE')
    return lines.join('; ')
  }
  if (platform === 'windows') {
    const parts = [`cd /d ${cmdQuote(cwd)}`]
    for (const [key, value] of Object.entries(environment)) parts.push(`set ${cmdQuote(`${key}=${value}`)}`)
    parts.push([cmdQuote(argv[0]), ...argv.slice(1).map(cmdQuote)].join(' '))
    return parts.join(' && ')
  }
  throw new RemoteError(`不支持的远端终端平台：${String(platform)}`, 'TERMINAL_COMMAND_UNSUPPORTED')
}

/** Wait until a remote terminal handle closes or the short bound elapses. */
function waitClosed(handle, timeoutMs) {
  if (handle._finalized) return Promise.resolve()
  return new Promise((resolve) => {
    let timer
    const wake = () => {
      clearTimeout(timer)
      handle._closeWaiters.delete(wake)
      resolve()
    }
    handle._closeWaiters.add(wake)
    timer = setTimeout(() => {
      handle._closeWaiters.delete(wake)
      resolve()
    }, Math.max(1, timeoutMs))
  })
}

/**
 * DSH subprocess terminal handle backed by one SSH PTY channel. The output is
 * raw PTY bytes; the controller renders them with its own headless terminal.
 */
export class RemoteTerminalHandle {
  /**
   * @param {object} channel - ssh2 exec channel opened with a PTY.
   * @param {{pid?:number, graceMs?:number}} [options] - optional pid and terminate grace.
   */
  constructor(channel, options = {}) {
    this.pid = Number.isSafeInteger(options.pid) && options.pid > 0 ? options.pid : 0
    this._channel = channel
    this._graceMs = Number.isFinite(Number(options.graceMs)) && Number(options.graceMs) > 0 ? Number(options.graceMs) : 1000
    this.output = new PassThrough()
    this._finalized = false
    this._failed = false
    this._exit = { exitCode: null, signal: null }
    this._revision = 0
    this._closeWaiters = new Set()
    this._terminatePromise = undefined
    this.done = new Promise((resolve, reject) => {
      this._resolveDone = resolve
      this._rejectDone = reject
    })
    channel.on('data', (chunk) => {
      if (this._finalized || this.output.destroyed) return
      this._revision += 1
      this.output.write(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)))
    })
    channel.on('exit', (code, signal) => {
      this._exit = {
        exitCode: Number.isInteger(code) ? code : null,
        signal: typeof signal === 'string' ? signal : null,
      }
    })
    channel.on('close', (code, signal) => {
      if (code !== undefined || signal !== undefined) {
        this._exit = {
          exitCode: Number.isInteger(code) ? code : null,
          signal: typeof signal === 'string' ? signal : null,
        }
      }
      this._finalize()
    })
    channel.on('error', (error) => {
      this._fail(error instanceof Error ? error : new Error(String(error)))
    })
    if (channel.destroyed === true || channel.closed === true) {
      queueMicrotask(() => this._finalize())
    }
  }

  /** Settle the handle once the channel is gone or a transport error occurred. */
  _finalize(error) {
    if (this._finalized) return
    this._finalized = true
    this._revision += 1
    for (const wake of [...this._closeWaiters]) wake()
    try { this.output.end() } catch { /* output may already be destroyed by its consumer */ }
    if (error !== undefined) {
      this._failed = true
      this._rejectDone(error)
    } else {
      this._resolveDone(this._exit)
    }
  }

  /** Publish a terminal transport failure to the output consumer and done. */
  _fail(error) {
    if (this._finalized) return
    this._finalize(error)
  }

  /** Deliver UTF-8 input bytes without adding a newline. */
  write(data) {
    if (this._finalized || this._channel.destroyed === true || this._channel.writable === false) {
      return Promise.reject(new RemoteError('远端终端已退出，无法写入。', 'TERMINAL_NOT_RUNNING'))
    }
    const text = String(data)
    return new Promise((resolve, reject) => {
      try {
        this._channel.write(text, (error) => (error ? reject(error) : resolve()))
      } catch (error) {
        reject(error)
      }
    })
  }

  /** Change the remote PTY dimensions and notify its foreground application. */
  resize(cols, rows) {
    if (!Number.isSafeInteger(cols) || cols < 1 || !Number.isSafeInteger(rows) || rows < 1) {
      return Promise.reject(new TypeError('Terminal dimensions must be positive integers'))
    }
    if (this._finalized || this._channel.destroyed === true || this._channel.writable === false) {
      return Promise.reject(new RemoteError('远端终端已退出，无法调整大小。', 'TERMINAL_NOT_RUNNING'))
    }
    try {
      this._channel.setWindow(rows, cols, rows * 16, cols * 8)
      this._revision += 1
      return Promise.resolve()
    } catch (error) {
      return Promise.reject(error)
    }
  }

  /** SSH's exec channel does not expose the remote foreground process group. */
  inspectForeground() {
    return Promise.resolve(undefined)
  }

  /** Report an observability limit rather than treating output silence as idle. */
  inspectActivity() {
    return Promise.resolve({ state: 'unknown', revision: this._revision })
  }

  /** Signal the remote session leader through the SSH signal request. */
  signalForeground(signal) {
    if (!TERMINAL_SIGNALS.has(signal)) {
      return Promise.reject(new TypeError(`Unsupported terminal signal: ${String(signal)}`))
    }
    if (this._finalized || this._channel.destroyed === true) {
      return Promise.reject(new RemoteError('远端终端已退出，无法发送信号。', 'TERMINAL_NOT_RUNNING'))
    }
    const sshSignal = signal.startsWith('SIG') ? signal.slice(3) : signal
    try {
      if (typeof this._channel.signal === 'function') {
        this._channel.signal(sshSignal)
        return Promise.resolve(this.pid)
      }
    } catch (error) {
      if (signal === 'SIGINT') return this.write('\x03').then(() => this.pid)
      return Promise.reject(error)
    }
    if (signal === 'SIGINT') return this.write('\x03').then(() => this.pid)
    return Promise.reject(new RemoteError('远端 SSH 通道不支持信号请求。', 'TERMINAL_SIGNAL_UNSUPPORTED'))
  }

  /** Idempotently end the remote shell and wait for the channel to close. */
  terminate() {
    if (this._terminatePromise !== undefined) return this._terminatePromise
    this._terminatePromise = (async () => {
      if (this._finalized) return
      try { this._channel.signal?.('TERM') } catch { /* server may reject signal requests */ }
      await waitClosed(this, this._graceMs)
      if (this._finalized) return
      try { this._channel.signal?.('KILL') } catch { /* ignore */ }
      try { this._channel.close?.() } catch { /* ignore */ }
      await waitClosed(this, Math.max(100, Math.min(this._graceMs, 1000)))
      if (this._finalized) return
      try { this._channel.destroy?.() } catch { /* ignore */ }
      await waitClosed(this, 500)
      if (!this._finalized) {
        this._fail(new RemoteError('远端终端通道未在关闭后退出。', 'TERMINAL_CLOSE_TIMEOUT'))
      }
    })()
    return this._terminatePromise
  }
}

/** Shared callable state for the services installed on one remote Agent. */
function connectionClient(getConnection) {
  return async (signal) => {
    signal?.throwIfAborted()
    let connection
    try {
      connection = await getConnection()
    } catch (error) {
      if (error instanceof RemoteError) throw error
      throw new RemoteError(`无法连接远端工作区：${String(error?.message ?? error)}`, 'CONNECTION_FAILED')
    }
    if (connection === null || connection === undefined || typeof connection.isAlive !== 'function' || !connection.isAlive()) {
      throw new RemoteError('远端 SSH 连接已断开，无法使用远端终端。', 'CONNECTION_CLOSED')
    }
    signal?.throwIfAborted()
    return connection
  }
}

/** Subprocess implementation for one remote Agent's terminal controller. */
export class RemoteSubprocessRuntime {
  /**
   * @param {{getConnection:()=>Promise<object>, localRoots?:string[], state:{remoteRoot:string}}} options - connection factory and workspace path facts.
   */
  constructor(options) {
    this._getConnection = connectionClient(options.getConnection)
    this._localRoots = [...new Set((options.localRoots ?? []).filter((root) => typeof root === 'string' && root !== ''))]
    this._state = options.state
    this._environmentCache = { connection: null, promise: null }
  }

  async _connection(signal) {
    const connection = await this._getConnection(signal)
    if (typeof connection.remoteRoot === 'string' && connection.remoteRoot !== '') {
      this._state.remoteRoot = connection.remoteRoot
    }
    return connection
  }

  /**
   * Map a controller-supplied cwd (remote path, local placeholder path, or a
   * relative subdirectory) onto the remote filesystem. Paths outside the remote
   * workspace are rejected, just like the remote file tools.
   */
  _remoteCwd(connection, input) {
    const raw = String(input ?? '').trim()
    if (raw === '') return connection.remoteRoot
    if (connection.isUnderRemote(raw)) return connection.normalizePath(raw)
    for (const localRoot of this._localRoots) {
      const relative = localRelativeTo(raw, localRoot)
      if (relative !== null) {
        return relative === '' ? connection.remoteRoot : connection.joinRemote(connection.remoteRoot, relative)
      }
    }
    // On a Windows DSH host, Node's path.resolve turns an absolute POSIX remote
    // cwd (for example /srv/app/sub) into C:\\srv\\app\\sub before the terminal
    // tool hands it over. Recover that drive-qualified spelling when it maps
    // into the remote workspace; otherwise it stays an outside path.
    if (process.platform === 'win32' && /^[A-Za-z]:[\\/]/.test(raw)) {
      const withoutDrive = raw.replace(/\\/g, '/').slice(2)
      if (withoutDrive.startsWith('/') && connection.isUnderRemote(withoutDrive)) {
        return connection.normalizePath(withoutDrive)
      }
    }
    // Relative paths are always workspace-relative. An absolute path that did
    // not match the local placeholder or the remote root is outside the workspace.
    const looksAbsolute = raw.startsWith('/') || raw.startsWith('\\') || /^[A-Za-z]:/.test(raw)
    if (looksAbsolute) {
      throw new RemoteError(`远端终端目录位于远程工作区之外：${raw}`, 'PATH_OUTSIDE_WORKSPACE')
    }
    return connection.resolvePath(raw, { localRoot: this._localRoots[0] })
  }

  /** Detect the remote platform and preferred interactive shell. */
  async terminalEnvironment(signal) {
    const connection = await this._connection(signal)
    if (this._environmentCache.connection === connection && this._environmentCache.promise !== null) {
      return await this._environmentCache.promise
    }
    const promise = this._detectEnvironment(connection, signal)
    this._environmentCache = { connection, promise }
    try {
      return await promise
    } catch (error) {
      if (this._environmentCache.promise === promise) this._environmentCache = { connection: null, promise: null }
      throw error
    }
  }

  async _detectEnvironment(connection, signal) {
    signal?.throwIfAborted()
    if (connection.platform !== 'windows') {
      const candidates = []
      const probe = await connection.execRaw('printenv SHELL 2>/dev/null || true', { timeoutMs: 15_000, signal }).catch((error) => {
        if (signal?.aborted) throw error
        return null
      })
      const shell = firstLine(probe?.stdout)
      if (shell.startsWith('/')) candidates.push(shell)
      candidates.push('bash', 'zsh', 'sh', 'fish')
      for (const candidate of [...new Set(candidates)]) {
        try {
          return { platform: 'posix', defaultShell: await this.resolveExecutable(candidate, undefined, signal) }
        } catch (error) {
          if (error?.name === 'SubprocessExecutableNotFoundError') continue
          throw error
        }
      }
      throw new RemoteError('远端主机上没有找到可用的交互式 shell。', 'SHELL_UNAVAILABLE')
    }
    const candidates = connection.loginShell === 'cmd'
      ? ['cmd.exe', 'powershell.exe', 'pwsh.exe', 'bash']
      : connection.loginShell === 'pwsh'
        ? [connection.pwshCommand || 'powershell.exe', 'pwsh.exe', 'powershell.exe', 'cmd.exe']
        : ['bash', connection.pwshCommand || 'powershell.exe', 'powershell.exe', 'cmd.exe']
    for (const candidate of [...new Set(candidates.filter(Boolean))]) {
      try {
        return { platform: 'windows', defaultShell: await this.resolveExecutable(candidate, undefined, signal) }
      } catch (error) {
        if (error?.name === 'SubprocessExecutableNotFoundError') continue
        throw error
      }
    }
    throw new RemoteError('远端 Windows 主机上没有找到可用的交互式 shell。', 'SHELL_UNAVAILABLE')
  }

  /**
   * Resolve one executable on the remote host in the connection's login shell.
   * Missing candidates reject with DSH's `SubprocessExecutableNotFoundError`
   * name so shell discovery can skip them and keep the other shells.
   */
  async resolveExecutable(command, _env, signal) {
    if (typeof command !== 'string' || command.trim() === '' || command.includes('\0')) {
      throw missingExecutable(String(command))
    }
    const requested = command.trim()
    const connection = await this._connection(signal)
    if (connection.platform === 'windows' && connection.loginShell === 'pwsh') {
      const script = `$c = Get-Command -Name ${powerShellQuote(requested)} -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($null -eq $c) { exit 127 }; [Console]::Out.Write($c.Source)`
      const result = await connection.execRaw(script, { timeoutMs: 15_000, signal })
      const found = firstLine(result.stdout)
      if (result.code === 0 && found !== '') return found
      throw missingExecutable(requested)
    }
    if (connection.platform === 'windows' && connection.loginShell === 'cmd') {
      let result
      let found
      if (/[\\/]/.test(requested)) {
        // `where` treats a drive-qualified path as a pattern. Resolve absolute
        // paths through Windows PowerShell, which is present on Windows hosts,
        // and use an encoded command so cmd cannot reinterpret the path.
        const script = `$c = Get-Command -Name ${powerShellQuote(requested)} -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1; if ($null -eq $c) { exit 127 }; [Console]::Out.Write($c.Source)`
        const encoded = Buffer.from(script, 'utf16le').toString('base64')
        result = await connection.execRaw(`powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ${encoded}`, { timeoutMs: 15_000, signal })
        found = firstLine(result.stdout)
      } else {
        let query = requested
        try {
          query = cmdQuote(requested)
        } catch {
          query = `"${requested.replace(/"/g, '')}"`
        }
        result = await connection.execRaw(`where ${query}`, { timeoutMs: 15_000, signal })
        found = firstLine(result.stdout)
      }
      if (result.code === 0 && found !== '') return found
      throw missingExecutable(requested)
    }
    let query = requested
    if (connection.platform === 'windows' && /^[A-Za-z]:[\\/]/.test(query)) query = query.replace(/\\/g, '/')
    const script = `command -v ${shellQuote(query)} 2>/dev/null`
    const result = await connection.execRaw(script, { timeoutMs: 15_000, signal })
    const found = firstLine(result.stdout)
    if (result.code === 0 && found !== '' && /[\\/]/.test(found)) return found
    throw missingExecutable(requested)
  }

  /** Start one PTY-backed shell in the remote workspace. */
  async spawnTerminal(spec) {
    signalCheck(spec?.signal)
    if (spec === null || typeof spec !== 'object' || !Array.isArray(spec.argv) || spec.argv.length === 0) {
      throw new RemoteError('远端终端启动参数无效。', 'TERMINAL_INVALID_SPEC')
    }
    const cols = Number.isSafeInteger(spec.cols) && spec.cols > 0 ? spec.cols : 80
    const rows = Number.isSafeInteger(spec.rows) && spec.rows > 0 ? spec.rows : 24
    const connection = await this._connection(spec.signal)
    const cwd = this._remoteCwd(connection, spec.cwd)
    const stat = await connection.sftpStat(cwd).catch((error) => {
      throw new RemoteError(`远端终端工作目录不可用：${cwd}（${String(error?.message ?? error)}）`, 'TERMINAL_CWD_UNAVAILABLE')
    })
    if (stat.type !== 'directory') {
      throw new RemoteError(`远端终端工作目录不是文件夹：${cwd}`, 'TERMINAL_CWD_UNAVAILABLE')
    }
    const command = buildTerminalCommand({
      platform: connection.platform === 'windows' ? 'windows' : 'posix',
      loginShell: connection.loginShell,
      cwd,
      argv: spec.argv,
      env: spec.env ?? {},
      term: spec.terminalType || 'xterm-256color',
    })
    const channel = await connection.openTerminalChannel(command, {
      term: spec.terminalType || 'xterm-256color',
      cols,
      rows,
      signal: spec.signal,
    })
    return new RemoteTerminalHandle(channel, { graceMs: spec.graceMs })
  }

  /** Ordinary pipe subprocesses are outside this terminal-focused provider's contract. */
  spawn() {
    throw new RemoteError('远端工作区的此子进程能力不支持普通管道进程。', 'REMOTE_SUBPROCESS_UNSUPPORTED')
  }
}

/** Abort check that preserves a non-Error AbortSignal reason. */
function signalCheck(signal) {
  if (signal?.aborted === true) signal.throwIfAborted()
}

/** Remote working-directory view consumed by DSH's terminal controller. */
export class RemoteWorkingDirectory {
  /**
   * @param {{getConnection:()=>Promise<object>, state:{remoteRoot:string}}} options - connection factory and shared root state.
   */
  constructor(options) {
    this._getConnection = connectionClient(options.getConnection)
    this._state = options.state
  }

  /** Synchronous view of the last resolved remote directory. */
  get(_session) {
    return this._state.remoteRoot
  }

  /** Validate the remote workspace root over SFTP and return its absolute path. */
  async ensure(_agent, signal) {
    signalCheck(signal)
    const connection = await this._getConnection(signal)
    const root = connection.remoteRoot
    const stat = await connection.sftpStat(root).catch((error) => {
      throw new RemoteError(`远端终端工作目录不可用：${root}（${String(error?.message ?? error)}）`, 'TERMINAL_CWD_UNAVAILABLE')
    })
    if (stat.type !== 'directory') {
      throw new RemoteError(`远端终端工作目录不是文件夹：${root}`, 'TERMINAL_CWD_UNAVAILABLE')
    }
    this._state.remoteRoot = root
    return root
  }
}

/**
 * The sandbox seam only exists on the local execution world. A remote Agent
 * terminal in a restricted DSH sandbox mode fails loudly instead of pretending
 * the local sandbox wrapped a remote shell; full-access terminals need no wrap.
 */
export const REMOTE_TERMINAL_SANDBOX = {
  async confine(argv, policy, signal) {
    signalCheck(signal)
    if (policy?.mode === 'danger-full-access') return { argv }
    throw new RemoteError(
      '远端 SSH 工作区的 Agent 终端暂不支持受限沙箱模式；请将会话切换为 danger-full-access，或直接使用右侧栏中的用户终端。',
      'REMOTE_SANDBOX_UNAVAILABLE',
    )
  },
}

/**
 * Create the three remote service facades installed on one remote Agent.
 * @param {{getConnection:()=>Promise<object>, localRoots?:string[], fallbackRoot?:string}} options - connection factory and local placeholder spellings.
 */
export function createRemoteTerminalStack(options) {
  const state = { remoteRoot: String(options.fallbackRoot ?? '') }
  const shared = { getConnection: options.getConnection, state }
  const subprocess = new RemoteSubprocessRuntime({ ...shared, localRoots: options.localRoots ?? [] })
  const workingDirectory = new RemoteWorkingDirectory(shared)
  return { subprocess, workingDirectory, sandbox: REMOTE_TERMINAL_SANDBOX, state }
}

/** Live terminal-service installations per Agent context (supports plugin reload overlap). */
const terminalInstallations = new WeakMap()

/**
 * Give one existing Agent context an isolated view of the three terminal
 * services. The isolation map is copied onto that exact context, so the
 * controller's `agent.ctx.get(...)` sees the remote facades while the root and
 * every local Agent keep the shipped local providers. The disposer removes the
 * providers and, when it is the last installation on this context, restores
 * the context's original service map.
 * @param {object} agentCtx - the live Agent's Cordis context.
 * @param {{subprocess:object, workingDirectory:object, sandbox:object}} services - remote facades.
 * @returns {{installed:boolean, dispose:()=>void}}
 */
export function installRemoteTerminalServices(agentCtx, services) {
  const noop = () => {}
  if (agentCtx === null || typeof agentCtx !== 'object'
    || typeof agentCtx.isolate !== 'function' || typeof agentCtx.provide !== 'function') {
    return { installed: false, dispose: noop }
  }
  let scoped
  try {
    scoped = agentCtx.isolate('subprocess').isolate('workingDirectory').isolate('sandbox')
  } catch {
    return { installed: false, dispose: noop }
  }
  const shadow = scoped?.[ISOLATE]
  if (shadow === undefined) return { installed: false, dispose: noop }

  let state = terminalInstallations.get(agentCtx)
  const createdState = state === undefined
  if (state === undefined) {
    state = { base: Object.getOwnPropertyDescriptor(agentCtx, ISOLATE), entries: [] }
    terminalInstallations.set(agentCtx, state)
  }
  const entry = { shadow }
  const disposers = []
  try {
    disposers.push(scoped.provide('subprocess', services.subprocess))
    disposers.push(scoped.provide('workingDirectory', services.workingDirectory))
    disposers.push(scoped.provide('sandbox', services.sandbox))
    agentCtx[ISOLATE] = shadow
  } catch {
    for (const dispose of disposers.reverse()) {
      try { dispose() } catch { /* ignore rollback cleanup */ }
    }
    if (createdState && state.entries.length === 0) terminalInstallations.delete(agentCtx)
    return { installed: false, dispose: noop }
  }
  state.entries.push(entry)
  let disposed = false
  return {
    installed: true,
    dispose() {
      if (disposed) return
      disposed = true
      for (const dispose of disposers.reverse()) {
        try { dispose() } catch { /* ignore */ }
      }
      const index = state.entries.indexOf(entry)
      if (index !== -1) state.entries.splice(index, 1)
      try {
        // If a newer activation installed after this one, keep its map (it
        // carries its own labels for all three services). Otherwise restore the
        // context's pre-install map, never an already-removed intermediate one.
        const top = state.entries[state.entries.length - 1]
        if (top !== undefined) {
          if (top.shadow !== agentCtx[ISOLATE]) agentCtx[ISOLATE] = top.shadow
        } else {
          terminalInstallations.delete(agentCtx)
          if (state.base !== undefined) agentCtx[ISOLATE] = state.base.value
          else delete agentCtx[ISOLATE]
        }
      } catch { /* agent context already disposed */ }
    },
  }
}
