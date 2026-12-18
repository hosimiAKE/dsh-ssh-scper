/**
 * dsh-ssh-scper — SSH transport.
 *
 * One live `RemoteConnection` owns:
 *  - an ssh2 client with strict host-key pinning (TOFU confirmed by the user),
 *  - one cached SFTP session for all file operations and recursive search,
 *  - platform detection for POSIX hosts and native Windows hosts,
 *  - shell execution through the remote host's own shell (POSIX sh/bash or
 *    Windows PowerShell).
 *
 * No helper is uploaded and no remote runtime is assumed: Python, Node,
 * ripgrep, git, curl and package managers are not prerequisites. Transferred
 * files use SFTP directly, and search walks the SFTP namespace in Node.
 *
 * All file mutations go through atomic temp-file + rename publication (with a
 * safe swap fallback for Windows SFTP servers whose RENAME refuses to replace
 * an existing file), and every path a model-facing tool passes is normalized
 * into the remote workspace namespace.
 */

import { createHash, randomBytes } from 'node:crypto'
import { readFile as readLocalFile, stat as statLocalFile } from 'node:fs/promises'
import { isAbsolute as isLocalAbsolute, posix, relative as localRelative, resolve as resolveLocal, win32 } from 'node:path'

const MAX_READ_BYTES = 8 * 1024 * 1024
const MAX_SEARCH_FILE_BYTES = 4 * 1024 * 1024
const DEFAULT_EXEC_BYTES = 2 * 1024 * 1024
const MAX_SEARCH_FILES = 20_000
const SEARCH_CONCURRENCY = 8
const SKIP_DIRS = new Set([
  '.git', '.hg', '.svn', 'node_modules', '__pycache__', '.venv', 'venv',
  '.tox', '.mypy_cache', '.pytest_cache', '.next', '.cache',
])

/** A transport failure with a stable code and a UI-safe message. */
export class RemoteError extends Error {
  /**
   * @param {string} message - user-facing reason.
   * @param {string} [code] - stable machine code.
   */
  constructor(message, code = 'REMOTE_ERROR') {
    super(message)
    this.name = 'RemoteError'
    this.code = code
  }
}

/** Normalize a remote POSIX path without touching the filesystem. */
export function normalizePosix(path) {
  const normalized = posix.normalize(String(path).replace(/\\/g, '/'))
  if (normalized.length > 1 && normalized.endsWith('/')) return normalized.slice(0, -1)
  return normalized
}

/** Normalize a Windows remote path for internal use (backslash spelling). */
export function normalizeWin(path) {
  let value = String(path ?? '').replace(/\//g, '\\')
  if (/^\/[A-Za-z]:/.test(value)) value = value.slice(1)
  let normalized = win32.normalize(value)
  if (normalized.length > 3 && normalized.endsWith('\\')) normalized = normalized.slice(0, -1)
  if (/^[A-Za-z]:$/.test(normalized)) normalized += '\\'
  return normalized
}

/** Whether a raw path is an absolute Windows drive or UNC path. */
function isWindowsAbsolute(value) {
  return /^[A-Za-z]:[\\/]/.test(value) || /^[A-Za-z]:$/.test(value) || /^[\\/]{2}[^\\/]+[\\/][^\\/]+/.test(value)
}

/** Quote one argument for a POSIX shell. */
export function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`
}

/** Quote one literal for a PowerShell single-quoted string. */
function powerShellQuote(value) {
  return `'${String(value).replace(/'/g, "''")}'`
}

/** Build a PowerShell invocation whose script cannot be reinterpreted by an outer shell. */
function powerShellInvocation(executable, script) {
  const encoded = Buffer.from(script, 'utf16le').toString('base64')
  return `${executable} -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ${encoded}`
}

/** The script body for one pwsh call; cwd and command are data, never shell source. */
export function buildPowerShellScript(command, cwd) {
  const lines = [
    "$ErrorActionPreference = 'Continue'",
    'try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $OutputEncoding = [Console]::OutputEncoding } catch {}',
  ]
  if (cwd) lines.push(`Set-Location -LiteralPath ${powerShellQuote(cwd)}`)
  lines.push(
    '$global:LASTEXITCODE = $null',
    '& {',
    String(command),
    '}',
    '$dshOk = $?',
    'if ($null -ne $LASTEXITCODE -and $LASTEXITCODE -ne 0) { exit [int]$LASTEXITCODE }',
    'if (-not $dshOk) { exit 1 }',
    'exit 0',
  )
  return lines.join('\n')
}

/** Build a command for the SSH server's login shell (POSIX, or Git Bash on Windows). */
export function buildPosixScript(command, cwd, platform) {
  const shellCwd = platform === 'windows' ? String(cwd).replace(/\\/g, '/') : String(cwd)
  const cd = cwd === null || cwd === undefined ? '' : `cd -- ${shellQuote(shellCwd)} || exit 1; `
  return `${cd}if command -v bash >/dev/null 2>&1; then exec bash -c ${shellQuote(command)}; else exec /bin/sh -c ${shellQuote(command)}; fi`
}

/** Convert a SHA-256 hex digest to the OpenSSH `SHA256:<base64>` form. */
export function hexToFingerprint(hex) {
  return `SHA256:${Buffer.from(hex, 'hex').toString('base64').replace(/=+$/, '')}`
}

/** Compare a candidate hex digest with a stored fingerprint in either form. */
export function fingerprintMatches(stored, hexDigest) {
  if (typeof stored !== 'string' || stored === '') return false
  if (stored.startsWith('SHA256:')) {
    const base64 = stored.slice('SHA256:'.length)
    return base64 === Buffer.from(hexDigest, 'hex').toString('base64').replace(/=+$/, '')
  }
  return stored.toLowerCase() === hexDigest.toLowerCase()
}

/**
 * One connected remote workspace channel.
 */
export class RemoteConnection {
  /**
   * @param {object} profile - decrypted connection record (vault.js normalizeConnection).
   * @param {{connectTimeoutMs?:number, requestTimeoutMs?:number, signal?:AbortSignal, localWorkspaceRoot?:string}} [options]
   */
  constructor(profile, options = {}) {
    this.profile = profile
    this.options = options
    this.client = null
    this.sftp = null
    this.remoteRoot = null
    this.remoteHome = null
    /** @type {'posix'|'windows'|null} */
    this.platform = null
    /** @type {'bash'|'pwsh'|null} */
    this.defaultDialect = null
    /** @type {'bash'|'pwsh'|'cmd'|null} */
    this.loginShell = null
    this.bashAvailable = false
    this.pwshCommand = null
    this.environment = null
    this.gitExcludeChecked = false
    /** @type {'plain'|'leading'|null} */
    this.sftpWindowsStyle = null
    this.connectedAt = 0
    this.closed = false
    this.localWorkspaceRoot = options.localWorkspaceRoot ? resolveLocal(options.localWorkspaceRoot) : null
  }

  /**
   * Whether the SSH transport is still usable.
   * @returns {boolean}
   */
  isAlive() {
    if (this.client === null || this.closed) return false
    const socket = this.client._sock
    if (socket === undefined || socket === null) return false
    return socket.destroyed !== true && socket.writable === true
  }

  /** Open the SSH connection and verify the host key against the pin. */
  async connect() {
    if (this.client !== null) {
      if (this.isAlive()) return this
      await this.dispose().catch(() => {})
    }
    this.closed = false
    this.connectedAt = 0
    this.fingerprint = null
    this.platform = null
    this.defaultDialect = null
    this.loginShell = null
    this.bashAvailable = false
    this.pwshCommand = null
    this.environment = null
    this.gitExcludeChecked = false
    this.sftpWindowsStyle = null
    const profile = this.profile
    const { Client } = await import('ssh2')
    const client = new Client()
    this.client = client
    const pinned = profile.fingerprint && typeof profile.fingerprint.value === 'string' ? profile.fingerprint.value : ''
    /** Fingerprint observed during this handshake, hex form. */
    let seenHex = null

    const auth = {
      host: profile.host,
      port: profile.port,
      username: profile.username,
      hostHash: 'sha256',
      hostVerifier: (hashedKey) => {
        seenHex = String(hashedKey)
        // An unknown host key is collected but never authenticated against:
        // returning false aborts before any credential is sent.
        if (pinned === '') return false
        return fingerprintMatches(pinned, seenHex)
      },
      readyTimeout: Math.min(Math.max(Number(this.options.connectTimeoutMs) || 20_000, 1_000), 120_000),
      keepaliveInterval: 15_000,
      keepaliveCountMax: 3,
    }
    if (profile.authType === 'key') {
      const privateKey = await this.readPrivateKey(profile)
      auth.privateKey = privateKey
      if (profile.passphrase !== '') auth.passphrase = profile.passphrase
    } else {
      auth.password = profile.password
      auth.tryKeyboard = true
    }

    await new Promise((resolve, reject) => {
      let settled = false
      const settle = (fn, value) => {
        if (settled) return
        settled = true
        fn(value)
      }
      const hostKeyFailure = () => {
        if (seenHex === null) return null
        if (pinned === '') {
          const unknown = new RemoteError(
            `主机 ${profile.host}:${profile.port} 的主机密钥尚未确认（${hexToFingerprint(seenHex)}）。`,
            'HOST_KEY_UNKNOWN',
          )
          unknown.fingerprint = { algorithm: 'sha256', value: hexToFingerprint(seenHex) }
          return unknown
        }
        if (!fingerprintMatches(pinned, seenHex)) {
          const changed = new RemoteError(
            `主机密钥已变化：保存的是 ${pinned}，服务器返回 ${hexToFingerprint(seenHex)}。连接已中止。`,
            'HOST_KEY_CHANGED',
          )
          changed.fingerprint = { algorithm: 'sha256', value: hexToFingerprint(seenHex) }
          changed.previousFingerprint = pinned
          return changed
        }
        return null
      }
      client.on('ready', () => settle(resolve, undefined))
      client.on('error', (error) => {
        settle(reject, hostKeyFailure() ?? new RemoteError(friendlyConnectError(error), 'CONNECT_FAILED'))
      })
      client.on('close', () => {
        if (!this.closed && seenHex === null) settle(reject, new RemoteError('SSH 连接已关闭。', 'CONNECTION_CLOSED'))
      })
      client.on('keyboard-interactive', (_name, _instructions, _lang, prompts, finish) => {
        finish(prompts.map(() => profile.password))
      })
      try {
        client.connect(auth)
      } catch (error) {
        settle(reject, new RemoteError(friendlyConnectError(error), 'CONNECT_FAILED'))
      }
    })

    this.fingerprint = seenHex === null ? null : hexToFingerprint(seenHex)
    this.connectedAt = Date.now()
    await this.openSftp()
    await this.detectPlatform()
    await this.resolveRoot()
    await this.probePowerShellCandidates()
    this.gitExcludeChecked = false
    return this
  }

  /** Read the configured private key (path form) and hand it to ssh2. */
  async readPrivateKey(profile) {
    const expanded = expandLocalPath(profile.keyPath)
    try {
      return await readLocalFile(expanded)
    } catch (error) {
      throw new RemoteError(`无法读取私钥文件 ${expanded}：${String(error?.message ?? error)}`, 'PRIVATE_KEY_UNREADABLE')
    }
  }

  /** Open and cache the SFTP subsystem. */
  async openSftp() {
    if (this.sftp !== null) return this.sftp
    const client = this.requireClient()
    const sftp = await new Promise((resolve, reject) => {
      client.sftp((error, session) => (error ? reject(new RemoteError(`无法打开 SFTP：${String(error.message ?? error)}`, 'SFTP_FAILED')) : resolve(session)))
    })
    this.sftp = sftp
    return sftp
  }

  /**
   * Identify the remote operating system and the shells that are actually
   * present. This runs before path handling, so it uses raw SSH exec and shell
   * built-ins only; nothing is installed or uploaded.
   */
  async detectPlatform() {
    const probe = (command) => this.execRaw(command, { timeoutMs: 15_000 }).catch(() => null)
    const uname = await probe('uname -s')
    const unameOut = String(uname?.stdout ?? '').trim()
    const unameOk = uname?.code === 0 && unameOut !== ''

    if (unameOk && /^(MINGW|MSYS|CYGWIN)/i.test(unameOut)) {
      this.platform = 'windows'
      this.environment = unameOut
      this.bashAvailable = true
      this.defaultDialect = 'bash'
      this.loginShell = 'bash'
      return
    }
    if (unameOk) {
      this.platform = 'posix'
      this.environment = unameOut
      this.bashAvailable = true
      this.defaultDialect = 'bash'
      this.loginShell = 'bash'
      return
    }

    let windows = false
    const cmd = await probe('cmd.exe /d /s /c ver')
    if (cmd?.code === 0 && /Windows/i.test(cmd.stdout)) windows = true
    if (!windows) {
      const ps = await probe(powerShellInvocation('powershell.exe', "[Console]::Out.Write('DSH_PS_OK')"))
      if (ps?.code === 0 && ps.stdout.includes('DSH_PS_OK')) windows = true
    }
    if (windows) {
      this.platform = 'windows'
      this.environment = 'windows'
      this.loginShell = 'cmd'
      const psVersion = await probe('$PSVersionTable.PSVersion.Major')
      if (psVersion?.code === 0 && /^\d+$/.test(String(psVersion.stdout ?? '').trim())) this.loginShell = 'pwsh'
      this.defaultDialect = this.loginShell === 'pwsh' ? 'pwsh' : 'cmd'
      return
    }
    if (unameOut !== '') {
      this.platform = 'posix'
      this.environment = unameOut
      this.bashAvailable = true
      this.defaultDialect = 'bash'
      this.loginShell = 'bash'
      return
    }
    throw new RemoteError(
      '无法识别远端操作系统：远端既没有 POSIX uname，也没有可用的 Windows cmd/PowerShell 登录环境。',
      'REMOTE_PLATFORM_UNKNOWN',
    )
  }

  /**
   * Find the best PowerShell command for a temp-script invocation. Detection
   * only uses commands of the login shell; it writes nothing and installs
   * nothing. Actual pwsh execution uses a BOM-prefixed `.ps1` file transferred
   * over SFTP, so it does not depend on fragile outer-shell quoting.
   */
  async probePowerShellCandidates() {
    this.pwshCommand = null
    if (this.loginShell === 'pwsh') {
      this.pwshCommand = 'powershell.exe'
      return
    }
    if (this.loginShell === 'cmd') {
      for (const candidate of ['pwsh.exe', 'powershell.exe']) {
        const result = await this.execRaw(`where ${candidate}`, { timeoutMs: 15_000 }).catch(() => null)
        if (result?.code === 0) {
          this.pwshCommand = candidate
          return
        }
      }
      return
    }
    const candidates = this.platform === 'windows' ? ['pwsh.exe', 'powershell.exe'] : ['pwsh']
    for (const candidate of candidates) {
      const result = await this.execRaw(`command -v ${candidate}`, { timeoutMs: 15_000 }).catch(() => null)
      if (result?.code === 0 && String(result.stdout ?? '').trim() !== '') {
        this.pwshCommand = candidate
        return
      }
    }
  }

  /**
   * Open an interactive SSH exec channel with a pseudo-terminal. The caller owns
   * the returned channel: it writes input, listens for output, resizes with
   * `setWindow`, and closes or destroys it. No remote helper is installed.
   * @param {string} command - command for the remote login shell to execute.
   * @param {{term?:string, cols?:number, rows?:number, signal?:AbortSignal}} [options] - PTY dimensions, TERM and allocation cancellation.
   * @returns {Promise<import('ssh2').ClientChannel>} the live PTY-backed channel.
   */
  async openTerminalChannel(command, options = {}) {
    const client = this.requireClient()
    if (!this.isAlive()) throw new RemoteError('SSH 连接已断开，无法打开远端终端。', 'CONNECTION_CLOSED')
    const cols = Math.max(1, Number.isFinite(Number(options.cols)) ? Math.trunc(Number(options.cols)) : 80)
    const rows = Math.max(1, Number.isFinite(Number(options.rows)) ? Math.trunc(Number(options.rows)) : 24)
    const term = typeof options.term === 'string' && options.term !== '' ? options.term : 'xterm-256color'
    const signal = options.signal
    if (signal?.aborted === true) throw new RemoteError('远端终端启动已取消。', 'ABORTED')
    return await new Promise((resolve, reject) => {
      let settled = false
      const cleanup = () => signal?.removeEventListener?.('abort', onAbort)
      const fail = (error) => {
        if (settled) return
        settled = true
        cleanup()
        reject(error)
      }
      const onAbort = () => {
        fail(new RemoteError('远端终端启动已取消。', 'ABORTED'))
      }
      signal?.addEventListener?.('abort', onAbort, { once: true })
      try {
        client.exec(String(command), {
          pty: { term, cols, rows, width: cols * 8, height: rows * 16 },
        }, (error, channel) => {
          if (error) {
            fail(toRemoteError(error, '远端终端启动失败'))
            return
          }
          if (settled) {
            // The caller already abandoned this allocation; close the late channel.
            try { channel.close() } catch { /* ignore */ }
            return
          }
          settled = true
          cleanup()
          resolve(channel)
        })
      } catch (error) {
        fail(toRemoteError(error, '远端终端启动失败'))
      }
    })
  }

  /** Convert a raw SFTP spelling into the internal native spelling. */
  fromSftpPath(raw) {
    const value = String(raw ?? '')
    if (this.platform === 'windows') {
      const slash = value.replace(/\\/g, '/')
      if (/^\/[A-Za-z]:(\/|$)/.test(slash)) {
        this.sftpWindowsStyle ??= 'leading'
        return normalizeWin(slash.slice(1))
      }
      if (/^[A-Za-z]:(\/|$)/.test(slash)) {
        this.sftpWindowsStyle ??= 'plain'
        return normalizeWin(slash)
      }
      return normalizeWin(slash)
    }
    return normalizePosix(value.replace(/\\/g, '/'))
  }

  /** Convert an internal absolute path to the spelling this server's SFTP subsystem expects. */
  toSftpPath(path) {
    const value = String(path ?? '')
    if (this.platform !== 'windows') return value.replace(/\\/g, '/')
    const slash = value.replace(/\\/g, '/')
    if (/^[A-Za-z]:(\/|$)/.test(slash)) return this.sftpWindowsStyle === 'plain' ? slash : `/${slash}`
    if (/^\/[A-Za-z]:(\/|$)/.test(slash)) return this.sftpWindowsStyle === 'plain' ? slash.slice(1) : slash
    return slash
  }

  /** Normalize a path after the platform is known. */
  normalizePath(path) {
    return this.platform === 'windows' ? normalizeWin(path) : normalizePosix(path)
  }

  /** Join a workspace-relative spelling onto a remote base. */
  joinRemote(base, relativePath) {
    const rel = String(relativePath ?? '')
    if (rel === '') return this.normalizePath(base)
    if (this.platform === 'windows') return normalizeWin(win32.join(base, rel.replace(/\//g, '\\')))
    return normalizePosix(posix.join(base, rel))
  }

  dirnameRemote(path) {
    return this.platform === 'windows' ? win32.dirname(path) : posix.dirname(path)
  }

  basenameRemote(path) {
    return this.platform === 'windows' ? win32.basename(path) : posix.basename(path)
  }

  /** Resolve the configured remote root to an absolute native path. */
  async resolveRoot() {
    const configured = String(this.profile.remoteRoot || '.').trim()
    const rawHome = await this.rawRealpath('.')
    const home = this.fromSftpPath(rawHome)
    this.remoteHome = home
    let root
    if (configured === '' || configured === '.' || configured === './') root = home
    else if (configured === '~') root = home
    else if (configured.startsWith('~/') || configured.startsWith('~\\')) root = this.joinRemote(home, configured.slice(2).replace(/^[\\/]+/, ''))
    else if (this.platform === 'posix') {
      root = configured.startsWith('/') ? normalizePosix(configured) : normalizePosix(posix.join(home, configured))
    } else {
      const slash = configured.replace(/\\/g, '/')
      if (/^\/[A-Za-z]:(\/|$)/.test(slash)) root = normalizeWin(slash.slice(1))
      else if (/^[A-Za-z]:(\/|$)/.test(slash)) root = normalizeWin(slash)
      else if (slash.startsWith('/')) {
        try {
          root = this.fromSftpPath(await this.rawRealpath(configured))
        } catch {
          root = normalizeWin(slash)
        }
      } else root = normalizeWin(win32.join(home, configured))
    }
    const stat = await this.sftpStat(root).catch(() => null)
    if (stat === null || stat.type !== 'directory') {
      throw new RemoteError(`远端工作区目录不存在：${root}`, 'REMOTE_ROOT_MISSING')
    }
    this.remoteRoot = root
    return root
  }

  /** The connected ssh2 client, or a clear failure. */
  requireClient() {
    if (this.client === null) throw new RemoteError('SSH 尚未连接。', 'NOT_CONNECTED')
    return this.client
  }

  /** The open SFTP session, or a clear failure. */
  requireSftp() {
    if (this.sftp === null) throw new RemoteError('SFTP 尚未就绪。', 'SFTP_NOT_READY')
    return this.sftp
  }

  /** Raw SFTP realpath, before platform spelling conversion. */
  rawRealpath(path) {
    const sftp = this.requireSftp()
    const target = this.platform === null ? String(path) : this.toSftpPath(path)
    return new Promise((resolve, reject) => {
      sftp.realpath(target, (error, resolved) => {
        if (error) reject(toRemoteError(error, `无法解析远端路径 ${path}`))
        else resolve(String(resolved))
      })
    })
  }

  /** SFTP realpath for one remote path, returned in native spelling. */
  async realpath(path) {
    return this.fromSftpPath(await this.rawRealpath(path === '.' ? '.' : this.normalizePath(path)))
  }

  /** SFTP stat with a normalized result. */
  sftpStat(path, lstat = false) {
    const sftp = this.requireSftp()
    const full = this.platform === null ? String(path) : this.normalizePath(path)
    return new Promise((resolve, reject) => {
      const callback = (error, stats) => {
        if (error) reject(toRemoteError(error, `无法读取远端路径信息 ${full}`))
        else {
          const mode = stats.mode & 0o170000
          const type = mode === 0o040000 ? 'directory'
            : mode === 0o100000 ? 'file'
              : (lstat && mode === 0o120000) ? 'symlink' : 'other'
          resolve({
            type,
            size: Number(stats.size),
            mtime: Number(stats.mtime) * 1000,
            mode: stats.mode & 0o777,
          })
        }
      }
      const target = this.toSftpPath(full)
      if (lstat) sftp.lstat(target, callback)
      else sftp.stat(target, callback)
    })
  }

  /** Null instead of throwing for a missing path. */
  async statOrNull(path) {
    try {
      return await this.sftpStat(path)
    } catch {
      return null
    }
  }

  /** List one remote directory. */
  readdir(path) {
    const sftp = this.requireSftp()
    const full = this.normalizePath(path)
    return new Promise((resolve, reject) => {
      sftp.readdir(this.toSftpPath(full), (error, entries) => {
        if (error) {
          reject(toRemoteError(error, `无法列目录 ${full}`))
          return
        }
        resolve(entries.map((entry) => {
          const mode = entry.attrs.mode & 0o170000
          const type = mode === 0o040000 ? 'directory' : (mode === 0o100000 ? 'file' : 'other')
          return {
            name: String(entry.filename),
            path: this.joinRemote(full, String(entry.filename)),
            type,
            size: Number(entry.attrs.size),
            mtime: Number(entry.attrs.mtime) * 1000,
          }
        }))
      })
    })
  }

  /** Read a remote file with a hard byte cap. */
  async readFile(path, maxBytes = MAX_READ_BYTES) {
    const full = this.normalizePath(path)
    const stat = await this.sftpStat(full)
    if (stat.type === 'directory') throw new RemoteError(`"${full}" 是目录，不是文件。`, 'IS_DIRECTORY')
    if (stat.type !== 'file' && stat.type !== 'symlink') throw new RemoteError(`"${full}" 不是普通文件。`, 'FS_NOT_REGULAR_FILE')
    if (stat.size > maxBytes) {
      throw new RemoteError(`文件过大（${stat.size} 字节），超过读取上限 ${maxBytes} 字节。`, 'TOO_LARGE')
    }
    if (stat.size === 0) return { buffer: Buffer.alloc(0), stat }
    const sftp = this.requireSftp()
    return new Promise((resolve, reject) => {
      const chunks = []
      let total = 0
      const stream = sftp.createReadStream(this.toSftpPath(full), { start: 0, end: stat.size - 1 })
      stream.on('data', (chunk) => {
        total += chunk.length
        if (total > maxBytes) {
          stream.destroy()
          reject(new RemoteError(`文件超过读取上限 ${maxBytes} 字节。`, 'TOO_LARGE'))
          return
        }
        chunks.push(chunk)
      })
      stream.on('error', (error) => reject(toRemoteError(error, `无法读取远端文件 ${full}`)))
      stream.on('end', () => resolve({ buffer: Buffer.concat(chunks), stat }))
    })
  }

  /**
   * Read at most `maxBytes` of a remote file, reporting whether the rest was
   * dropped. The preview uses it so a large source file still shows its head.
   */
  async readFilePrefix(path, maxBytes = MAX_READ_BYTES) {
    const full = this.normalizePath(path)
    const stat = await this.sftpStat(full)
    if (stat.type === 'directory') throw new RemoteError(`"${full}" 是目录，不是文件。`, 'IS_DIRECTORY')
    if (stat.size === 0) return { buffer: Buffer.alloc(0), stat, truncated: false }
    const limit = Math.min(stat.size, maxBytes)
    const sftp = this.requireSftp()
    return new Promise((resolve, reject) => {
      const chunks = []
      let total = 0
      const stream = sftp.createReadStream(this.toSftpPath(full), { start: 0, end: limit - 1 })
      stream.on('data', (chunk) => {
        total += chunk.length
        if (total > maxBytes) {
          stream.destroy()
          reject(new RemoteError(`文件超过读取上限 ${maxBytes} 字节。`, 'TOO_LARGE'))
          return
        }
        chunks.push(chunk)
      })
      stream.on('error', (error) => reject(toRemoteError(error, `无法读取远端文件 ${full}`)))
      stream.on('end', () => resolve({ buffer: Buffer.concat(chunks), stat, truncated: stat.size > maxBytes }))
    })
  }

  /** Atomically publish content to a remote file (temp file + rename). */
  async writeFile(path, content, mode) {
    const sftp = this.requireSftp()
    const full = this.normalizePath(path)
    const directory = this.dirnameRemote(full)
    await this.mkdirp(directory)
    const temporary = this.joinRemote(directory, `.${this.basenameRemote(full)}.dsh-${randomBytes(4).toString('hex')}.tmp`)
    await new Promise((resolve, reject) => {
      sftp.writeFile(this.toSftpPath(temporary), content, (error) => (error ? reject(toRemoteError(error, `无法写入远端文件 ${full}`)) : resolve()))
    })
    if (mode !== undefined && mode !== null) {
      await new Promise((resolve) => sftp.chmod(this.toSftpPath(temporary), mode, () => resolve()))
    }
    await this.renameOverwrite(temporary, full).catch(async (error) => {
      await new Promise((resolve) => sftp.unlink(this.toSftpPath(temporary), () => resolve()))
      throw error
    })
  }

  /** Rename, preferring OpenSSH's POSIX rename and safely swapping an existing Windows target. */
  async renameOverwrite(from, to) {
    const sftp = this.requireSftp()
    const source = this.toSftpPath(from)
    const target = this.toSftpPath(to)
    const call = (fn, ...args) => new Promise((resolve, reject) => {
      fn.call(sftp, ...args, (error) => (error ? reject(toRemoteError(error, `无法发布远端文件 ${to}`)) : resolve()))
    })
    if (sftp._extensions?.['posix-rename@openssh.com']) {
      try {
        await new Promise((resolve, reject) => sftp.ext_openssh_rename(source, target, (error) => (error ? reject(toRemoteError(error, `无法发布远端文件 ${to}`)) : resolve())))
        return
      } catch {
        // Fall through to the standard RENAME plus a guarded swap.
      }
    }
    try {
      await call(sftp.rename, source, target)
      return
    } catch (error) {
      const existing = await this.statOrNull(to)
      if (this.platform !== 'windows' || existing === null) throw error
      const backup = `${to}.dsh-backup-${randomBytes(4).toString('hex')}`
      await call(sftp.rename, target, this.toSftpPath(backup))
      try {
        await call(sftp.rename, source, target)
      } catch (publishError) {
        await new Promise((resolve) => sftp.rename(this.toSftpPath(backup), target, () => resolve()))
        throw publishError
      }
      await new Promise((resolve) => sftp.unlink(this.toSftpPath(backup), () => resolve()))
    }
  }

  /** Recursively create a remote directory. */
  async mkdirp(path) {
    const sftp = this.requireSftp()
    const full = this.normalizePath(path)
    const root = this.platform === 'windows' ? win32.parse(full).root : '/'
    const segments = full.slice(root.length).split(/[\\/]+/).filter(Boolean)
    let current = root
    let lastError = null
    for (const segment of segments) {
      current = this.joinRemote(current, segment)
      const existing = await this.sftpStat(current).catch(() => null)
      if (existing?.type === 'directory') continue
      const error = await new Promise((resolve) => sftp.mkdir(this.toSftpPath(current), (err) => resolve(err)))
      if (!error) continue
      lastError = error
    }
    const final = await this.sftpStat(full).catch(() => null)
    if (final?.type !== 'directory') {
      throw toRemoteError(lastError ?? new Error('SFTP mkdir did not publish the directory'), `无法创建远端目录 ${full}`)
    }
  }

  /** Remove one remote file. */
  unlink(path) {
    const sftp = this.requireSftp()
    const full = this.normalizePath(path)
    return new Promise((resolve, reject) => {
      sftp.unlink(this.toSftpPath(full), (error) => (error ? reject(toRemoteError(error, `无法删除远端文件 ${full}`)) : resolve()))
    })
  }

  /** Download one remote file to a local path. */
  async download(remotePath, localPath) {
    const { buffer } = await this.readFile(remotePath, MAX_READ_BYTES)
    const { writeFile } = await import('node:fs/promises')
    await writeFile(localPath, buffer)
    return { bytes: buffer.length }
  }

  /** Upload one local file, preserving its executable permission bits for POSIX hosts. */
  async upload(localPath, remotePath) {
    const { readFile: read } = await import('node:fs/promises')
    const [buffer, info] = await Promise.all([read(localPath), statLocalFile(localPath).catch(() => null)])
    let mode = info === null ? undefined : (info.mode & 0o777)
    // Windows local files usually have no executable bits, but an ELF binary,
    // a shebang script or a shell script still has to run after being uploaded
    // to a POSIX host. Add execute permission where read permission exists.
    const shebang = buffer.length >= 2 && buffer[0] === 0x23 && buffer[1] === 0x21
    const elf = buffer.length >= 4 && buffer[0] === 0x7f && buffer[1] === 0x45 && buffer[2] === 0x4c && buffer[3] === 0x46
    const shellName = /\.(?:sh|bash|zsh|ksh|command)$/i.test(localPath)
    if ((mode !== undefined && (mode & 0o111) !== 0) || shebang || elf || shellName) {
      mode = ((mode ?? 0o644) | 0o111) & 0o777
    }
    await this.writeFile(remotePath, buffer, mode)
    return { bytes: buffer.length }
  }

  /** Whether a raw path names the remote root or a path below it. */
  isUnderRemote(raw) {
    if (this.remoteRoot === null) return false
    const value = this.platform === 'windows'
      ? normalizeWin(String(raw).replace(/^\/([A-Za-z]:)/, '$1'))
      : normalizePosix(String(raw).replace(/\\/g, '/'))
    const key = (item) => this.platform === 'windows' ? item.toLowerCase() : item
    const path = key(value)
    const root = key(this.remoteRoot).replace(/[\\/]+$/, '')
    return path === root || path.startsWith(`${root}${this.platform === 'windows' ? '\\' : '/'}`)
  }

  /** Map a model-supplied path onto the remote workspace namespace. */
  resolvePath(input, options = {}) {
    const raw = String(input ?? '').trim()
    const root = this.remoteRoot
    if (root === null) throw new RemoteError('远端工作区根目录尚未解析。', 'REMOTE_ROOT_MISSING')
    if (raw === '') return root
    const localRoot = options.localRoot ?? this.localWorkspaceRoot
    const home = this.remoteHome ?? root

    if (raw === '~') return home
    if (raw.startsWith('~/') || raw.startsWith('~\\')) {
      return this.joinRemote(home, raw.slice(2).replace(/^[\\/]+/, ''))
    }
    // A path the model copied from a tool result is already in the remote namespace.
    if (this.isUnderRemote(raw)) {
      return this.platform === 'windows' ? normalizeWin(raw.replace(/^\/([A-Za-z]:)/, '$1')) : normalizePosix(raw)
    }
    // The local placeholder path (what a Session header records) maps onto the root.
    if (localRoot !== null && localRoot !== undefined && isLocalAbsolute(raw)) {
      const relative = localRelativeTo(raw, localRoot)
      if (relative !== null) return this.joinRemote(root, relative)
    }
    let candidate
    if (this.platform === 'windows') {
      const slash = raw.replace(/\\/g, '/')
      if (/^\/[A-Za-z]:(\/|$)/.test(slash)) candidate = normalizeWin(slash.slice(1))
      else if (isWindowsAbsolute(raw)) candidate = normalizeWin(raw)
      else if (raw.startsWith('/') || raw.startsWith('\\')) {
        // A single-leading-slash path is root-relative on Windows. Resolve it
        // against the workspace's drive and let confinement refuse it when it
        // lies outside; it must never be folded inside the workspace root.
        const parsedRoot = win32.parse(root).root
        const drive = /^[A-Za-z]:/.test(parsedRoot) ? parsedRoot.slice(0, 2) : parsedRoot
        candidate = normalizeWin(`${drive}${raw}`)
      }
      else candidate = normalizeWin(win32.join(root, raw))
    } else if (raw.startsWith('/')) {
      candidate = normalizePosix(raw)
    } else {
      candidate = normalizePosix(posix.join(root, raw))
    }
    if (!this.contains(candidate) && options.allowOutside !== true) {
      throw new RemoteError(`路径不在远端工作区 ${root} 内：${candidate}`, 'PATH_OUTSIDE_WORKSPACE')
    }
    return candidate
  }

  /** Whether a normalized native path is the workspace root or below it. */
  contains(path) {
    const root = this.remoteRoot
    if (root === null) return false
    const key = (item) => this.platform === 'windows' ? normalizeWin(item).toLowerCase() : normalizePosix(item)
    const resolved = key(path)
    const base = key(root).replace(/[\\/]+$/, '')
    return resolved === base || resolved.startsWith(`${base}${this.platform === 'windows' ? '\\' : '/'}`)
  }

  /** Workspace-relative POSIX spelling of one remote path, or null. */
  relativePath(path) {
    if (!this.contains(path)) return null
    const root = this.remoteRoot.replace(/[\\/]+$/, '')
    const full = this.normalizePath(path)
    if (this.platform === 'windows') {
      if (full.toLowerCase() === root.toLowerCase()) return ''
      return full.slice(root.length + 1).replace(/\\/g, '/')
    }
    if (full === root) return ''
    return full.slice(root.length + 1)
  }

  /** Workspace-relative spelling of a local absolute path, or null. */
  localRelative(localPath) {
    return localRelativeTo(localPath, this.localWorkspaceRoot)
  }

  /** Remote display form of a remote path. */
  displayPath(path) {
    return path
  }

  /** Resolve the remote home directory once. */
  async ensureRemoteHome() {
    if (this.remoteHome !== null) return this.remoteHome
    this.remoteHome = this.fromSftpPath(await this.rawRealpath('.'))
    return this.remoteHome
  }

  /**
   * Run one raw command through the SSH server's login shell. Most callers use
   * `exec()` below, which supplies the platform wrapper and working directory.
   */
  async execRaw(command, options = {}) {
    const client = this.requireClient()
    const timeoutMs = Math.min(Math.max(Number(options.timeoutMs) || 120_000, 1_000), 30 * 60_000)
    const maxBytes = Math.min(Math.max(Number(options.maxBytes) || DEFAULT_EXEC_BYTES, 1_024), 16 * 1024 * 1024)
    const env = {
      NO_COLOR: '1',
      TERM: 'dumb',
      PAGER: 'cat',
      GIT_PAGER: 'cat',
      ...(options.env ?? {}),
    }
    const stream = await new Promise((resolve, reject) => {
      client.exec(String(command), { env }, (error, channel) => (error ? reject(toRemoteError(error, '执行远端命令失败')) : resolve(channel)))
    })
    const stdout = []
    const stderr = []
    const outChunks = stdout
    const errChunks = stderr
    let outBytes = 0
    let errBytes = 0
    let truncated = false
    return await new Promise((resolve, reject) => {
      let timer
      let settled = false
      const settle = (value) => {
        if (settled) return
        settled = true
        if (timer !== undefined) clearTimeout(timer)
        options.signal?.removeEventListener?.('abort', onAbort)
        resolve(value)
      }
      const fail = (error) => {
        if (settled) return
        settled = true
        if (timer !== undefined) clearTimeout(timer)
        options.signal?.removeEventListener?.('abort', onAbort)
        reject(error)
      }
      const onAbort = () => {
        try { stream.signal('TERM') } catch { /* channel already closing */ }
        try { stream.close() } catch { /* ignore */ }
        fail(new RemoteError('远端命令已取消。', 'ABORTED'))
      }
      if (options.signal?.aborted === true) {
        onAbort()
        return
      }
      options.signal?.addEventListener?.('abort', onAbort, { once: true })
      timer = setTimeout(() => {
        try { stream.signal('TERM') } catch { /* ignore */ }
        try { stream.close() } catch { /* ignore */ }
        fail(new RemoteError(`远端命令超时（${Math.round(timeoutMs / 1000)} 秒）。`, 'TIMEOUT'))
      }, timeoutMs)
      stream.on('data', (chunk) => {
        outChunks.push(chunk)
        outBytes += chunk.length
        while (outBytes > maxBytes && outChunks.length > 0) {
          const excess = outBytes - maxBytes
          const first = outChunks[0]
          if (first.length <= excess) {
            outChunks.shift()
            outBytes -= first.length
            truncated = true
          } else {
            outChunks[0] = first.subarray(excess)
            outBytes -= excess
            truncated = true
          }
        }
      })
      stream.stderr.on('data', (chunk) => {
        errChunks.push(chunk)
        errBytes += chunk.length
        while (errBytes > maxBytes && errChunks.length > 0) {
          const excess = errBytes - maxBytes
          const first = errChunks[0]
          if (first.length <= excess) {
            errChunks.shift()
            errBytes -= first.length
          } else {
            errChunks[0] = first.subarray(excess)
            errBytes -= excess
          }
        }
      })
      stream.on('close', (code, signal) => {
        settle({
          code: Number(code ?? 0),
          signal: signal ? String(signal) : null,
          stdout: Buffer.concat(outChunks).toString('utf8'),
          stderr: Buffer.concat(errChunks).toString('utf8'),
          truncated,
        })
      })
      stream.on('error', (error) => fail(toRemoteError(error, '远端命令执行失败')))
    })
  }

  /**
   * Run one command in the remote workspace using the requested dialect.
   * `dialect: 'bash'` means POSIX sh/bash (including Git Bash on Windows);
   * `dialect: 'pwsh'` means PowerShell (Windows PowerShell or pwsh).
   */
  async exec(command, options = {}) {
    const dialect = options.dialect ?? (this.bashAvailable ? 'bash' : 'pwsh')
    const cwd = options.cwd === null ? null : (options.cwd === undefined ? this.remoteRoot : this.resolvePath(options.cwd, { allowOutside: true }))
    if (dialect === 'pwsh') {
      // When the SSH login shell already is PowerShell, send the script as its
      // native -Command text. This avoids a nested process and preserves exit
      // codes (an `exit N` in the command terminates that fresh login shell).
      if (this.loginShell === 'pwsh') {
        return this.execRaw(buildPowerShellScript(command, cwd), options)
      }
      if (this.pwshCommand === null) {
        throw new RemoteError(
          this.platform === 'windows'
            ? '远端 Windows 上没有找到可用的 PowerShell（Windows PowerShell 或 pwsh）。'
            : '远端主机上没有安装 PowerShell（pwsh）；请改用 bash 工具。',
          'SHELL_UNAVAILABLE',
        )
      }
      const script = buildPowerShellScript(command, cwd)
      const scriptPath = await this.writeExecutionScript(script)
      try {
        let invocation
        if (this.loginShell === 'cmd') {
          invocation = `${this.pwshCommand} -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${scriptPath}"`
        } else {
          const shellPath = this.platform === 'windows' ? scriptPath.replace(/\\/g, '/') : scriptPath
          invocation = `${this.pwshCommand} -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File ${shellQuote(shellPath)}`
        }
        return await this.execRaw(invocation, options)
      } finally {
        await this.unlink(scriptPath).catch(() => {})
      }
    }
    if (this.platform === 'windows' && !this.bashAvailable) {
      throw new RemoteError('远端 Windows 主机没有可用的 bash；请改用 pwsh 工具。', 'SHELL_UNAVAILABLE')
    }
    return this.execRaw(buildPosixScript(command, cwd, this.platform), options)
  }

  /**
   * Write a BOM-prefixed PowerShell script below `.dsh-ssh/` so Windows
   * PowerShell 5.1 decodes non-ASCII text correctly and no outer-shell quoting
   * is involved. The caller removes the unique file after the command returns.
   */
  async writeExecutionScript(script) {
    const directory = this.joinRemote(this.remoteRoot, '.dsh-ssh')
    await this.mkdirp(directory)
    if (!this.gitExcludeChecked) {
      this.gitExcludeChecked = true
      await this.ensureGitExclude().catch(() => {})
    }
    const path = this.joinRemote(directory, `exec-${randomBytes(6).toString('hex')}.ps1`)
    const content = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(script, 'utf8')])
    await this.writeFile(path, content, 0o600)
    return path
  }

  /** Keep the runtime execution-script directory out of a git checkout. */
  async ensureGitExclude() {
    const gitDir = this.joinRemote(this.remoteRoot, '.git')
    const stat = await this.sftpStat(gitDir).catch(() => null)
    if (stat === null || stat.type !== 'directory') return
    const excludePath = this.joinRemote(gitDir, 'info/exclude')
    let current = ''
    try {
      current = (await this.readFile(excludePath, 256 * 1024)).buffer.toString('utf8')
    } catch {
      await this.mkdirp(this.dirnameRemote(excludePath))
    }
    if (current.split(/\r?\n/).some((line) => line.trim() === '.dsh-ssh/' || line.trim() === '.dsh-ssh')) return
    const next = `${current}${current === '' || current.endsWith('\n') ? '' : '\n'}# dsh-ssh-scper execution scripts (local only)\n.dsh-ssh/\n`
    await this.writeFile(excludePath, Buffer.from(next, 'utf8'))
  }

  /**
   * Recursively list regular files over SFTP. No remote find/rg/Python is
   * required, so this works on both POSIX and Windows servers.
   */
  async collectFiles(base, options = {}) {
    const signal = options.signal
    const maxFiles = Math.max(1, Number(options.maxFiles) || MAX_SEARCH_FILES)
    const rootStat = await this.sftpStat(base)
    if (rootStat.type === 'file') {
      return { files: [{ path: base, relative: this.basenameRemote(base), size: rootStat.size, mtime: rootStat.mtime }], truncated: false }
    }
    if (rootStat.type !== 'directory') throw new RemoteError(`"${base}" 不是目录。`, 'FS_NOT_DIRECTORY')
    const files = []
    const stack = [base]
    let truncated = false
    while (stack.length > 0) {
      if (signal?.aborted) throw new RemoteError('搜索已取消。', 'ABORTED')
      const directory = stack.pop()
      let entries
      try {
        entries = await this.readdir(directory)
      } catch {
        continue
      }
      for (const entry of entries) {
        if (entry.type === 'directory') {
          if (!SKIP_DIRS.has(entry.name)) stack.push(entry.path)
        } else if (entry.type === 'file') {
          if (files.length >= maxFiles) {
            truncated = true
            break
          }
          const fromBase = this.platform === 'windows'
            ? relativeOfWindows(base, entry.path)
            : relativeOfPosix(base, entry.path)
          files.push({ path: entry.path, relative: fromBase, size: entry.size, mtime: entry.mtime })
        }
      }
      if (truncated) break
    }
    return { files, truncated }
  }

  /** Recursive file glob performed entirely over SFTP. */
  async globFiles({ path, pattern, hidden = false, maxResults = 200, signal } = {}) {
    void hidden
    const base = this.resolvePath(path ?? '.')
    const matcher = globMatcher(pattern)
    const { files, truncated } = await this.collectFiles(base, { signal, maxFiles: MAX_SEARCH_FILES })
    const matched = []
    for (const entry of files) {
      if (matcher(entry.relative)) matched.push(entry)
    }
    matched.sort((a, b) => (b.mtime ?? 0) - (a.mtime ?? 0))
    return matched.slice(0, Math.max(1, Number(maxResults) || 200))
  }

  /** Recursive content search performed locally over SFTP reads. */
  async grep({
    pattern, path, include, caseInsensitive = false, fixed = false,
    maxMatches = 250, signal,
  } = {}) {
    const base = this.resolvePath(path ?? '.')
    let matcher
    try {
      let source = fixed ? escapeRegExp(String(pattern)) : String(pattern)
      let flags = caseInsensitive ? 'i' : ''
      if (!fixed) {
        // Accept ripgrep's common leading inline flags, which JavaScript
        // RegExp spells as constructor flags.
        let inline
        while ((inline = /^\(\?([ims]+)\)/.exec(source)) !== null) {
          for (const flag of inline[1]) if (!flags.includes(flag)) flags += flag
          source = source.slice(inline[0].length)
        }
      }
      try {
        matcher = new RegExp(source, flags)
      } catch {
        matcher = new RegExp(source, flags.includes('u') ? flags : `${flags}u`)
      }
    } catch (error) {
      throw new RemoteError(`无效的搜索正则表达式：${String(error?.message ?? error)}`, 'INVALID_PATTERN')
    }
    const includeMatcher = include ? globMatcher(include) : null
    const { files, truncated } = await this.collectFiles(base, {
      signal,
      maxFiles: Math.max(MAX_SEARCH_FILES, Number(maxMatches) * 4),
    })
    const candidates = files.filter((file) => includeMatcher === null || includeMatcher(file.relative))
    const matches = []
    let limitReached = false
    let next = 0
    const worker = async () => {
      while (!limitReached) {
        const index = next++
        if (index >= candidates.length) return
        if (signal?.aborted) throw new RemoteError('搜索已取消。', 'ABORTED')
        const file = candidates[index]
        if (file.size > MAX_SEARCH_FILE_BYTES) continue
        let buffer
        try {
          buffer = (await this.readFile(file.path, MAX_SEARCH_FILE_BYTES)).buffer
        } catch {
          continue
        }
        if (buffer.subarray(0, Math.min(8192, buffer.length)).includes(0)) continue
        const text = buffer.toString('utf8')
        const lines = text.split(/\r?\n/)
        for (let lineIndex = 0; lineIndex < lines.length; lineIndex += 1) {
          if (matcher.test(lines[lineIndex])) {
            matches.push({ path: file.path, line: lineIndex + 1, text: lines[lineIndex].slice(0, 4000) })
            if (matches.length >= maxMatches) {
              limitReached = true
              break
            }
          }
        }
      }
    }
    await Promise.all(Array.from({ length: Math.min(SEARCH_CONCURRENCY, Math.max(1, candidates.length)) }, () => worker()))
    matches.sort((a, b) => (a.path === b.path ? a.line - b.line : a.path.localeCompare(b.path)))
    return { matches, truncated: truncated || limitReached }
  }

  /** Close SFTP and the SSH transport. */
  async dispose() {
    const alive = this.isAlive()
    this.closed = true
    try {
      if (alive && this.sftp !== null) {
        await new Promise((resolve) => this.sftp.end?.(() => resolve()) ?? resolve())
      }
    } catch { /* ignore */ }
    this.sftp = null
    try { this.client?.end() } catch { /* ignore */ }
    this.client = null
  }
}

/** Convert an ssh2/SFTP error into a stable RemoteError when useful. */
function toRemoteError(error, prefix) {
  const message = String(error?.message ?? error)
  const code = /no such file/i.test(message) ? 'ENOENT'
    : /permission denied/i.test(message) ? 'EACCES'
      : /is a directory/i.test(message) ? 'IS_DIRECTORY'
        : 'REMOTE_IO'
  return new RemoteError(`${prefix}：${message}`, code)
}

/** Friendly connection failure text for common SSH errors. */
function friendlyConnectError(error) {
  const message = String(error?.message ?? error)
  if (/authentication/i.test(message)) return `认证失败：${message}`
  if (/timed out|timeout/i.test(message)) return `连接超时：${message}`
  if (/ENOTFOUND|getaddrinfo/i.test(message)) return `无法解析主机名：${message}`
  if (/ECONNREFUSED/i.test(message)) return `连接被拒绝：${message}`
  return message
}

/** Relative POSIX spelling of one remote POSIX path under a base, or its basename. */
function relativeOfPosix(base, full) {
  const root = normalizePosix(base)
  const value = normalizePosix(full)
  if (value === root) return posix.basename(value)
  return value.startsWith(`${root.replace(/\/+$/, '')}/`) ? value.slice(root.replace(/\/+$/, '').length + 1) : posix.basename(value)
}

/** Relative POSIX spelling of one Windows remote path under a base, or its basename. */
function relativeOfWindows(base, full) {
  const root = normalizeWin(base).replace(/\\+$/, '').toLowerCase()
  const value = normalizeWin(full)
  if (value.toLowerCase() === root) return win32.basename(value)
  if (value.toLowerCase().startsWith(`${root}\\`)) return value.slice(root.length + 1).replace(/\\/g, '/')
  return win32.basename(value)
}

/** Expand environment variables and `~` in a local private-key path. */
function expandLocalPath(path) {
  let value = String(path ?? '').trim().replace(/^"|"$/g, '')
  value = value.replace(/%([^%]+)%/g, (_match, name) => process.env[name] ?? _match)
  value = value.replace(/\$(\w+)|\$\{([^}]+)\}/g, (_match, name, braced) => process.env[name ?? braced] ?? _match)
  if (value === '~') return process.env.USERPROFILE || process.env.HOME || value
  if (value.startsWith('~/') || value.startsWith('~\\')) {
    const home = process.env.USERPROFILE || process.env.HOME || ''
    return `${home}\\${value.slice(2).replace(/\//g, '\\')}`
  }
  return value
}

/** Relative POSIX spelling of a local absolute path under a local root, or null. */
export function localRelativeTo(localPath, localRoot) {
  if (localRoot === null || localRoot === undefined || localRoot === '') return null
  try {
    const relative = localRelative(resolveLocal(String(localRoot)), resolveLocal(String(localPath)))
    if (relative === '') return ''
    if (relative === '..' || relative.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) || isLocalAbsolute(relative)) return null
    return relative.split(/[\\/]+/).filter(Boolean).join('/')
  } catch {
    return null
  }
}

function escapeRegExp(value) {
  return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

/**
 * Translate a glob (supporting `**`, `*`, `?`, `{a,b}` and `[abc]`) into a
 * regular expression matched against workspace-relative POSIX paths.
 */
export function globToRegExp(pattern) {
  const source = String(pattern ?? '*').replace(/\\/g, '/').replace(/^\.\//, '')
  let result = ''
  let index = 0
  const translate = (part) => {
    let out = ''
    for (let i = 0; i < part.length; i += 1) {
      const char = part[i]
      if (char === '*') {
        if (part[i + 1] === '*') {
          i += 1
          if (part[i + 1] === '/') {
            out += '(?:.*/)?'
            i += 1
          } else out += '.*'
        } else out += '[^/]*'
      } else if (char === '?') out += '[^/]'
      else if (char === '{') {
        const close = part.indexOf('}', i)
        if (close === -1) out += '\\{'
        else {
          const alternatives = splitBrace(part.slice(i + 1, close)).map(translate)
          out += `(?:${alternatives.join('|')})`
          i = close
        }
      } else if (char === '[') {
        const close = part.indexOf(']', i + 1)
        if (close === -1) out += '\\['
        else {
          let body = part.slice(i + 1, close)
          if (body.startsWith('!')) body = `^${body.slice(1)}`
          out += `[${body.replace(/\\/g, '\\\\')}]`
          i = close
        }
      } else out += char.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    }
    return out
  }
  result = translate(source)
  return new RegExp(`^${result}$`)
}

function splitBrace(body) {
  const parts = []
  let depth = 0
  let start = 0
  for (let index = 0; index < body.length; index += 1) {
    if (body[index] === '{') depth += 1
    else if (body[index] === '}') depth -= 1
    else if (body[index] === ',' && depth === 0) {
      parts.push(body.slice(start, index))
      start = index + 1
    }
  }
  parts.push(body.slice(start))
  return parts
}

/** Build a predicate for a DSH-style glob (slashless patterns match basenames). */
export function globMatcher(pattern) {
  const source = String(pattern ?? '*').replace(/\\/g, '/').replace(/^\.\//, '')
  if (!source.includes('/')) {
    const regex = globToRegExp(source)
    return (relativePath) => regex.test(String(relativePath).split('/').at(-1) ?? '')
  }
  const regex = globToRegExp(source)
  return (relativePath) => regex.test(String(relativePath))
}
