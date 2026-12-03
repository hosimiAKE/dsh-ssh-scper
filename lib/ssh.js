/**
 * dsh-ssh-scper — SSH transport.
 *
 * One live `RemoteConnection` owns:
 *  - an ssh2 client with strict host-key pinning (TOFU confirmed by the user),
 *  - one cached SFTP session for all file operations,
 *  - an optional remote helper (a single Python 3 file deployed into
 *    `<workspace>/.dsh-ssh/`, git-excluded on first connection) used for fast
 *    recursive search, with a shell fallback when the helper is unavailable.
 *
 * All file mutations go through atomic temp-file + rename publication, and
 * every path a model-facing tool passes is normalized into the remote
 * workspace namespace (local workspace spelling maps onto the remote root).
 */

import { createHash, randomBytes } from 'node:crypto'
import { readFile as readLocalFile } from 'node:fs/promises'
import { posix } from 'node:path'
import { fileURLToPath } from 'node:url'

const HELPER_REMOTE_DIR = '.dsh-ssh'
const HELPER_REMOTE_NAME = 'agent.py'
const HELPER_VERSION = 3
const READ_CHUNK = 64 * 1024
const MAX_READ_BYTES = 8 * 1024 * 1024
const DEFAULT_EXEC_BYTES = 2 * 1024 * 1024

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

/** The plugin's bundled remote helper source, read once. */
let helperSourcePromise
function loadHelperSource() {
  helperSourcePromise ??= readLocalFile(fileURLToPath(new URL('./remote-helper.py', import.meta.url)), 'utf8')
  return helperSourcePromise
}

/** Normalize a remote POSIX path without touching the filesystem. */
function normalizeRemotePath(path) {
  const normalized = posix.normalize(path)
  if (normalized.length > 1 && normalized.endsWith('/')) return normalized.slice(0, -1)
  return normalized
}

/** Quote one argument for a POSIX shell. */
export function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`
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
   * @param {{connectTimeoutMs?:number, requestTimeoutMs?:number, signal?:AbortSignal}} [options]
   */
  constructor(profile, options = {}) {
    this.profile = profile
    this.options = options
    this.client = null
    this.sftp = null
    this.helper = null
    this.helperInfo = null
    this.remoteRoot = null
    this.helperUnavailable = false
    this.connectedAt = 0
    this.closed = false
    this.pending = new Map()
    this.nextRequestId = 1
    this.helperBuffer = ''
    this.localWorkspaceRoot = options.localWorkspaceRoot ? normalizeLocal(options.localWorkspaceRoot) : null
    this.helperWriteQueue = Promise.resolve()
  }

  /**
   * Whether the SSH transport is still usable.
   *
   * ssh2 exposes no public liveness predicate, so the transport socket is the
   * truth: after a close, the client object survives while `_sock` is missing,
   * destroyed or no longer writable, and every exec/sftp call throws the bare
   * "Not connected". A cached connection may only be reused while this is true.
   * @returns {boolean}
   */
  isAlive() {
    if (this.client === null || this.closed) return false
    const socket = this.client._sock
    if (socket === undefined || socket === null) return false
    return socket.destroyed !== true && socket.writable === true
  }

  /** Open the SSH connection and verify the host key against the pin. */
  async connect(options = {}) {
    if (this.client !== null) {
      if (this.isAlive()) return this
      // A transport that died after the handshake (idle NAT/sshd timeout, the
      // machine sleeping, a server restart) leaves the ssh2 client non-null
      // while every later exec/sftp call throws a bare "Not connected". Drop
      // the corpse and handshake again instead of treating it as connected.
      await this.dispose().catch(() => {})
    }
    this.closed = false
    this.helperUnavailable = false
    this.lastHelperError = null
    this.helperBuffer = ''
    this.connectedAt = 0
    this.fingerprint = null
    const prepareHelper = options.prepareHelper !== false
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
        // Servers that only offer keyboard-interactive can still accept the saved password.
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
    await this.resolveRoot()
    if (!this.profile.readOnly && prepareHelper) await this.ensureHelper()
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

  /** Resolve the configured remote root to an absolute path. */
  async resolveRoot() {
    const configured = String(this.profile.remoteRoot || '.').trim()
    const home = normalizeRemotePath(await this.realpath('.'))
    this.remoteHome = home
    let root
    if (configured === '' || configured === '.' || configured === './') root = home
    else if (configured === '~') root = home
    else if (configured.startsWith('~/')) root = normalizeRemotePath(posix.join(home, configured.slice(2)))
    else if (configured.startsWith('/')) root = normalizeRemotePath(configured)
    else root = normalizeRemotePath(posix.join(home, configured))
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

  /** SFTP realpath for one remote path. */
  realpath(path) {
    const sftp = this.requireSftp()
    return new Promise((resolve, reject) => {
      sftp.realpath(path, (error, resolved) => {
        if (error) reject(toRemoteError(error, `无法解析远端路径 ${path}`))
        else resolve(String(resolved))
      })
    })
  }

  /** SFTP stat with a normalized result. */
  sftpStat(path, lstat = false) {
    const sftp = this.requireSftp()
    return new Promise((resolve, reject) => {
      const callback = (error, stats) => {
        if (error) reject(toRemoteError(error, `无法读取远端路径信息 ${path}`))
        else resolve({
          type: (stats.mode & 0o170000) === 0o040000 ? 'directory' : ((stats.mode & 0o170000) === 0o100000 ? 'file' : 'other'),
          size: Number(stats.size),
          mtime: Number(stats.mtime) * 1000,
          mode: stats.mode & 0o777,
        })
      }
      if (lstat) sftp.lstat(path, callback)
      else sftp.stat(path, callback)
    })
  }

  /** Null instead of throwing for a missing path. */
  async statOrNull(path) {
    try {
      return await this.sftpStat(path)
    } catch (error) {
      if (error.code === 'ENOENT' || error.code === 'REMOTE_ENOENT') return null
      return null
    }
  }

  /** List one remote directory. */
  readdir(path) {
    const sftp = this.requireSftp()
    return new Promise((resolve, reject) => {
      sftp.readdir(path, (error, entries) => {
        if (error) {
          reject(toRemoteError(error, `无法列目录 ${path}`))
          return
        }
        resolve(entries.map((entry) => ({
          name: String(entry.filename),
          path: normalizeRemotePath(posix.join(path, String(entry.filename))),
          type: (entry.attrs.mode & 0o170000) === 0o040000 ? 'directory' : ((entry.attrs.mode & 0o170000) === 0o100000 ? 'file' : 'other'),
          size: Number(entry.attrs.size),
          mtime: Number(entry.attrs.mtime) * 1000,
        })))
      })
    })
  }

  /** Read a remote file with a hard byte cap. */
  async readFile(path, maxBytes = MAX_READ_BYTES) {
    const stat = await this.sftpStat(path)
    if (stat.type === 'directory') throw new RemoteError(`"${path}" 是目录，不是文件。`, 'IS_DIRECTORY')
    if (stat.size > maxBytes) {
      throw new RemoteError(`文件过大（${stat.size} 字节），超过读取上限 ${maxBytes} 字节。`, 'TOO_LARGE')
    }
    if (stat.size === 0) return { buffer: Buffer.alloc(0), stat }
    const sftp = this.requireSftp()
    return new Promise((resolve, reject) => {
      const chunks = []
      let total = 0
      const stream = sftp.createReadStream(path, { start: 0, end: stat.size - 1 })
      stream.on('data', (chunk) => {
        total += chunk.length
        if (total > maxBytes) {
          stream.destroy()
          reject(new RemoteError(`文件超过读取上限 ${maxBytes} 字节。`, 'TOO_LARGE'))
          return
        }
        chunks.push(chunk)
      })
      stream.on('error', (error) => reject(toRemoteError(error, `无法读取远端文件 ${path}`)))
      stream.on('end', () => resolve({ buffer: Buffer.concat(chunks), stat }))
    })
  }

  /**
   * Read at most `maxBytes` of a remote file, reporting whether the rest was
   * dropped. The preview uses it so a large source file still shows its head
   * instead of failing outright; model-facing tools keep `readFile`'s
   * all-or-nothing cap.
   * @param {string} path - remote file path.
   * @param {number} [maxBytes] - byte cap on the returned prefix.
   * @returns {Promise<{buffer:Buffer, stat:object, truncated:boolean}>}
   */
  async readFilePrefix(path, maxBytes = MAX_READ_BYTES) {
    const stat = await this.sftpStat(path)
    if (stat.type === 'directory') throw new RemoteError(`"${path}" 是目录，不是文件。`, 'IS_DIRECTORY')
    if (stat.size === 0) return { buffer: Buffer.alloc(0), stat, truncated: false }
    const limit = Math.min(stat.size, maxBytes)
    const sftp = this.requireSftp()
    return new Promise((resolve, reject) => {
      const chunks = []
      let total = 0
      const stream = sftp.createReadStream(path, { start: 0, end: limit - 1 })
      stream.on('data', (chunk) => {
        total += chunk.length
        if (total > maxBytes) {
          stream.destroy()
          reject(new RemoteError(`文件超过读取上限 ${maxBytes} 字节。`, 'TOO_LARGE'))
          return
        }
        chunks.push(chunk)
      })
      stream.on('error', (error) => reject(toRemoteError(error, `无法读取远端文件 ${path}`)))
      stream.on('end', () => resolve({ buffer: Buffer.concat(chunks), stat, truncated: stat.size > maxBytes }))
    })
  }

  /** Atomically publish text to a remote file (temp file + rename). */
  async writeFile(path, content, mode) {
    const sftp = this.requireSftp()
    const directory = posix.dirname(path)
    await this.mkdirp(directory)
    const temporary = posix.join(directory, `.${posix.basename(path)}.dsh-${randomBytes(4).toString('hex')}.tmp`)
    await new Promise((resolve, reject) => {
      sftp.writeFile(temporary, content, (error) => (error ? reject(toRemoteError(error, `无法写入远端文件 ${path}`)) : resolve()))
    })
    if (mode !== undefined && mode !== null) await new Promise((resolve) => sftp.chmod(temporary, mode, () => resolve()))
    await new Promise((resolve, reject) => {
      sftp.rename(temporary, path, (error) => {
        if (error) {
          sftp.unlink(temporary, () => reject(toRemoteError(error, `无法发布远端文件 ${path}`)))
          return
        }
        resolve()
      })
    })
  }

  /** Recursively create a remote directory. */
  async mkdirp(path) {
    const sftp = this.requireSftp()
    const absolute = normalizeRemotePath(path)
    const parts = absolute.split('/').filter(Boolean)
    let current
    if (absolute.startsWith('/')) current = ''
    else if (/^[A-Za-z]:$/.test(parts[0] ?? '')) current = parts.shift()
    else return
    for (const segment of parts) {
      current = current === '' ? `/${segment}` : `${current}/${segment}`
      await new Promise((resolve, reject) => {
        sftp.mkdir(current, (error) => {
          if (error && !/exist|failure/i.test(String(error.message))) {
            reject(toRemoteError(error, `无法创建远端目录 ${current}`))
            return
          }
          resolve()
        })
      })
    }
  }

  /** Remove one remote file. */
  unlink(path) {
    const sftp = this.requireSftp()
    return new Promise((resolve, reject) => {
      sftp.unlink(path, (error) => (error ? reject(toRemoteError(error, `无法删除远端文件 ${path}`)) : resolve()))
    })
  }

  /** Download one remote file to a local path. */
  async download(remotePath, localPath) {
    const { buffer } = await this.readFile(remotePath, MAX_READ_BYTES)
    const { writeFile } = await import('node:fs/promises')
    await writeFile(localPath, buffer)
    return { bytes: buffer.length }
  }

  /** Upload one local file to a remote path. */
  async upload(localPath, remotePath) {
    const { readFile: read } = await import('node:fs/promises')
    const buffer = await read(localPath)
    await this.writeFile(remotePath, buffer, undefined)
    return { bytes: buffer.length }
  }

  /** Map a model-supplied path onto the remote workspace namespace. */
  resolvePath(input, options = {}) {
    const raw = String(input ?? '').trim()
    const root = this.remoteRoot
    const localRoot = options.localRoot ?? this.localWorkspaceRoot
    let candidate
    if (raw === '') candidate = root
    else if (isUnderRemote(raw, root)) candidate = normalizeRemotePath(raw)
    else if (raw === '~' || raw.startsWith('~/')) {
      candidate = raw === '~' ? this.remoteHome ?? root : normalizeRemotePath(posix.join(this.remoteHome ?? root, raw.slice(2)))
    } else if (raw.startsWith('/')) candidate = normalizeRemotePath(raw)
    else if (/^[A-Za-z]:[\\/]/.test(raw) || raw.startsWith('\\\\')) {
      const relative = localRelativeTo(raw, localRoot)
      if (relative === null) throw new RemoteError(`本地路径不在已映射的工作区内：${raw}`, 'PATH_OUTSIDE_WORKSPACE')
      candidate = normalizeRemotePath(posix.join(root, relative))
    } else candidate = normalizeRemotePath(posix.join(root, raw))
    if (!this.contains(candidate) && options.allowOutside !== true) {
      throw new RemoteError(`路径不在远端工作区 ${root} 内：${candidate}`, 'PATH_OUTSIDE_WORKSPACE')
    }
    return candidate
  }

  /** Whether a normalized remote path is the workspace root or below it. */
  contains(path) {
    const root = this.remoteRoot
    if (root === null) return false
    return path === root || path.startsWith(root.endsWith('/') ? root : `${root}/`)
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
    if (this.remoteHome !== undefined) return this.remoteHome
    this.remoteHome = normalizeRemotePath(await this.realpath('.'))
    return this.remoteHome
  }

  /** Run one command with collected output, a timeout and cooperative cancellation. */
  async exec(command, options = {}) {
    const client = this.requireClient()
    const timeoutMs = Math.min(Math.max(Number(options.timeoutMs) || 120_000, 1_000), 30 * 60_000)
    const maxBytes = Math.min(Math.max(Number(options.maxBytes) || DEFAULT_EXEC_BYTES, 1_024), 16 * 1024 * 1024)
    const cwd = options.cwd ? this.resolvePath(options.cwd, { allowOutside: true }) : this.remoteRoot
    const script = cwd === null
      ? command
      : `cd -- ${shellQuote(cwd)} && if command -v bash >/dev/null 2>&1; then exec bash -c ${shellQuote(command)}; else exec sh -c ${shellQuote(command)}; fi`
    const env = {
      NO_COLOR: '1',
      TERM: 'dumb',
      PAGER: 'cat',
      GIT_PAGER: 'cat',
      ...(options.env ?? {}),
    }
    const stream = await new Promise((resolve, reject) => {
      client.exec(script, { env }, (error, channel) => (error ? reject(toRemoteError(error, '执行远端命令失败')) : resolve(channel)))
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
        // Keep the tail when a stream exceeds the cap, matching shell tool semantics.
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
   * Ensure the remote helper exists and matches the bundled source, then start
   * one RPC process. Failure degrades to shell fallbacks; it never fails the
   * connection.
   */
  async ensureHelper() {
    if (this.helperUnavailable) return
    try {
      const source = await loadHelperSource()
      const digest = createHash('sha256').update(source, 'utf8').digest('hex')
      const root = this.remoteRoot
      const helperDir = posix.join(root, HELPER_REMOTE_DIR)
      const helperPath = posix.join(helperDir, HELPER_REMOTE_NAME)
      const existing = await this.statOrNull(helperPath)
      let needsWrite = existing === null || existing.type !== 'file' || existing.size !== Buffer.byteLength(source)
      if (!needsWrite) {
        const remote = await this.readFile(helperPath, 4 * 1024 * 1024)
        needsWrite = createHash('sha256').update(remote.buffer).digest('hex') !== digest
      }
      if (needsWrite) {
        await this.writeFile(helperPath, Buffer.from(source, 'utf8'))
      }
      await this.ensureGitExclude(root, helperDir)
      await this.startHelper(helperPath)
    } catch (error) {
      this.helperUnavailable = true
      this.lastHelperError = String(error?.message ?? error)
    }
  }

  /** Append the helper directory to `.git/info/exclude` when the workspace is a git checkout. */
  async ensureGitExclude(root, helperDir) {
    const gitDir = posix.join(root, '.git')
    const stat = await this.statOrNull(gitDir).catch(() => null)
    if (stat === null || stat.type !== 'directory') return
    const excludePath = posix.join(gitDir, 'info', 'exclude')
    const marker = `${HELPER_REMOTE_DIR}/`
    let current = ''
    const excludeStat = await this.statOrNull(excludePath)
    if (excludeStat !== null) {
      const { buffer } = await this.readFile(excludePath, 256 * 1024)
      current = buffer.toString('utf8')
    }
    if (current.split(/\r?\n/).some((line) => line.trim() === marker || line.trim() === HELPER_REMOTE_DIR)) return
    const next = `${current}${current === '' || current.endsWith('\n') ? '' : '\n'}# dsh-ssh-scper remote helper (local only)\n${marker}\n`
    try {
      await this.mkdirp(posix.join(gitDir, 'info'))
      await this.writeFile(excludePath, Buffer.from(next, 'utf8'))
    } catch {
      // Excluding the helper is hygiene, not a prerequisite.
    }
  }

  /** Try known Python interpreters and start the JSON-lines helper. */
  async startHelper(helperPath) {
    const candidates = ['python3', 'python', '/usr/bin/python3', '/usr/local/bin/python3']
    for (const python of candidates) {
      try {
        const command = `${shellQuote(python)} -u ${shellQuote(helperPath)} serve`
        const stream = await this.openHelperStream(command)
        const ready = await this.helperPing(stream)
        if (ready !== null) {
          this.helper = stream
          this.helperInfo = ready
          this.attachHelperParser(stream)
          return
        }
        try { stream.close() } catch { /* ignore */ }
      } catch {
        // Try the next interpreter.
      }
    }
    this.helperUnavailable = true
  }

  /** Open the helper's long-lived exec channel. */
  openHelperStream(command) {
    const client = this.requireClient()
    const cwd = this.remoteRoot
    const script = `cd -- ${shellQuote(cwd)} && ${command}`
    return new Promise((resolve, reject) => {
      client.exec(script, (error, stream) => {
        if (error) reject(toRemoteError(error, '无法启动远端助手'))
        else resolve(stream)
      })
    })
  }

  /** One-shot ping against a freshly opened helper channel. */
  helperPing(stream) {
    return new Promise((resolve) => {
      let buffer = ''
      const timer = setTimeout(() => {
        cleanup()
        resolve(null)
      }, 8000)
      const cleanup = () => {
        clearTimeout(timer)
        stream.removeListener('data', onData)
        stream.removeListener('error', onError)
      }
      const onError = () => {
        cleanup()
        resolve(null)
      }
      const onData = (chunk) => {
        buffer += chunk.toString('utf8')
        let index
        while ((index = buffer.indexOf('\n')) !== -1) {
          const line = buffer.slice(0, index).trim()
          buffer = buffer.slice(index + 1)
          if (line === '') continue
          try {
            const message = JSON.parse(line)
            if (message && message.ok === true && message.pong === true) {
              cleanup()
              resolve(message)
              return
            }
          } catch {
            // Keep waiting for a valid line; interpreter noise is ignored.
          }
        }
      }
      stream.on('data', onData)
      stream.on('error', onError)
      stream.write(`${JSON.stringify({ op: 'ping', id: 0 })}\n`)
    })
  }

  /** Route helper replies to waiting requests. */
  attachHelperParser(stream) {
    stream.on('data', (chunk) => {
      this.helperBuffer += chunk.toString('utf8')
      let index
      while ((index = this.helperBuffer.indexOf('\n')) !== -1) {
        const line = this.helperBuffer.slice(0, index).trim()
        this.helperBuffer = this.helperBuffer.slice(index + 1)
        if (line === '') continue
        let message
        try {
          message = JSON.parse(line)
        } catch {
          continue
        }
        const requestId = message?.id
        const entry = this.pending.get(requestId)
        if (entry === undefined) continue
        this.pending.delete(requestId)
        if (message.ok === true) entry.resolve(message)
        else entry.reject(new RemoteError(String(message?.error?.message ?? '远端助手请求失败'), `HELPER_${String(message?.error?.code ?? 'FAILED')}`))
      }
    })
    stream.on('error', () => this.rejectPending())
    stream.on('close', () => {
      this.helper = null
      this.rejectPending()
    })
  }

  /** Reject every in-flight helper request after transport loss. */
  rejectPending() {
    for (const [, entry] of this.pending) entry.reject(new RemoteError('远端助手连接已中断。', 'HELPER_CLOSED'))
    this.pending.clear()
  }

  /** Send one helper request and await its reply. */
  helperRequest(op, payload = {}, timeoutMs = 30_000) {
    if (this.helper === null) return Promise.reject(new RemoteError('远端助手不可用。', 'HELPER_UNAVAILABLE'))
    const id = this.nextRequestId++
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id)
        reject(new RemoteError(`远端助手请求超时：${op}`, 'HELPER_TIMEOUT'))
      }, timeoutMs)
      this.pending.set(id, {
        resolve: (value) => { clearTimeout(timer); resolve(value) },
        reject: (error) => { clearTimeout(timer); reject(error) },
      })
      this.helper.write(`${JSON.stringify({ id, op, ...payload })}\n`)
    })
  }

  /** Fast recursive file listing (helper, or shell fallback). */
  async globFiles({ path, pattern, hidden = false, maxResults = 200 }) {
    const base = this.resolvePath(path ?? '.')
    if (this.helper !== null) {
      const reply = await this.helperRequest('glob', { path: base, pattern, hidden, maxResults })
      return reply.files ?? []
    }
    return this.shellGlob(base, pattern, hidden, maxResults)
  }

  /** Shell fallback for glob: `find` + host-side matching. */
  async shellGlob(base, pattern, hidden, maxResults) {
    const args = [base]
    const result = await this.exec(
      `find ${shellQuote(base)} -type f ${hidden ? '' : '-not -path \'*/.*\' '}-printf '%T@\\t%s\\t%p\\n' 2>/dev/null | head -n 5000`,
      { timeoutMs: 60_000, maxBytes: 4 * 1024 * 1024, cwd: this.remoteRoot },
    )
    const matcher = globToRegExp(pattern)
    const entries = []
    for (const line of result.stdout.split('\n')) {
      const [mtime, size, ...rest] = line.split('\t')
      if (rest.length === 0) continue
      const full = rest.join('\t')
      const relative = full.startsWith(`${base}/`) ? full.slice(base.length + 1) : full
      if (!matcher.test(relative)) continue
      entries.push({ path: full, relative, mtime: Number(mtime) * 1000, size: Number(size) })
    }
    entries.sort((a, b) => b.mtime - a.mtime)
    return entries.slice(0, maxResults)
  }

  /** Recursive content search (helper, or `grep -r` fallback). */
  async grep({ pattern, path, include, caseInsensitive = false, fixed = false, outputMode = 'content', maxMatches = 200, maxFiles = 200, contextLines = 0 }) {
    const base = this.resolvePath(path ?? '.')
    if (this.helper !== null) {
      const reply = await this.helperRequest('grep', {
        path: base,
        pattern,
        include: include ?? null,
        caseInsensitive,
        fixed,
        outputMode,
        maxMatches,
        maxFiles,
        contextLines,
      }, 120_000)
      return reply
    }
    return this.shellGrep({ base, pattern, include, caseInsensitive, fixed })
  }

  /** Shell fallback for grep when no helper is available. */
  async shellGrep({ base, pattern, include, caseInsensitive, fixed }) {
    const flags = ['-r', '-n', '-I']
    if (caseInsensitive) flags.push('-i')
    if (fixed) flags.push('-F')
    const includeArg = include ? `--include=${shellQuote(include)} ` : ''
    const result = await this.exec(
      `grep ${flags.join(' ')} ${includeArg}-e ${shellQuote(pattern)} -- ${shellQuote(base)} 2>/dev/null | head -n 500`,
      { timeoutMs: 60_000, maxBytes: 8 * 1024 * 1024, cwd: this.remoteRoot },
    )
    const matches = []
    for (const line of result.stdout.split('\n')) {
      if (line === '') continue
      const first = line.indexOf(':')
      const second = line.indexOf(':', first + 1)
      if (first === -1 || second === -1) continue
      matches.push({ path: line.slice(0, first), line: Number(line.slice(first + 1, second)), text: line.slice(second + 1) })
      if (matches.length >= 200) break
    }
    return { matches, truncated: matches.length >= 200 }
  }

  /** Close helper, SFTP and the SSH transport. */
  async dispose() {
    // Ending the SFTP subsystem needs a live transport; on a dead socket the
    // callback may never fire, which would hang a reconnect.
    const alive = this.isAlive()
    this.closed = true
    try { this.helper?.close() } catch { /* ignore */ }
    this.helper = null
    this.rejectPending()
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

/** Whether a raw path names the remote root or a path below it. */
function isUnderRemote(raw, root) {
  if (root === null || root === undefined || root === '') return false
  const candidate = String(raw).replace(/\\/g, '/').toLowerCase()
  const normalizedRoot = String(root).replace(/\\/g, '/').replace(/\/+$/, '').toLowerCase()
  return candidate === normalizedRoot || candidate.startsWith(`${normalizedRoot}/`)
}

/** Normalize a Windows/POSIX local path for prefix comparison. */
function normalizeLocal(path) {
  const value = String(path).replace(/\//g, '\\')
  return value.length > 3 && value.endsWith('\\') ? value.slice(0, -1) : value
}

/** Relative POSIX spelling of a local absolute path under a local root, or null. */
function localRelativeTo(localPath, localRoot) {
  if (localRoot === null || localRoot === undefined || localRoot === '') return null
  const normalized = normalizeLocal(localPath)
  const root = normalizeLocal(localRoot)
  if (normalized === root) return ''
  const prefix = root.endsWith('\\') ? root : `${root}\\`
  if (!normalized.toLowerCase().startsWith(prefix.toLowerCase())) return null
  return normalized.slice(prefix.length).split(/[\\/]+/).filter(Boolean).join('/')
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

/** Translate a glob pattern into a RegExp matched against workspace-relative POSIX paths. */
export function globToRegExp(pattern) {
  const source = String(pattern ?? '*')
  let result = ''
  let index = 0
  while (index < source.length) {
    const char = source[index]
    if (char === '*') {
      if (source[index + 1] === '*') {
        index += 2
        if (source[index] === '/') {
          result += '(?:.*/)?'
          index += 1
        } else {
          result += '.*'
        }
        continue
      }
      result += '[^/]*'
    } else if (char === '?') result += '[^/]'
    else if (char === '{') {
      const close = source.indexOf('}', index)
      if (close !== -1) {
        const alternatives = source.slice(index + 1, close).split(',').map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
        result += `(?:${alternatives.join('|')})`
        index = close
      } else result += '\\{'
    } else result += char.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    index += 1
  }
  return new RegExp(`^${result}$`)
}
