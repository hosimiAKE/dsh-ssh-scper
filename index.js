/**
 * dsh-ssh-scper — Host half.
 *
 * Owns the encrypted connection vault, the live SSH channel, the model-facing
 * tool set that shadows the local `read`/`write`/`edit`/`grep`/`glob`/`bash`
 * tools for new sessions, and the Web routes that back the Settings page.
 *
 * Design contract:
 *  - Nothing is installed into or executed on the local machine for a remote
 *    workspace; the SSH channel is the only transport.
 *  - Host keys are pinned only after the user confirms the SHA256 fingerprint;
 *    an unknown or changed key never receives credentials.
 *  - Credentials live in a DPAPI-protected vault (Windows) and are never sent to
 *    the Web client or the model.
 *  - Remote mode applies to sessions created after it is enabled, so a running
 *    session is never silently re-pointed at another machine.
 */

import { spawn } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { mkdir, readFile, readdir, realpath, stat } from 'node:fs/promises'
import { homedir } from 'node:os'
import { dirname, join, parse, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { classifyPreview, imageMimeOf, previewCapFor, PREVIEW_IMAGE_BYTES } from './lib/preview.js'
import { createRemoteTools } from './lib/tools.js'
import { createRemoteTerminalStack, installRemoteTerminalServices } from './lib/terminal.js'
import { RemoteConnection, RemoteError } from './lib/ssh.js'
import { Vault, VaultError, readSSHSCPerVault, vaultPath } from './lib/vault.js'

/** Cordis plugin name used by loader diagnostics. */
export const name = 'dsh-ssh-scper'

/** Services required before apply runs. */
export const inject = ['tools', 'systemPrompt', 'workingDirectory']

// The web server's prefix routes forbid a trailing slash; `/api/dsh-ssh-scper`
// matches the bare path and every `/api/dsh-ssh-scper/<action>` segment.
const ROUTE_PREFIX = '/api/dsh-ssh-scper'
const IMPORT_CACHE_TTL_MS = 5 * 60 * 1000
const MAX_IMPORT_CACHE = 8

/** Send one JSON response. */
function sendJson(response, status, body) {
  const text = JSON.stringify(body)
  response.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(text),
    'cache-control': 'no-store',
  })
  response.end(text)
}

/** Read and bound one JSON request body. */
function readJson(request, limit = 2 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let size = 0
    request.on('data', (chunk) => {
      size += chunk.length
      if (size > limit) {
        reject(new VaultError('请求体过大。', 'BODY_TOO_LARGE'))
        request.destroy()
        return
      }
      chunks.push(chunk)
    })
    request.on('end', () => {
      if (chunks.length === 0) {
        resolve({})
        return
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')))
      } catch {
        reject(new VaultError('请求体不是有效的 JSON。', 'BAD_JSON'))
      }
    })
    request.on('error', reject)
  })
}

/** Same-origin, loopback-only trust fence for every plugin route. */
function trustedRequest(request) {
  const address = request.socket?.remoteAddress ?? ''
  const loopback = address === '127.0.0.1' || address === '::1' || address === '::ffff:127.0.0.1'
  if (!loopback) return false
  const fetchSite = request.headers['sec-fetch-site']
  if (typeof fetchSite === 'string' && fetchSite !== 'same-origin' && fetchSite !== 'none') return false
  const origin = request.headers.origin
  if (typeof origin === 'string') {
    try {
      const host = new URL(origin).hostname
      if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1') return false
    } catch {
      return false
    }
  }
  return true
}

/** The remote workspace channel manager. */
class RemoteWorkspace {
  /**
   * @param {object} ctx - Cordis context.
   * @param {Vault} vault - connection vault.
   */
  constructor(ctx, vault) {
    this.ctx = ctx
    this.vault = vault
    /** @type {Map<string, RemoteConnection>} live connections by profile id */
    this.live = new Map()
    /** @type {Map<object, () => void>} agent -> teardown of scoped tools */
    this.agentTools = new Map()
    /** @type {Map<object, object>} agent -> remote Workspace binding (resolved once) */
    this.agentBindings = new Map()
    /** @type {Set<string>} sessions whose agent registered the remote tool set */
    this.remoteSessionIds = new Set()
    /** @type {Map<string, {connection: RemoteConnection|null, promise: Promise<RemoteConnection>|null}>} workspace bindings cache */
    this.bindingConnections = new Map()
    /** @type {Promise<RemoteConnection|null>|null} in-flight reconnection of the global channel */
    this.reconnectPromise = null
    /** @type {Array<{token:string, at:number, profiles:object[]}>} */
    this.imports = []
    this.enabled = false
    this.activeId = null
    this.readOnly = false
    this.autoConnect = true
    this.lastError = null
    this.disposed = false
    this.startedAt = Date.now()
    this.dataHome = process.env.DSH_HOME || join(homedir(), '.dsh')
  }

  /** Load persisted state and reconnect when it was enabled. */
  async init() {
    const state = await this.vault.state().catch((error) => {
      this.lastError = String(error?.message ?? error)
      return null
    })
    if (state === null) return
    this.enabled = state.enabled
    this.activeId = state.activeId
    this.readOnly = state.readOnly
    this.autoConnect = state.autoConnect
    if (this.enabled && this.activeId !== null && this.autoConnect) {
      try {
        await this.connect(this.activeId, { persist: false })
      } catch (error) {
        this.lastError = String(error?.message ?? error)
        this.enabled = false
      }
    } else if (this.enabled && this.activeId === null) {
      this.enabled = false
    }
  }

  /** The live connection tools should use, or null. */
  activeConnection() {
    if (!this.enabled || this.activeId === null) return null
    const connection = this.live.get(this.activeId)
    if (connection === undefined || !connection.isAlive()) return null
    return connection
  }

  /**
   * The live connection for the legacy global channel, rebuilt when its
   * transport died. Returns null when the channel is off or cannot reconnect.
   * @returns {Promise<RemoteConnection|null>}
   */
  async ensureActiveConnection() {
    const current = this.activeConnection()
    if (current !== null) return current
    if (this.reconnectPromise !== null) return this.reconnectPromise
    if (!this.enabled || this.activeId === null) return null
    const id = this.activeId
    this.reconnectPromise = (async () => {
      const stale = this.live.get(id)
      if (stale !== undefined) {
        this.live.delete(id)
        await stale.dispose().catch(() => {})
      }
      const profile = await this.vault.get(id).catch(() => null)
      if (profile === null) return null
      const connection = new RemoteConnection(profile, { connectTimeoutMs: 20_000, localWorkspaceRoot: process.cwd() })
      try {
        await connection.connect()
      } catch (error) {
        this.lastError = String(error?.message ?? error)
        return null
      }
      this.live.set(id, connection)
      this.lastError = null
      return connection
    })().finally(() => { this.reconnectPromise = null })
    return this.reconnectPromise
  }

  /** Public state snapshot for the Settings page. */
  async snapshot() {
    const connections = await this.vault.list()
    const live = []
    for (const [id, connection] of this.live) {
      live.push({
        id,
        fingerprint: connection.fingerprint,
        remoteRoot: connection.remoteRoot,
        connectedAt: connection.connectedAt,
        ...describeNativeEnvironment(connection),
      })
    }
    return {
      enabled: this.enabled,
      activeId: this.activeId,
      readOnly: this.readOnly,
      autoConnect: this.autoConnect,
      lastError: this.lastError,
      startedAt: this.startedAt,
      connections,
      live,
    }
  }

  /**
   * Open a connection and (optionally) make it the active channel.
   * @param {string} id - profile id.
   * @param {{persist?:boolean}} [options]
   */
  async connect(id, options = {}) {
    const profile = await this.vault.get(id)
    if (profile === null) throw new VaultError('找不到该连接。', 'UNKNOWN_CONNECTION')
    const existing = this.live.get(id)
    if (existing !== undefined) {
      if (existing.isAlive()) {
        await this.setActive(id, options)
        return this.describeLive(id)
      }
      // A cached channel whose transport died must be rebuilt, not reused.
      this.live.delete(id)
      await existing.dispose().catch(() => {})
    }
    // Switching channels must not leave the previous host connected.
    const previousActiveId = this.activeId
    if (previousActiveId !== null && previousActiveId !== id) {
      const previous = this.live.get(previousActiveId)
      if (previous !== undefined) {
        this.live.delete(previousActiveId)
        await previous.dispose().catch(() => {})
      }
    }
    const connection = new RemoteConnection(profile, {
      connectTimeoutMs: 20_000,
      localWorkspaceRoot: process.cwd(),
    })
    try {
      await connection.connect()
    } catch (error) {
      throw error instanceof RemoteError ? error : new RemoteError(String(error?.message ?? error), 'CONNECT_FAILED')
    }
    this.live.set(id, connection)
    this.lastError = null
    await this.vault.touch(id).catch(() => {})
    await this.setActive(id, options)
    return this.describeLive(id)
  }

  /** Make one connected profile the active remote workspace. */
  async setActive(id, options = {}) {
    this.activeId = id
    this.enabled = true
    if (options.persist !== false) {
      await this.vault.updateState({ activeId: id, enabled: true })
    }
    await this.activate()
  }

  /** Describe one live connection for the UI. */
  describeLive(id) {
    const connection = this.live.get(id)
    if (connection === undefined) return { ok: false, code: 'NOT_CONNECTED' }
    return {
      ok: true,
      id,
      fingerprint: connection.fingerprint,
      remoteRoot: connection.remoteRoot,
      ...describeNativeEnvironment(connection),
    }
  }

  /** Close one connection and clear the active channel when it pointed there. */
  async disconnect(id) {
    const connection = this.live.get(id)
    if (connection !== undefined) {
      this.live.delete(id)
      await connection.dispose().catch(() => {})
    }
    if (this.activeId === id) {
      this.enabled = false
      this.activeId = null
      await this.deactivate()
      await this.vault.updateState({ activeId: null, enabled: false })
    }
    return { ok: true }
  }

  /** Stop the active channel without deleting the saved profile. */
  async disable() {
    this.enabled = false
    const id = this.activeId
    this.activeId = null
    await this.deactivate()
    await this.vault.updateState({ enabled: false, activeId: null })
    if (id !== null) {
      const connection = this.live.get(id)
      if (connection !== undefined) {
        this.live.delete(id)
        await connection.dispose().catch(() => {})
      }
    }
    return { ok: true }
  }

  /** Apply the read-only flag to the active channel (reconnect required). */
  async setReadOnly(readOnly) {
    const next = Boolean(readOnly)
    if (next === this.readOnly) return { ok: true, readOnly: next }
    this.readOnly = next
    await this.vault.updateState({ readOnly: next })
    const id = this.activeId
    if (this.enabled && id !== null) {
      await this.disconnect(id)
      await this.connect(id)
    }
    return { ok: true, readOnly: next }
  }

  /** Test a connection without enabling the channel. */
  /** Test reachability and host identity without deploying anything. */
  async test(id) {
    const started = Date.now()
    const profile = await this.vault.get(id)
    if (profile === null) throw new VaultError('找不到该连接。', 'UNKNOWN_CONNECTION')
    const connection = new RemoteConnection(profile, { connectTimeoutMs: 20_000, localWorkspaceRoot: process.cwd() })
    try {
      // A test is a read-only probe: it performs no write on the remote host.
      await connection.connect()
      const probe = await connection.exec('echo dsh-scper-ok', { timeoutMs: 15_000 })
      const ok = probe.code === 0 && probe.stdout.includes('dsh-scper-ok')
      const summary = {
        ok,
        latencyMs: Date.now() - started,
        fingerprint: connection.fingerprint,
        remoteRoot: connection.remoteRoot,
        ...describeNativeEnvironment(connection),
        probe: { code: probe.code, stdout: probe.stdout.trim(), stderr: probe.stderr.trim().slice(0, 2000) },
      }
      await connection.dispose().catch(() => {})
      return summary
    } catch (error) {
      await connection.dispose().catch(() => {})
      if (error instanceof RemoteError && (error.code === 'HOST_KEY_UNKNOWN' || error.code === 'HOST_KEY_CHANGED')) {
        return {
          ok: false,
          id,
          code: error.code,
          message: error.message,
          fingerprint: error.fingerprint,
          previousFingerprint: error.previousFingerprint,
        }
      }
      return { ok: false, id, code: error?.code ?? 'TEST_FAILED', message: String(error?.message ?? error) }
    }
  }

  /** Pin a confirmed host key without opening a channel. */
  async pinFingerprint(id, fingerprint) {
    if (typeof fingerprint?.value !== 'string' || fingerprint.value === '') {
      throw new VaultError('缺少主机指纹。', 'INVALID_FINGERPRINT')
    }
    const connection = await this.vault.pinFingerprint(id, fingerprint)
    return { ok: true, connection }
  }

  /** Pin a confirmed host key and connect. */
  async confirmAndConnect(id, fingerprint) {
    await this.pinFingerprint(id, fingerprint)
    return this.connect(id)
  }

  /** Persist the startup-reconnect preference. */
  async setAutoConnect(autoConnect) {
    this.autoConnect = Boolean(autoConnect)
    await this.vault.updateState({ autoConnect: this.autoConnect })
    return { ok: true, autoConnect: this.autoConnect }
  }

  /**
   * Register a remote Workspace: a local placeholder directory (so DSH keeps
   * its normal Workspace/session invariants), the DSH Workspace record, and the
   * binding that tells this plugin which SSH connection and remote root belong
   * to it.
   * @param {{connectionId:string, remoteRoot:string, name?:string, readOnly?:boolean}} input
   */
  async createRemoteWorkspace(input) {
    const connectionId = String(input?.connectionId ?? '')
    const profile = await this.vault.get(connectionId)
    if (profile === null) throw new VaultError('找不到该 SSH 连接。', 'UNKNOWN_CONNECTION')
    if (profile.fingerprint === null) {
      throw new VaultError('请先在「设置 > SSH 远程」中检查连通并确认主机指纹，再创建远程工作区。', 'FINGERPRINT_REQUIRED')
    }
    const registry = this.ctx.get('workspaceRegistry')
    if (registry === undefined) throw new VaultError('当前 DSH 配置没有工作区注册表，无法创建远程工作区。', 'WORKSPACES_UNAVAILABLE')
    const remoteRoot = String(input?.remoteRoot ?? '').trim()
    if (remoteRoot === '') throw new VaultError('请填写远端工作目录。', 'INVALID_REMOTE_ROOT')
    const slug = `remote-${createHash('sha256').update(`${connectionId}\u0000${remoteRoot}`).digest('hex').slice(0, 12)}`
    const placeholder = join(this.dataHome, 'dsh-ssh-scper', 'workspaces', slug)
    await mkdir(placeholder, { recursive: true })
    const title = String(input?.name ?? '').trim() || `${profile.name}: ${remoteRoot}`
    const existing = await this.vault.findWorkspaceMapping(placeholder)
    let workspace = existing !== null && existing.workspaceId !== '' ? registry.get?.(existing.workspaceId) : undefined
    if (workspace === undefined || workspace === null) {
      workspace = await registry.create(placeholder, title)
    } else {
      try {
        await workspace.setTitle(title)
      } catch {
        // A title refresh is cosmetic.
      }
    }
    const mapping = await this.vault.addWorkspaceMapping({
      workspaceId: workspace.id,
      localPath: workspace.path ?? placeholder,
      connectionId,
      remoteRoot,
      title,
      readOnly: input?.readOnly === undefined ? Boolean(profile.readOnly) : Boolean(input.readOnly),
    })
    return {
      ok: true,
      workspaceId: workspace.id,
      path: mapping.localPath,
      title,
      connection: { id: profile.id, name: profile.name, host: profile.host, username: profile.username },
    }
  }

  /** List registered remote Workspaces and their current registry presence. */
  async listRemoteWorkspaces() {
    const registry = this.ctx.get('workspaceRegistry')
    const mappings = await this.vault.listWorkspaceMappings()
    const workspaces = []
    for (const mapping of mappings) {
      const profile = await this.vault.get(mapping.connectionId).catch(() => null)
      workspaces.push({
        ...mapping,
        connectionName: profile?.name ?? '',
        host: profile?.host ?? '',
        username: profile?.username ?? '',
        present: registry?.get?.(mapping.workspaceId) !== undefined,
      })
    }
    return { ok: true, workspaces }
  }

  /** Forget the binding when its DSH Workspace was removed. */
  async removeRemoteWorkspace(workspaceId) {
    return this.vault.removeWorkspaceMapping(String(workspaceId ?? ''))
  }

  /**
   * List one local directory level for the Local half of the new-workspace
   * flow. The shipped browse backend may be absent (the Desktop composition
   * resolves the native chooser, which has no listing verb), so the plugin
   * serves this itself.
   * @param {string} [inputPath] - absolute directory; omitted means the home directory.
   */
  async listLocalDirectory(inputPath) {
    const home = homedir()
    const requested = typeof inputPath === 'string' && inputPath.trim() !== '' ? resolve(inputPath) : home
    const info = await stat(requested).catch(() => null)
    if (info === null || !info.isDirectory()) {
      throw new VaultError(`无法读取目录（不存在或不是文件夹）：${requested}`, 'DIRECTORY_UNREADABLE')
    }
    let dirents = []
    try {
      dirents = await readdir(requested, { withFileTypes: true })
    } catch (error) {
      throw new VaultError(`无法读取目录：${String(error?.message ?? error)}`, 'DIRECTORY_UNREADABLE')
    }
    const directories = []
    for (const dirent of dirents) {
      const childPath = join(requested, dirent.name)
      let isDirectory = dirent.isDirectory()
      if (!isDirectory && dirent.isSymbolicLink()) {
        isDirectory = await stat(childPath).then((child) => child.isDirectory()).catch(() => false)
      }
      if (!isDirectory) continue
      directories.push({ name: dirent.name, path: childPath, label: dirent.name, hidden: dirent.name.startsWith('.') })
    }
    directories.sort((a, b) => a.name.localeCompare(b.name))
    const crumbs = []
    const root = parse(requested).root
    if (root !== '') crumbs.push({ path: root, label: root })
    let cursor = root
    for (const segment of requested.slice(root.length).split(/[\\/]+/).filter(Boolean)) {
      cursor = join(cursor, segment)
      crumbs.push({ path: cursor, label: segment })
    }
    return { path: requested, home, crumbs, entries: directories.slice(0, 1000), truncated: directories.length > 1000 }
  }

  /**
   * Open the host's native file chooser and return one absolute path. The
   * connection form uses it to pick a private-key file in Explorer instead of
   * typing a path by hand. Windows only: other platforms answer
   * PICK_UNSUPPORTED so the Web client keeps its text field usable.
   * @param {{path?:string, title?:string, filter?:string}} input - initial directory, dialog title and Win32 filter string.
   * @returns {Promise<{ok:true, path:string|null, canceled:boolean}>} the chosen path, or null when dismissed.
   */
  async pickLocalFile(input = {}) {
    if (process.platform !== 'win32') {
      throw new VaultError('当前系统不支持系统文件选择器，请手动填写或粘贴路径。', 'PICK_UNSUPPORTED')
    }
    const initial = typeof input?.path === 'string' && input.path.trim() !== '' ? resolve(input.path) : ''
    const title = typeof input?.title === 'string' && input.title.trim() !== ''
      ? input.title.trim().slice(0, 200)
      : '选择私钥文件'
    const filter = typeof input?.filter === 'string' && input.filter.trim() !== ''
      ? input.filter.trim().slice(0, 1000)
      : '私钥文件 (*.pem;*.key;*.ppk;*.pub;id_*)|*.pem;*.key;*.ppk;*.pub;id_*|所有文件 (*.*)|*.*'
    return runWindowsFilePicker({ initial, title, filter })
  }

  /** Connect with credentials and start shadowing tools on every new agent. */
  async activate() {
    if (this.disposed) return
    // Agents that already exist keep their own tools; only new agents switch.
    this.installAgentListener()
    // A plugin reload replaces this fiber, which tears down the tools it had
    // registered on live agents. Restore the remote-workspace ones by binding,
    // without converting local sessions that the legacy channel never covered.
    await this.restoreBoundAgents()
  }

  /**
   * Re-register remote tools for live agents whose Session is bound to a remote
   * Workspace. Used after a plugin reload; a Session outside a binding is left
   * exactly as it was.
   */
  async restoreBoundAgents() {
    const agents = this.ctx.get('agents')
    if (agents === undefined || typeof agents.list !== 'function') return
    for (const agent of agents.list()) {
      if (this.disposed) return
      if (this.agentTools.has(agent)) continue
      let binding = null
      try {
        binding = await this.bindingForAgent(agent)
      } catch {
        binding = null
      }
      if (binding === null) continue
      try {
        await this.registerForAgent(agent)
      } catch (error) {
        this.lastError = `remote workspace restore skipped: ${String(error?.message ?? error)}`
      }
    }
  }

  /** Remove all scoped tool registrations. */
  async deactivate() {
    this.remoteSessionIds.clear()
    for (const [agent, teardown] of [...this.agentTools]) {
      this.agentTools.delete(agent)
      try {
        teardown()
      } catch {
        // A disposed agent's scope may already be gone.
      }
    }
  }

  /** Register the agent/created hook once. Always installed: remote Workspace
   * sessions bind per session, independently of the global channel. */
  installAgentListener() {
    if (this.agentListener !== undefined) return
    this.agentListener = this.ctx.on('agent/created', (payload) => {
      const agent = payload?.agent
      if (agent === undefined) return
      // Serial listeners are awaited before the first step; the registration is
      // bounded (vault lookups only) and never opens an SSH connection itself.
      // A rejected listener previously surfaced as a fatal Host load failure, so
      // every registration error is contained and reported through lastError.
      return this.registerForAgent(agent).catch((error) => {
        this.lastError = `remote workspace registration skipped: ${String(error?.message ?? error)}`
      })
    })
    this.disposeListener = this.ctx.on('agent/disposed', (payload) => {
      const agent = payload?.agent
      if (agent === undefined) return
      const sessionId = agent.session?.id
      if (typeof sessionId === 'string') this.remoteSessionIds.delete(sessionId)
      this.agentTools.delete(agent)
      this.agentBindings.delete(agent)
    })
  }

  /**
   * Find the remote Workspace binding for one agent from its session cwd.
   * @param {object} agent - live Agent handle.
   * @returns {Promise<object|null>} the persisted mapping, or null.
   */
  async bindingForAgent(agent) {
    const cached = this.agentBindings.get(agent)
    if (cached !== undefined) return cached
    const cwd = agent?.session?.header?.cwd
    if (typeof cwd !== 'string' || cwd === '') return null
    let canonical = cwd
    try {
      canonical = await realpath(cwd)
    } catch {
      // A missing placeholder is still matched by its recorded spelling.
    }
    const mapping = (await this.vault.findWorkspaceMapping(canonical))
      ?? (canonical === cwd ? null : await this.vault.findWorkspaceMapping(cwd))
    if (mapping !== null) this.agentBindings.set(agent, mapping)
    return mapping
  }

  /** Lazily connect the SSH channel for one remote Workspace binding. */
  async connectionForBinding(mapping) {
    const key = `${mapping.connectionId}::${mapping.remoteRoot}`
    let entry = this.bindingConnections.get(key)
    if (entry === undefined) {
      entry = { connection: null, promise: null }
      this.bindingConnections.set(key, entry)
    }
    if (entry.connection !== null) {
      if (entry.connection.isAlive()) return entry.connection
      // Reusing a cached channel after its transport died answers every tool
      // call with ssh2's bare "Not connected"; rebuild it instead.
      const dead = entry.connection
      entry.connection = null
      entry.promise = null
      await dead.dispose().catch(() => {})
    }
    if (entry.promise === null) {
      entry.promise = (async () => {
        const profile = await this.vault.get(mapping.connectionId)
        if (profile === null) throw new RemoteError('远程工作区引用的 SSH 连接已不存在。', 'UNKNOWN_CONNECTION')
        const connection = new RemoteConnection({
          ...profile,
          remoteRoot: mapping.remoteRoot,
          readOnly: Boolean(profile.readOnly || mapping.readOnly),
        }, { connectTimeoutMs: 20_000, localWorkspaceRoot: process.cwd() })
        await connection.connect()
        entry.connection = connection
        this.lastError = null
        return connection
      })().catch((error) => {
        this.lastError = String(error?.message ?? error)
        throw error
      }).finally(() => {
        // The cache is keyed on `connection`, not on `promise`: a settled
        // promise must not make a later call reuse a channel that has died.
        entry.promise = null
      })
    }
    return entry.promise
  }

  /** The connection tools should use for one agent (bounds first, then global). */
  async connectionForAgent(agent) {
    const mapping = await this.bindingForAgent(agent)
    if (mapping !== null) return this.connectionForBinding(mapping)
    return this.ensureActiveConnection()
  }

  /**
   * The workspace root a Session header records, live or persisted.
   * @param {string} sessionId - Session identity from the Web client.
   * @returns {Promise<string>} the recorded cwd, or `''` when unknown.
   */
  async sessionCwd(sessionId) {
    if (typeof sessionId !== 'string' || sessionId === '') return ''
    const sessions = this.ctx.get('sessions')
    const live = sessions?.get?.(sessionId)
    if (typeof live?.header?.cwd === 'string' && live.header.cwd !== '') return live.header.cwd
    try {
      const stored = await this.ctx.get('sessionPersistence')?.stat?.(sessionId)
      return typeof stored?.header?.cwd === 'string' ? stored.header.cwd : ''
    } catch {
      return ''
    }
  }

  /**
   * Find the persisted binding for one local workspace path, following a
   * symlinked placeholder back to the spelling the binding was saved with.
   * @param {string} localPath - the Session's local workspace directory.
   * @returns {Promise<object|null>}
   */
  async mappingForLocalPath(localPath) {
    if (typeof localPath !== 'string' || localPath === '') return null
    let canonical = localPath
    try {
      canonical = await realpath(localPath)
    } catch {
      // A missing placeholder is still matched by its recorded spelling.
    }
    return (await this.vault.findWorkspaceMapping(canonical))
      ?? (canonical === localPath ? null : await this.vault.findWorkspaceMapping(localPath))
  }

  /**
   * Resolve the SSH channel that should serve a preview of one Session's files.
   *
   * A remote-workspace binding is preferred (and is also what the client can
   * name directly); the legacy global channel is the fallback for sessions it
   * registered. Anything else is a local Session and is refused, so the built-in
   * preview keeps handling it.
   * @param {{sessionId?:string, workspaceId?:string}} input - Session and optional Workspace identity.
   * @returns {Promise<{sessionId:string, cwd:string, mapping:object|null, connection:RemoteConnection, localRoot?:string, remoteRoot:string}>}
   */
  async remoteTargetForSession(input) {
    const sessionId = typeof input?.sessionId === 'string' ? input.sessionId : ''
    const workspaceId = typeof input?.workspaceId === 'string' ? input.workspaceId : ''
    const cwd = await this.sessionCwd(sessionId)
    let mapping = null
    if (workspaceId !== '') {
      const mappings = await this.vault.listWorkspaceMappings()
      mapping = mappings.find((row) => String(row.workspaceId ?? '') === workspaceId) ?? null
    }
    if (mapping === null && cwd !== '') mapping = await this.mappingForLocalPath(cwd)
    if (mapping !== null) {
      return {
        sessionId,
        cwd,
        mapping,
        connection: await this.connectionForBinding(mapping),
        localRoot: mapping.localPath,
        remoteRoot: mapping.remoteRoot,
      }
    }
    const global = sessionId !== '' && this.remoteSessionIds.has(sessionId) ? this.activeConnection() : null
    if (global === null) {
      throw new VaultError(
        '该会话不在 SSH 远程工作区中，或远程通道已断开；无法从远端读取文件。',
        'NOT_REMOTE_SESSION',
      )
    }
    return { sessionId, cwd, mapping: null, connection: global, localRoot: cwd || undefined, remoteRoot: global.remoteRoot }
  }

  /**
   * Read one file for the right-Sidebar preview.
   *
   * The read is confined to the remote workspace root exactly like the `read`
   * tool. Text is capped so a huge file shows its head; an image must fit its
   * own cap whole, because truncating one would render nothing.
   * @param {{sessionId?:string, workspaceId?:string, path?:string}} input - Session, optional binding hint, and the address path.
   * @returns {Promise<object>} bounded preview payload.
   */
  async readPreviewFile(input) {
    const target = await this.remoteTargetForSession(input)
    const raw = typeof input?.path === 'string' ? input.path : ''
    if (raw.trim() === '') throw new VaultError('缺少文件路径。', 'INVALID_PATH')
    if (raw.length > 4096) throw new VaultError('文件路径过长。', 'INVALID_PATH')
    const connection = target.connection
    const remotePath = connection.resolvePath(raw, { localRoot: target.localRoot })
    let stat
    try {
      stat = await connection.sftpStat(remotePath)
    } catch (error) {
      throw previewErrorOf(error, remotePath)
    }
    if (stat.type !== 'file') {
      throw new RemoteError(`"${remotePath}" 不是普通文件，无法预览。`, 'FS_NOT_REGULAR_FILE')
    }
    const isImage = imageMimeOf(remotePath) !== undefined
    if (isImage && stat.size > PREVIEW_IMAGE_BYTES) {
      throw new RemoteError(`图片过大（${stat.size} 字节），超过预览上限 ${PREVIEW_IMAGE_BYTES} 字节。`, 'TOO_LARGE')
    }
    let read
    try {
      read = await connection.readFilePrefix(remotePath, previewCapFor(remotePath))
    } catch (error) {
      throw previewErrorOf(error, remotePath)
    }
    const classified = classifyPreview(remotePath, read.buffer)
    const profile = connection.profile
    const base = {
      ok: true,
      sessionId: target.sessionId,
      workspaceId: target.mapping?.workspaceId ?? '',
      path: remotePath,
      workspaceRoot: target.remoteRoot,
      connection: {
        id: profile.id,
        name: profile.name,
        host: profile.host,
        port: profile.port,
        username: profile.username,
      },
      size: read.stat.size,
      mtime: read.stat.mtime,
      mode: read.stat.mode,
      version: `${read.stat.size}:${read.stat.mtime}`,
      truncated: read.truncated,
    }
    if (classified.kind === 'text') {
      return { ...base, kind: 'text', text: classified.text, lines: classified.lines }
    }
    if (classified.kind === 'image') {
      return { ...base, kind: 'image', mime: classified.mime, dataBase64: read.buffer.toString('base64') }
    }
    return { ...base, kind: 'binary', reason: classified.reason }
  }

  /**
   * Register the remote tool set and prompt section on one agent's scope.
   * @param {object} agent - live Agent handle.
   */
  async registerForAgent(agent) {
    if (this.disposed) return
    if (this.agentTools.has(agent)) return
    let binding = null
    try {
      binding = await this.bindingForAgent(agent)
    } catch {
      binding = null
    }
    const global = binding === null ? this.activeConnection() : null
    if (binding === null && global === null) return
    const profile = binding !== null
      ? await this.vault.get(binding.connectionId).catch(() => null)
      : global.profile
    if (profile === null) return
    const readOnly = binding !== null
      ? Boolean(binding.readOnly || profile.readOnly)
      : Boolean(this.readOnly || profile.readOnly)
    const remoteRoot = binding !== null ? binding.remoteRoot : global.remoteRoot
    // Preview routing: the right Sidebar asks this Host half which sessions are
    // remote. A bound workspace session is already discoverable from its cwd,
    // but the session-id set also covers the legacy global channel, whose
    // sessions keep a local workspace path.
    const sessionId = agent.session?.id
    if (typeof sessionId === 'string') this.remoteSessionIds.add(sessionId)
    const manager = this
    const teardown = agent.ctx.effect(() => {
      const tools = createRemoteTools({
        ctx: manager.ctx,
        connection: () => manager.connectionForAgent(agent),
        readOnly: () => readOnly,
        getAgentCwd: async (targetAgent, signal) => {
          try {
            return await manager.ctx.workingDirectory.ensure(targetAgent, signal)
          } catch {
            return undefined
          }
        },
      })
      const disposers = []
      const registrationFailures = []
      // The terminal controller resolves its execution providers from this
      // Agent's context. Install remote facades for subprocess/workingDirectory
      // (and the sandbox seam) before the Agent can open any DSH terminal.
      try {
        const terminalStack = createRemoteTerminalStack({
          getConnection: () => manager.connectionForAgent(agent),
          localRoots: [binding?.localPath, agent.session?.header?.cwd].filter((root) => typeof root === 'string' && root !== ''),
          fallbackRoot: binding !== null ? binding.remoteRoot : (global?.remoteRoot ?? ''),
        })
        const terminal = installRemoteTerminalServices(agent.ctx, terminalStack)
        if (terminal.installed) disposers.push(() => terminal.dispose())
      } catch (error) {
        manager.lastError = `remote terminal setup skipped: ${String(error?.message ?? error)}`
      }
      // In read-only mode the createRemoteTools() factory omits mutating
      // tools. Restrict inherited local tools with the same names as well:
      // otherwise the shipped local write/edit/apply_patch/bash/pwsh would
      // stay callable in a Session that is supposed to be remote read-only.
      if (readOnly && typeof agent.ctx.tools.restrict === 'function') {
        try {
          disposers.push(agent.ctx.tools.restrict({
            deny: ['write', 'edit', 'apply_patch', 'str_replace_editor', 'bash', 'pwsh', 'remote_upload', 'terminal_open', 'terminal_send', 'terminal_signal'],
          }))
        } catch (error) {
          manager.lastError = `read-only restriction skipped: ${String(error?.message ?? error)}`
        }
      }
      for (const definition of tools) {
        try {
          disposers.push(agent.ctx.tools.register(definition))
        } catch (error) {
          // A rejected tool definition must never take the Host down: keep the
          // remaining tools and drop remote mode for this agent instead.
          registrationFailures.push(`${definition.name}: ${String(error?.message ?? error)}`)
        }
      }
      if (registrationFailures.length > 0) {
        manager.lastError = `remote tool registration skipped: ${registrationFailures.join('; ')}`
        for (const dispose of disposers.reverse()) {
          try {
            dispose()
          } catch {
            // ignore
          }
        }
        return () => {}
      }
      const promptSnapshot = {
        host: profile.host,
        port: profile.port,
        username: profile.username,
        remoteRoot,
        readOnly,
        title: binding?.title ?? '',
      }
      disposers.push(agent.ctx.systemPrompt.section({
        name: 'ssh-scper-remote-workspace',
        order: 9500,
        text: () => promptTextFor(promptSnapshot),
      }))
      return () => {
        for (const dispose of disposers.reverse()) {
          try {
            dispose()
          } catch {
            // Ignore double disposal during teardown races.
          }
        }
      }
    }, 'dsh-ssh-scper: remote tools')
    this.agentTools.set(agent, () => {
      teardown()
    })
  }

  /** The prompt section describing one remote workspace. */
  promptText() {
    const connection = this.activeConnection()
    if (connection === null) return ''
    return promptTextFor({
      host: connection.profile.host,
      port: connection.profile.port,
      username: connection.profile.username,
      remoteRoot: connection.remoteRoot,
      readOnly: this.readOnly || Boolean(connection.profile.readOnly),
      title: '',
    })
  }

  /** Preview SSH/SCP-er profiles without importing them. */
  async previewImport() {
    const file = process.env.SSHSCPER_VAULT_PATH || join(process.env.LOCALAPPDATA || join(homedir(), 'AppData', 'Local'), 'SSHSCPEr', 'vault.json')
    const profiles = await readSSHSCPerVault(file)
    const token = randomBytes(16).toString('hex')
    this.imports.push({ token, at: Date.now(), profiles, source: file })
    const now = Date.now()
    this.imports = this.imports.filter((entry) => now - entry.at < IMPORT_CACHE_TTL_MS).slice(-MAX_IMPORT_CACHE)
    return {
      ok: true,
      token,
      source: file,
      profiles: profiles.map((profile) => ({
        id: profile.id,
        name: profile.name,
        host: profile.host,
        port: profile.port,
        username: profile.username,
        authType: profile.authType,
        keyPath: profile.keyPath,
        fingerprint: profile.fingerprint,
        hasPassword: profile.password !== '',
        hasPassphrase: profile.passphrase !== '',
      })),
    }
  }

  /** Import the selected SSH/SCP-er profiles (credentials included). */
  async commitImport(token, ids) {
    const entry = this.imports.find((candidate) => candidate.token === token)
    if (entry === undefined) throw new VaultError('导入会话已过期，请重新预览。', 'IMPORT_EXPIRED')
    const wanted = Array.isArray(ids) && ids.length > 0 ? new Set(ids) : null
    let imported = 0
    for (const profile of entry.profiles) {
      if (wanted !== null && !wanted.has(profile.id)) continue
      await this.vault.upsert({
        name: profile.name,
        host: profile.host,
        port: profile.port,
        username: profile.username,
        authType: profile.authType,
        keyPath: profile.keyPath,
        remoteRoot: '.',
        fingerprint: profile.fingerprint,
        password: profile.password,
        passphrase: profile.passphrase,
      })
      imported += 1
    }
    return { ok: true, imported }
  }

  /** Close every connection and drop the agent hook. */
  async dispose() {
    this.disposed = true
    await this.deactivate()
    this.remoteSessionIds.clear()
    for (const entry of this.bindingConnections.values()) {
      if (entry.connection !== null) await entry.connection.dispose().catch(() => {})
    }
    this.bindingConnections.clear()
    this.agentBindings.clear()
    try {
      this.agentListener?.()
    } catch {
      // ignore
    }
    this.agentListener = undefined
    try {
      this.disposeListener?.()
    } catch {
      // ignore
    }
    this.disposeListener = undefined
    for (const connection of this.live.values()) {
      await connection.dispose().catch(() => {})
    }
    this.live.clear()
  }
}

/**
 * Map an SFTP failure onto a stable preview code without hiding the SSH text.
 * @param {unknown} error - the transport failure.
 * @param {string} remotePath - the path the preview asked for.
 * @returns {RemoteError} a user-facing error with a stable code.
 */
function previewErrorOf(error, remotePath) {
  if (error instanceof RemoteError) {
    if (error.code === 'ENOENT') {
      return new RemoteError(`远端文件不存在：${remotePath}`, 'FS_NOT_FOUND')
    }
    if (error.code === 'EACCES') {
      return new RemoteError(`没有读取远端文件的权限：${remotePath}`, 'FS_PERMISSION_DENIED')
    }
    if (error.code === 'IS_DIRECTORY') {
      return new RemoteError(`"${remotePath}" 是目录，无法预览。`, 'FS_NOT_REGULAR_FILE')
    }
    return error
  }
  return new RemoteError(String(error?.message ?? error), 'REMOTE_IO')
}

/**
 * Public, credential-free facts about the native adapter of one live channel.
 * The legacy helper keys stay in the response shape so older clients keep
 * rendering during a rolling plugin update; no Python or ripgrep is required.
 */
function describeNativeEnvironment(connection) {
  return {
    platform: connection.platform ?? null,
    environment: connection.environment ?? null,
    shell: connection.defaultDialect ?? null,
    bashAvailable: Boolean(connection.bashAvailable),
    pwshAvailable: connection.pwshCommand !== null && connection.pwshCommand !== undefined,
    searchMode: 'sftp',
    helperAvailable: connection.platform !== null && connection.platform !== undefined,
    helperError: null,
    helperVersion: 4,
    helperPython: null,
    ripgrep: false,
  }
}

/**
 * Render the model-facing prompt section for one remote workspace.
 * @param {{host:string, port:number, username:string, remoteRoot:string, readOnly:boolean, title:string}} snapshot
 * @returns {string} prompt section text.
 */
function promptTextFor(snapshot) {
  const mode = snapshot.readOnly ? 'read-only: writing tools are not available.' : 'read/write enabled.'
  return [
    '## Remote workspace (SSH)',
    `This session operates on a remote host: ${snapshot.username}@${snapshot.host}:${snapshot.port}.`,
    ...(snapshot.title === '' ? [] : [`DSH Workspace: ${snapshot.title}.`]),
    `Workspace root on the remote host: \`${snapshot.remoteRoot}\`. ${mode}`,
    'The workspace tools `read`, `write`, `edit`, `apply_patch`, `read_image`, `grep`, `glob`, `bash` and `pwsh` all run on that remote host, not on the local machine. Relative paths resolve against the remote workspace root, and results show remote paths. In read-only mode only the reading tools are available.',
    snapshot.readOnly
      ? 'The Agent terminal write tools are disabled in read-only mode; a terminal you open yourself in the sidebar still runs on the remote host.'
      : 'The DSH sidebar terminal and the Agent terminal tools run on the remote host in the remote workspace directory, not on the local machine.',
    'Use `bash` for POSIX hosts and `pwsh` for Windows hosts. Each shell tool uses the remote host\'s own shell (POSIX sh/bash or Windows PowerShell); the model-facing tool names stay native to DSH.',
    'No Python, Node, ripgrep or uploaded helper is needed on the remote host: file reads/writes, recursive search and uploads use SFTP directly.',
    'The local session workspace directory is not used by those tools. `remote_upload` / `remote_download` move files between the local and remote host, but on the local side they are restricted to this session\'s local DSH workspace directory (the folder shown in the sidebar). Put files there before uploading; downloaded files land there.',
    'Verify changes on the remote host (for example by running tests with the remote shell tool) before reporting them as done.',
  ].join('\n')
}

/** The bundled PowerShell script that owns one Win32 OpenFileDialog. */
const PICK_FILE_SCRIPT = fileURLToPath(new URL('./lib/pick-file.ps1', import.meta.url))

/** How long a native file chooser may stay open before the route gives up. */
const PICK_FILE_TIMEOUT_MS = 15 * 60 * 1000

/**
 * Run the bundled PowerShell OpenFileDialog in a child process, so the modal
 * call never blocks the Host event loop.
 * @param {{initial:string, title:string, filter:string}} options - dialog inputs.
 * @returns {Promise<{ok:true, path:string|null, canceled:boolean}>} the chosen path, or null on cancel.
 */
function runWindowsFilePicker({ initial, title, filter }) {
  return new Promise((resolvePromise, reject) => {
    let settled = false
    let stdout = ''
    let stderr = ''
    /** @type {NodeJS.Timeout|undefined} */
    let timer
    const finish = (fn, value) => {
      if (settled) return
      settled = true
      if (timer !== undefined) clearTimeout(timer)
      fn(value)
    }
    const child = spawn('powershell.exe', [
      '-NoProfile',
      '-NonInteractive',
      '-STA',
      '-ExecutionPolicy',
      'Bypass',
      '-File',
      PICK_FILE_SCRIPT,
    ], {
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: {
        ...process.env,
        DSH_SCPER_PICK_TITLE: title,
        DSH_SCPER_PICK_FILTER: filter,
        DSH_SCPER_PICK_DIR: initial,
      },
    })
    timer = setTimeout(() => {
      try {
        child.kill()
      } catch {
        // The dialog process may already be gone.
      }
      finish(reject, new VaultError('系统文件选择器等待超时，请重试。', 'PICK_TIMEOUT'))
    }, PICK_FILE_TIMEOUT_MS)
    child.stdout.setEncoding('utf8')
    child.stdout.on('data', (chunk) => {
      stdout = (stdout + chunk).slice(-32_768)
    })
    child.stderr.setEncoding('utf8')
    child.stderr.on('data', (chunk) => {
      stderr = (stderr + chunk).slice(-16_384)
    })
    child.on('error', (error) => {
      finish(reject, new VaultError(`无法启动系统文件选择器：${String(error?.message ?? error)}`, 'PICK_FAILED'))
    })
    child.on('close', (code) => {
      if (code !== 0) {
        const detail = stderr.replace(/\s+$/, '').split(/\r?\n/).filter(Boolean).at(-1) ?? ''
        finish(reject, new VaultError(
          `系统文件选择器失败${detail === '' ? `（退出码 ${String(code)}）` : `：${detail.slice(0, 500)}`}`,
          'PICK_FAILED',
        ))
        return
      }
      const chosen = stdout.replace(/^\uFEFF/, '').trim()
      finish(resolvePromise, { ok: true, path: chosen === '' ? null : chosen, canceled: chosen === '' })
    })
  })
}

/**
 * Register the plugin: vault, channel manager, Web routes and agent hook.
 * @param {object} ctx - Cordis context.
 */
export function apply(ctx) {
  const file = vaultPath(process.env.DSH_HOME || join(homedir(), '.dsh'))
  const vault = new Vault(file)
  const manager = new RemoteWorkspace(ctx, vault)
  // Bind remote Workspace sessions from the very first agent, whether or not
  // the legacy global channel is on.
  manager.installAgentListener()

  const ready = (async () => {
    await mkdir(dirname(file), { recursive: true }).catch(() => {})
    try {
      await vault.load()
    } catch (error) {
      manager.lastError = String(error?.message ?? error)
    }
    await manager.init().catch((error) => {
      manager.lastError = String(error?.message ?? error)
    })
    // Remote mode applies only to agents created after the channel becomes
    // active. Restoring a bound remote-workspace Session after a plugin reload
    // is the deliberate exception: that Session was already remote by binding.
  })()
  // A plugin reload replaces this fiber and drops the scoped tools it had
  // registered on live agents. Restore the bound remote-workspace Sessions once
  // the vault is readable; a local Session is left untouched.
  void ready.then(() => manager.restoreBoundAgents()).catch((error) => {
    manager.lastError = `remote workspace restore skipped: ${String(error?.message ?? error)}`
  })
  ctx.effect(() => () => {
    void manager.dispose()
  }, 'dsh-ssh-scper: dispose')

  // Optional Web surface: absent in headless compositions, where tools still work.
  // The web server admits a registered route before this handler runs: routes
  // default to `auth: 'required'`, and the admitted Peer arrives as the third
  // argument. Connection's `requestRejection` was removed in DSH 0.2.2-rc.2 with
  // the Token-provider migration, so admission failures now answer 401/403/503 in
  // the web server itself instead of inside the plugin.
  ctx.inject(['webServer'], (webCtx) => {
    webCtx.effect(() => webCtx.webServer.register({
      kind: 'prefix',
      path: ROUTE_PREFIX,
      auth: 'required',
      handler: async (request, response, peer) => {
        // Admission already required a live Peer. These routes administer SSH
        // credentials, so they also require the owner principal: a viewer Peer
        // must not reach them. The loopback/same-origin fence stays as defense in
        // depth for the local Host.
        if (peer?.principal?.kind !== 'owner' || !trustedRequest(request)) {
          sendJson(response, 403, { error: 'forbidden' })
          return
        }
        const url = new URL(request.url ?? '/', 'http://127.0.0.1')
        const action = url.pathname.slice(ROUTE_PREFIX.length).replace(/^\/+/, '').replace(/\/+$/, '')
        const method = request.method ?? 'GET'
        let body = {}
        try {
          if (action === 'state' && method === 'GET') {
            await ready
            sendJson(response, 200, await manager.snapshot())
            return
          }
          body = method === 'POST' ? await readJson(request) : {}
          switch (`${method} ${action}`) {
            case 'POST connection/save': {
              await ready
              const connection = await vault.upsert(body)
              sendJson(response, 200, { ok: true, connection })
              return
            }
            case 'POST connection/delete': {
              await ready
              await manager.disconnect(String(body.id ?? ''))
              await vault.remove(String(body.id ?? ''))
              sendJson(response, 200, { ok: true })
              return
            }
            case 'POST connection/test': {
              await ready
              sendJson(response, 200, await manager.test(String(body.id ?? '')))
              return
            }
            case 'POST connection/connect': {
              await ready
              sendJson(response, 200, await manager.connect(String(body.id ?? '')))
              return
            }
            case 'POST connection/disconnect': {
              await ready
              sendJson(response, 200, await manager.disconnect(String(body.id ?? '')))
              return
            }
            case 'POST connection/confirm': {
              await ready
              sendJson(response, 200, await manager.confirmAndConnect(String(body.id ?? ''), body.fingerprint))
              return
            }
            case 'POST connection/pin': {
              await ready
              sendJson(response, 200, await manager.pinFingerprint(String(body.id ?? ''), body.fingerprint))
              return
            }
            case 'POST connection/clear-fingerprint': {
              await ready
              await manager.disconnect(String(body.id ?? ''))
              await vault.clearFingerprint(String(body.id ?? ''))
              sendJson(response, 200, { ok: true })
              return
            }
            case 'POST channel/disable': {
              await ready
              sendJson(response, 200, await manager.disable())
              return
            }
            case 'POST channel/read-only': {
              await ready
              sendJson(response, 200, await manager.setReadOnly(Boolean(body.readOnly)))
              return
            }
            case 'POST channel/auto-connect': {
              await ready
              sendJson(response, 200, await manager.setAutoConnect(Boolean(body.autoConnect)))
              return
            }
            case 'POST import/preview': {
              await ready
              sendJson(response, 200, await manager.previewImport())
              return
            }
            case 'POST import/commit': {
              await ready
              sendJson(response, 200, await manager.commitImport(String(body.token ?? ''), body.ids))
              return
            }
            case 'POST workspace/create': {
              await ready
              sendJson(response, 200, await manager.createRemoteWorkspace(body))
              return
            }
            case 'GET workspace/list': {
              await ready
              sendJson(response, 200, await manager.listRemoteWorkspaces())
              return
            }
            case 'POST workspace/remove': {
              await ready
              sendJson(response, 200, await manager.removeRemoteWorkspace(String(body.workspaceId ?? '')))
              return
            }
            case 'POST fs/list': {
              await ready
              sendJson(response, 200, await manager.listLocalDirectory(body.path))
              return
            }
            case 'POST fs/pick-file': {
              await ready
              sendJson(response, 200, await manager.pickLocalFile(body))
              return
            }
            case 'GET preview/sessions': {
              await ready
              sendJson(response, 200, { ok: true, sessionIds: [...manager.remoteSessionIds] })
              return
            }
            case 'POST preview/read': {
              await ready
              sendJson(response, 200, await manager.readPreviewFile(body))
              return
            }
            default:
              sendJson(response, 404, { error: `no route ${method} ${url.pathname}` })
          }
        } catch (error) {
          const status = error instanceof VaultError && error.code === 'UNKNOWN_CONNECTION' ? 404 : 400
          sendJson(response, status, {
            error: String(error?.message ?? error),
            code: error?.code ?? 'PLUGIN_ERROR',
            ...(typeof body.id === 'string' && body.id !== '' ? { id: body.id } : {}),
            ...(error?.fingerprint === undefined ? {} : { fingerprint: error.fingerprint }),
            ...(error?.previousFingerprint === undefined ? {} : { previousFingerprint: error.previousFingerprint }),
          })
        }
      },
    }), 'dsh-ssh-scper: routes')
  })

  // Keep the import cache from growing without bound.
  const sweep = setInterval(() => {
    const now = Date.now()
    if (Array.isArray(manager.imports)) {
      manager.imports = manager.imports.filter((entry) => now - entry.at < IMPORT_CACHE_TTL_MS)
    }
  }, 60_000)
  if (typeof sweep.unref === 'function') sweep.unref()
  ctx.effect(() => () => clearInterval(sweep), 'dsh-ssh-scper: import sweep')
}

// Exported for tests: the workspace flow is exercised without booting a whole
// Harness composition.
export { RemoteWorkspace }
