/**
 * dsh-ssh-scper — encrypted connection vault.
 *
 * One JSON document holds every saved connection (including passwords and key
 * passphrases), the active channel id and UI settings. On Windows the document
 * is protected with the same per-user DPAPI primitive SSH/SCP-er uses
 * (`CryptProtectData` with per-user scope and a fixed application entropy), so
 * copying the file to another Windows account or machine cannot reveal it. On
 * other platforms the document is sealed with AES-256-GCM using a random key
 * kept beside it with owner-only permissions; that is obfuscation rather than a
 * hardware-backed boundary and is documented as such.
 *
 * Secrets never leave this module except to the SSH client that authenticates a
 * connection. The public API returns metadata with secrets stripped.
 */

import { spawn } from 'node:child_process'
import { createCipheriv, createDecipheriv, randomBytes, randomUUID } from 'node:crypto'
import { chmod, mkdir, readFile, rename, writeFile, unlink } from 'node:fs/promises'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'

const VAULT_FORMAT = 'dsh-ssh-scper-vault'
const VAULT_VERSION = 1
const DPAPI_ENTROPY = Buffer.from('dsh-ssh-scper::remote-workspace::v1', 'utf8')
const SSHSCPER_ENTROPY = Buffer.from('ssh-scper::profile-vault::v1', 'utf8')
const isWindows = process.platform === 'win32'

/** A typed vault failure whose message is safe to show in the UI. */
export class VaultError extends Error {
  /**
   * @param {string} message - user-facing reason.
   * @param {string} [code] - stable machine code.
   */
  constructor(message, code = 'VAULT_ERROR') {
    super(message)
    this.name = 'VaultError'
    this.code = code
  }
}

/** Locate the encrypted vault for the running harness home. */
export function vaultPath(harnessHome = process.env.DSH_HOME || join(homedir(), '.dsh')) {
  return join(harnessHome, 'dsh-ssh-scper', 'vault.json')
}

/**
 * Run a short PowerShell program and return its stdout. The payload is passed
 * on stdin so no secret ever appears on the command line or in a process list.
 * @param {string} script - PowerShell program reading stdin and writing stdout.
 * @param {string} input - UTF-8 input written to stdin.
 * @returns {Promise<string>} trimmed stdout.
 */
function runPowerShell(script, input) {
  const encoded = Buffer.from(script, 'utf16le').toString('base64')
  const exe = process.env.DSH_POWERSHELL || 'powershell.exe'
  return new Promise((resolve, reject) => {
    let child
    try {
      child = spawn(exe, ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], {
        windowsHide: true,
        stdio: ['pipe', 'pipe', 'pipe'],
      })
    } catch (error) {
      reject(new VaultError(`无法启动 Windows 凭据加密组件：${String(error?.message ?? error)}`, 'DPAPI_UNAVAILABLE'))
      return
    }
    const out = []
    const err = []
    child.stdout.on('data', (chunk) => out.push(chunk))
    child.stderr.on('data', (chunk) => err.push(chunk))
    child.on('error', (error) => reject(new VaultError(`无法启动 Windows 凭据加密组件：${String(error?.message ?? error)}`, 'DPAPI_UNAVAILABLE')))
    child.on('close', (code) => {
      if (code !== 0) {
        const detail = Buffer.concat(err).toString('utf8').trim().split(/\r?\n/).pop()
        reject(new VaultError(
          `Windows DPAPI 操作失败${detail ? `：${detail}` : ''}。该文件只能由同一 Windows 账户解密。`,
          'DPAPI_FAILED',
        ))
        return
      }
      resolve(Buffer.concat(out).toString('utf8').trim())
    })
    child.stdin.on('error', () => {})
    child.stdin.end(input)
  })
}

const DPAPI_PROTECT = `
Add-Type -AssemblyName System.Security
$raw = [Console]::In.ReadToEnd()
$bytes = [Convert]::FromBase64String($raw.Trim())
$entropy = [Convert]::FromBase64String('${Buffer.from(DPAPI_ENTROPY).toString('base64')}')
$protected = [System.Security.Cryptography.ProtectedData]::Protect(
  $bytes, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::Out.Write([Convert]::ToBase64String($protected))
`

const DPAPI_UNPROTECT = (entropyBase64) => `
Add-Type -AssemblyName System.Security
$raw = [Console]::In.ReadToEnd()
$bytes = [Convert]::FromBase64String($raw.Trim())
$entropy = [Convert]::FromBase64String('${entropyBase64}')
$plain = [System.Security.Cryptography.ProtectedData]::Unprotect(
  $bytes, $entropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::Out.Write([Convert]::ToBase64String($plain))
`

/** DPAPI-encrypt bytes for the current Windows user. */
async function dpapiProtect(bytes) {
  const result = await runPowerShell(DPAPI_PROTECT, Buffer.from(bytes).toString('base64'))
  if (result === '') throw new VaultError('DPAPI 返回了空结果。', 'DPAPI_FAILED')
  return Buffer.from(result, 'base64')
}

/** DPAPI-decrypt bytes previously protected for the current Windows user. */
async function dpapiUnprotect(bytes, entropy) {
  const result = await runPowerShell(DPAPI_UNPROTECT(entropy.toString('base64')), Buffer.from(bytes).toString('base64'))
  if (result === '') throw new VaultError('DPAPI 返回了空结果。', 'DPAPI_FAILED')
  return Buffer.from(result, 'base64')
}

/** Locate the AES key file used on non-Windows platforms. */
function aesKeyPath(file) {
  return join(dirname(file), 'vault.key')
}

/** Read or create the owner-only AES key for non-Windows vaults. */
async function loadAesKey(file) {
  const keyFile = aesKeyPath(file)
  try {
    const existing = await readFile(keyFile)
    if (existing.length === 32) return existing
    throw new VaultError('密钥文件已损坏，请删除后重新保存连接。', 'VAULT_KEY_INVALID')
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error
    const key = randomBytes(32)
    await mkdir(dirname(keyFile), { recursive: true, mode: 0o700 })
    await writeFile(keyFile, key, { mode: 0o600 })
    await chmod(keyFile, 0o600).catch(() => {})
    return key
  }
}

/** Seal plaintext bytes using the platform cipher. */
async function seal(file, bytes) {
  if (isWindows) {
    return { cipher: 'windows-dpapi', data: await dpapiProtect(bytes) }
  }
  const key = await loadAesKey(file)
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  const sealed = Buffer.concat([cipher.update(bytes), cipher.final()])
  const tag = cipher.getAuthTag()
  return { cipher: 'aes-256-gcm', data: Buffer.concat([iv, tag, sealed]) }
}

/** Open a sealed envelope produced by {@link seal}. */
async function unseal(file, envelope) {
  const data = Buffer.from(String(envelope.data || ''), 'base64')
  if (envelope.cipher === 'windows-dpapi') {
    if (!isWindows) throw new VaultError('该保险箱由 Windows DPAPI 加密，只能在原 Windows 账户下打开。', 'DPAPI_UNAVAILABLE')
    return dpapiUnprotect(data, DPAPI_ENTROPY)
  }
  if (envelope.cipher === 'aes-256-gcm') {
    if (data.length < 28) throw new VaultError('保险箱数据已损坏。', 'VAULT_CORRUPT')
    const key = await loadAesKey(file)
    const iv = data.subarray(0, 12)
    const tag = data.subarray(12, 28)
    const decipher = createDecipheriv('aes-256-gcm', key, iv)
    decipher.setAuthTag(tag)
    return Buffer.concat([decipher.update(data.subarray(28)), decipher.final()])
  }
  throw new VaultError(`无法识别的保险箱加密方式：${String(envelope.cipher)}`, 'VAULT_CIPHER_UNKNOWN')
}

/** A connection document with every field present. */
function emptyDocument() {
  return {
    version: VAULT_VERSION,
    updatedAt: 0,
    enabled: false,
    activeId: null,
    settings: { readOnly: false, autoConnect: true },
    connections: [],
    // Remote Workspaces registered in the DSH Workspace registry: a local
    // placeholder directory stands in for the remote root so DSH keeps its
    // normal workspace/session invariants.
    workspaceMappings: [],
  }
}

/** A new connection id (lowercase hex, credential-key safe). */
export function newConnectionId() {
  return randomUUID().replace(/-/g, '')
}

/**
 * Validate and normalize one connection before persistence.
 * @param {object} input - connection fields from the UI or an importer.
 * @param {object} previous - the existing record when editing.
 * @returns {object} normalized record.
 */
export function normalizeConnection(input, previous = {}) {
  const text = (value) => (typeof value === 'string' ? value.trim() : '')
  const port = Number(input.port ?? previous.port ?? 22)
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new VaultError('端口范围应为 1–65535。', 'INVALID_PORT')
  const host = text(input.host ?? previous.host)
  if (host === '') throw new VaultError('请填写主机地址或 IP。', 'INVALID_HOST')
  const username = text(input.username ?? previous.username)
  if (username === '') throw new VaultError('请填写登录用户名。', 'INVALID_USERNAME')
  const authType = (input.authType ?? previous.authType) === 'key' ? 'key' : 'password'
  const keyPath = text(input.keyPath ?? previous.keyPath)
  const remoteRoot = text(input.remoteRoot ?? previous.remoteRoot)
  // A different endpoint must be verified again instead of inheriting the old pin.
  const endpointChanged = previous.host !== undefined
    && (String(previous.host) !== host || Number(previous.port) !== port)
  const fingerprint = endpointChanged
    ? null
    : (input.fingerprint === null
      ? null
      : (input.fingerprint ?? previous.fingerprint ?? null))
  const connection = {
    id: text(input.id ?? previous.id) || newConnectionId(),
    name: text(input.name ?? previous.name) || host,
    host,
    port,
    username,
    authType,
    keyPath: authType === 'key' ? keyPath : '',
    remoteRoot: remoteRoot === '' ? '.' : remoteRoot,
    fingerprint: fingerprint && typeof fingerprint === 'object' && typeof fingerprint.value === 'string'
      ? { algorithm: String(fingerprint.algorithm || 'sha256'), value: String(fingerprint.value) }
      : null,
    readOnly: input.readOnly === undefined ? Boolean(previous.readOnly) : Boolean(input.readOnly),
    createdAt: Number(previous.createdAt) || Date.now(),
    updatedAt: Date.now(),
    lastUsedAt: Number(previous.lastUsedAt) || 0,
    password: typeof input.password === 'string' ? input.password : String(previous.password ?? ''),
    passphrase: typeof input.passphrase === 'string' ? input.passphrase : String(previous.passphrase ?? ''),
  }
  if (authType === 'password' && connection.password === '') {
    throw new VaultError('请填写登录密码，或改用私钥认证。', 'INVALID_PASSWORD')
  }
  if (authType === 'key' && connection.keyPath === '') {
    throw new VaultError('请选择私钥文件。', 'INVALID_KEY_PATH')
  }
  return connection
}

/** Strip secrets from a connection for transport to the Web client. */
export function publicConnection(connection) {
  return {
    id: connection.id,
    name: connection.name,
    host: connection.host,
    port: connection.port,
    username: connection.username,
    authType: connection.authType,
    keyPath: connection.keyPath,
    remoteRoot: connection.remoteRoot,
    fingerprint: connection.fingerprint,
    readOnly: Boolean(connection.readOnly),
    createdAt: connection.createdAt,
    updatedAt: connection.updatedAt,
    lastUsedAt: connection.lastUsedAt,
    hasPassword: connection.authType === 'password' ? connection.password !== '' : false,
    hasPassphrase: connection.passphrase !== '',
  }
}

/** Encrypted, versioned connection store. */
export class Vault {
  /**
   * @param {string} file - absolute vault path.
   */
  constructor(file) {
    this.file = file
    /** @type {ReturnType<typeof emptyDocument>|null} */
    this.document = null
    this.loading = null
  }

  /** Load and decrypt the vault, creating an empty one when absent. */
  async load() {
    if (this.document !== null) return this.document
    if (this.loading !== null) return this.loading
    this.loading = (async () => {
      let text
      try {
        text = await readFile(this.file, 'utf8')
      } catch (error) {
        if (error?.code === 'ENOENT') {
          this.document = emptyDocument()
          return this.document
        }
        throw new VaultError(`无法读取连接保险箱：${String(error?.message ?? error)}`, 'VAULT_READ_FAILED')
      }
      let envelope
      try {
        envelope = JSON.parse(text)
      } catch {
        throw new VaultError('连接保险箱不是有效的 JSON。', 'VAULT_CORRUPT')
      }
      if (envelope?.format !== VAULT_FORMAT) throw new VaultError('无法识别的连接保险箱格式。', 'VAULT_FORMAT_UNKNOWN')
      if (Number(envelope?.version) !== VAULT_VERSION) throw new VaultError(`不支持的保险箱版本：${String(envelope?.version)}`, 'VAULT_VERSION_UNSUPPORTED')
      const plain = await unseal(this.file, envelope)
      let document
      try {
        document = JSON.parse(plain.toString('utf8'))
      } catch {
        throw new VaultError('保险箱内容已损坏。', 'VAULT_CORRUPT')
      }
      this.document = {
        ...emptyDocument(),
        ...document,
        settings: { readOnly: false, autoConnect: true, ...(document.settings ?? {}) },
        connections: Array.isArray(document.connections) ? document.connections : [],
        workspaceMappings: Array.isArray(document.workspaceMappings) ? document.workspaceMappings : [],
      }
      return this.document
    })().finally(() => { this.loading = null })
    return this.loading
  }

  /** Encrypt and atomically replace the vault document. */
  async save(document) {
    document.updatedAt = Date.now()
    const sealed = await seal(this.file, Buffer.from(JSON.stringify(document), 'utf8'))
    const envelope = {
      format: VAULT_FORMAT,
      version: VAULT_VERSION,
      cipher: sealed.cipher,
      updated_at: Math.floor(Date.now() / 1000),
      data: sealed.data.toString('base64'),
    }
    await mkdir(dirname(this.file), { recursive: true, mode: 0o700 })
    const temporary = `${this.file}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
    await writeFile(temporary, `${JSON.stringify(envelope, null, 2)}\n`, { mode: 0o600 })
    await chmod(temporary, 0o600).catch(() => {})
    await rename(temporary, this.file)
    this.document = document
    return document
  }

  /** List public connection metadata. */
  async list() {
    const document = await this.load()
    return document.connections.map(publicConnection)
  }

  /** Read one full connection record (with secrets) for the SSH client. */
  async get(id) {
    const document = await this.load()
    return document.connections.find((connection) => connection.id === id) ?? null
  }

  /** Create or replace one connection. */
  async upsert(input) {
    const document = await this.load()
    const previous = input.id === undefined ? {} : document.connections.find((connection) => connection.id === input.id) ?? {}
    const connection = normalizeConnection({ ...input, id: input.id ?? previous.id }, previous)
    const index = document.connections.findIndex((row) => row.id === connection.id)
    if (index === -1) document.connections.push(connection)
    else document.connections[index] = connection
    await this.save(document)
    return publicConnection(connection)
  }

  /** Remove one connection; the active channel is cleared when it pointed there. */
  async remove(id) {
    const document = await this.load()
    document.connections = document.connections.filter((connection) => connection.id !== id)
    if (document.activeId === id) {
      document.activeId = null
      document.enabled = false
    }
    await this.save(document)
    return { ok: true }
  }

  /** Pin a confirmed host-key fingerprint. */
  async pinFingerprint(id, fingerprint) {
    const document = await this.load()
    const connection = document.connections.find((row) => row.id === id)
    if (connection === undefined) throw new VaultError('找不到该连接。', 'UNKNOWN_CONNECTION')
    connection.fingerprint = { algorithm: String(fingerprint.algorithm || 'sha256'), value: String(fingerprint.value) }
    connection.updatedAt = Date.now()
    await this.save(document)
    return publicConnection(connection)
  }

  /** Forget the pinned fingerprint so the next connection re-verifies the host. */
  async clearFingerprint(id) {
    const document = await this.load()
    const connection = document.connections.find((row) => row.id === id)
    if (connection === undefined) throw new VaultError('找不到该连接。', 'UNKNOWN_CONNECTION')
    connection.fingerprint = null
    connection.updatedAt = Date.now()
    await this.save(document)
    return publicConnection(connection)
  }

  /** Read plugin-level settings and the active channel selection. */
  async state() {
    const document = await this.load()
    return {
      enabled: Boolean(document.enabled),
      activeId: document.activeId ?? null,
      readOnly: Boolean(document.settings.readOnly),
      autoConnect: Boolean(document.settings.autoConnect),
      updatedAt: document.updatedAt,
    }
  }

  /** Patch plugin-level settings and the active channel selection. */
  async updateState(patch) {
    const document = await this.load()
    if (patch.enabled !== undefined) document.enabled = Boolean(patch.enabled)
    if (patch.activeId !== undefined) document.activeId = patch.activeId === null ? null : String(patch.activeId)
    if (patch.readOnly !== undefined) document.settings.readOnly = Boolean(patch.readOnly)
    if (patch.autoConnect !== undefined) document.settings.autoConnect = Boolean(patch.autoConnect)
    await this.save(document)
    return this.state()
  }

  /** Record a successful connection time for a profile. */
  async touch(id) {
    const document = await this.load()
    const connection = document.connections.find((row) => row.id === id)
    if (connection === undefined) return
    connection.lastUsedAt = Date.now()
    await this.save(document)
  }

  /** List registered remote Workspace mappings. */
  async listWorkspaceMappings() {
    const document = await this.load()
    return [...document.workspaceMappings]
  }

  /** Create or replace the mapping for one local placeholder path. */
  async addWorkspaceMapping(mapping) {
    const document = await this.load()
    const next = {
      workspaceId: String(mapping.workspaceId ?? ''),
      localPath: String(mapping.localPath ?? ''),
      connectionId: String(mapping.connectionId ?? ''),
      remoteRoot: String(mapping.remoteRoot ?? '.'),
      title: String(mapping.title ?? ''),
      readOnly: Boolean(mapping.readOnly),
      createdAt: Number(mapping.createdAt) || Date.now(),
    }
    const key = next.localPath.toLowerCase()
    document.workspaceMappings = document.workspaceMappings.filter((row) => String(row.localPath ?? '').toLowerCase() !== key)
    document.workspaceMappings.push(next)
    await this.save(document)
    return next
  }

  /** Find a remote Workspace mapping by its local placeholder path. */
  async findWorkspaceMapping(localPath) {
    const document = await this.load()
    const key = String(localPath ?? '').toLowerCase()
    return document.workspaceMappings.find((row) => String(row.localPath ?? '').toLowerCase() === key) ?? null
  }

  /** Forget the mapping for one DSH Workspace id. */
  async removeWorkspaceMapping(workspaceId) {
    const document = await this.load()
    document.workspaceMappings = document.workspaceMappings.filter((row) => String(row.workspaceId ?? '') !== String(workspaceId))
    await this.save(document)
    return { ok: true }
  }
}

/**
 * Decrypt and read an SSH/SCP-er vault (`%LOCALAPPDATA%\SSHSCPEr\vault.json`).
 * The file is DPAPI-protected with SSH/SCP-er's own entropy; anything wrong is
 * reported as a VaultError so the UI can tell the user what to do.
 * @param {string} file - absolute path to SSH-SCP-er's vault.json.
 * @returns {Promise<Array<object>>} normalized connection drafts, secrets included.
 */
export async function readSSHSCPerVault(file) {
  let envelope
  try {
    envelope = JSON.parse(await readFile(file, 'utf8'))
  } catch (error) {
    if (error?.code === 'ENOENT') throw new VaultError('没有找到 SSH-SCP-er 的保险箱文件，请先在该软件中保存至少一个连接。', 'SSHSCPER_NOT_FOUND')
    throw new VaultError(`无法读取 SSH-SCP-er 保险箱：${String(error?.message ?? error)}`, 'SSHSCPER_READ_FAILED')
  }
  if (envelope?.format !== 'sshscper-vault' || Number(envelope?.version) !== 1 || envelope?.cipher !== 'windows-dpapi') {
    throw new VaultError('SSH-SCP-er 保险箱格式无法识别。', 'SSHSCPER_FORMAT_UNKNOWN')
  }
  if (!isWindows) throw new VaultError('SSH-SCP-er 保险箱使用 Windows DPAPI，只能在 Windows 上导入。', 'DPAPI_UNAVAILABLE')
  let payload
  try {
    payload = await dpapiUnprotect(Buffer.from(String(envelope.data || ''), 'base64'), SSHSCPER_ENTROPY)
  } catch (error) {
    if (error instanceof VaultError) throw error
    throw new VaultError(`无法解密 SSH-SCP-er 保险箱：${String(error?.message ?? error)}`, 'SSHSCPER_DECRYPT_FAILED')
  }
  let document
  try {
    document = JSON.parse(payload.toString('utf8'))
  } catch {
    throw new VaultError('SSH-SCP-er 保险箱内容已损坏。', 'SSHSCPER_CORRUPT')
  }
  const profiles = Array.isArray(document?.profiles) ? document.profiles : []
  return profiles
    .filter((profile) => profile && typeof profile === 'object')
    .map((profile) => ({
      id: String(profile.id ?? newConnectionId()),
      name: String(profile.name ?? '').trim() || String(profile.host ?? '未命名连接'),
      host: String(profile.host ?? '').trim(),
      port: Math.min(65535, Math.max(1, Number(profile.port) || 22)),
      username: String(profile.username ?? '').trim(),
      authType: profile.auth_type === 'key' ? 'key' : 'password',
      keyPath: String(profile.key_path ?? ''),
      remoteRoot: '.',
      fingerprint: typeof profile.fingerprint === 'string' && profile.fingerprint !== ''
        ? { algorithm: 'sha256', value: profile.fingerprint }
        : null,
      password: String(profile.password ?? ''),
      passphrase: String(profile.passphrase ?? ''),
    }))
}
