/**
 * Local filesystem boundary for the `remote_upload` / `remote_download` tools.
 *
 * Remote workspaces are backed by a local DSH workspace directory: for a
 * remote-workspace session that is the small placeholder directory DSH records
 * as the session cwd, and for a session using the global SSH channel it is the
 * local session workspace. Those are the only local locations these tools may
 * read from or write to, so untrusted content seen through the SSH channel
 * cannot use the transfer tools to exfiltrate local secrets (for example an
 * unencrypted private key) or to write arbitrary local files outside the
 * workspace.
 *
 * Paths are resolved with `realpath`, so symlinks and junctions cannot smuggle
 * a target out of the workspace; download targets must name a plain file whose
 * parent directory already exists inside the workspace.
 */

import { lstat, realpath, stat } from 'node:fs/promises'
import { basename, dirname, isAbsolute, relative, resolve, sep } from 'node:path'

/** Largest local file `remote_upload` will read into memory. */
export const LOCAL_UPLOAD_MAX_BYTES = 64 * 1024 * 1024

const WINDOWS = process.platform === 'win32'

/** Windows reserves these names in every directory; they are devices, not files. */
const RESERVED_DEVICE_NAME = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i

/** A local transfer path that violates the workspace boundary. */
export class LocalPathError extends Error {
  /**
   * @param {string} message - user-facing reason.
   * @param {string} [code] - stable machine code.
   */
  constructor(message, code = 'LOCAL_PATH_DENIED') {
    super(message)
    this.name = 'LocalPathError'
    this.code = code
  }
}

/** Compare two absolute paths under the platform's path semantics. */
function samePath(left, right) {
  const a = WINDOWS ? left.toLowerCase() : left
  const b = WINDOWS ? right.toLowerCase() : right
  return a === b
}

/** Whether `candidate` is the root itself or lies below it. */
function isInside(root, candidate) {
  // Windows path semantics are case-insensitive, so compare canonicalized
  // forms; other platforms stay case-sensitive.
  const a = WINDOWS ? root.toLowerCase() : root
  const b = WINDOWS ? candidate.toLowerCase() : candidate
  const rel = relative(a, b)
  if (rel === '') return true
  if (isAbsolute(rel)) return false
  return rel !== '..' && !rel.startsWith(`..${sep}`)
}

/** Resolve the one local workspace directory a session may transfer through. */
export async function resolveLocalWorkspace(getAgentCwd, agent, signal) {
  let raw
  try {
    raw = typeof getAgentCwd === 'function' ? await getAgentCwd(agent, signal) : undefined
  } catch {
    raw = undefined
  }
  if (typeof raw !== 'string' || raw.trim() === '') {
    throw new LocalPathError(
      '本地工作区不可用：无法确定本会话的本地 DSH 工作区目录，已拒绝本地文件传输。',
      'LOCAL_ROOT_UNAVAILABLE',
    )
  }
  let root
  try {
    root = await realpath(resolve(raw))
  } catch {
    throw new LocalPathError(`本地 DSH 工作区目录不存在或不可访问：${raw}`, 'LOCAL_ROOT_UNAVAILABLE')
  }
  const info = await stat(root).catch(() => null)
  if (info === null || !info.isDirectory()) {
    throw new LocalPathError(`本地 DSH 工作区不是目录：${root}`, 'LOCAL_ROOT_UNAVAILABLE')
  }
  return root
}

/** Resolve one model-supplied local path, rejecting device names and lexical escapes. */
function resolveCandidate(root, input) {
  const raw = String(input ?? '').trim()
  if (raw === '') throw new LocalPathError('本地路径不能为空。', 'LOCAL_PATH_INVALID')
  // Windows resolves reserved device names in every directory, so a project
  // file such as "NUL" would silently address a device. Refuse them outright.
  if (WINDOWS && RESERVED_DEVICE_NAME.test(basename(raw.replace(/[\\/]+$/, '')))) {
    throw new LocalPathError(`保留的设备名不能作为本地文件路径：${raw}`, 'LOCAL_PATH_INVALID')
  }
  const candidate = isAbsolute(raw) ? resolve(raw) : resolve(root, raw)
  if (!isInside(root, candidate)) {
    throw new LocalPathError(`本地路径不在 DSH 工作区 ${root} 内：${raw}`, 'LOCAL_PATH_OUTSIDE')
  }
  return candidate
}

/**
 * Resolve an upload source: the file must exist, be a regular file, live in
 * the local workspace even after resolving symlinks, and fit the size cap.
 * @param {string} root - canonical local workspace root.
 * @param {string} input - model-supplied local path (absolute or workspace-relative).
 * @returns {Promise<string>} canonical local path to read.
 */
export async function resolveUploadSource(root, input) {
  const candidate = resolveCandidate(root, input)
  let real
  try {
    real = await realpath(candidate)
  } catch {
    throw new LocalPathError(`无法读取本地文件：${input}`, 'LOCAL_FILE_UNREADABLE')
  }
  if (!isInside(root, real)) {
    throw new LocalPathError(`本地路径经符号链接指向工作区外，已拒绝：${input}`, 'LOCAL_PATH_OUTSIDE')
  }
  const info = await stat(real).catch(() => null)
  if (info === null) throw new LocalPathError(`无法读取本地文件：${input}`, 'LOCAL_FILE_UNREADABLE')
  if (!info.isFile()) throw new LocalPathError(`本地路径不是普通文件：${input}`, 'LOCAL_NOT_FILE')
  if (info.size > LOCAL_UPLOAD_MAX_BYTES) {
    throw new LocalPathError(
      `本地文件过大（${info.size} 字节，上限 ${LOCAL_UPLOAD_MAX_BYTES} 字节）：${input}`,
      'LOCAL_FILE_TOO_LARGE',
    )
  }
  return real
}

/**
 * Resolve a download destination: only a plain file inside the local workspace
 * whose parent directory already exists; symlinked targets are refused.
 * @param {string} root - canonical local workspace root.
 * @param {string} input - model-supplied local path (absolute or workspace-relative).
 * @returns {Promise<string>} canonical local path to write.
 */
export async function resolveDownloadTarget(root, input) {
  const candidate = resolveCandidate(root, input)
  if (samePath(candidate, root)) {
    throw new LocalPathError(`本地下载目标必须是工作区内的文件路径：${input}`, 'LOCAL_PATH_INVALID')
  }
  const parent = dirname(candidate)
  const name = basename(candidate)
  if (name === '' || name === '.' || name === '..') {
    throw new LocalPathError(`本地下载目标不是文件路径：${input}`, 'LOCAL_PATH_INVALID')
  }
  let realParent
  try {
    realParent = await realpath(parent)
  } catch {
    throw new LocalPathError(`本地下载目录不存在：${parent}`, 'LOCAL_PARENT_MISSING')
  }
  if (!isInside(root, realParent)) {
    throw new LocalPathError(`本地路径经符号链接指向工作区外，已拒绝：${input}`, 'LOCAL_PATH_OUTSIDE')
  }
  const target = resolve(realParent, name)
  const existing = await lstat(target).catch((error) => {
    if (error?.code === 'ENOENT') return null
    throw new LocalPathError(`无法检查本地目标：${input}`, 'LOCAL_PATH_INVALID')
  })
  if (existing !== null) {
    if (existing.isSymbolicLink()) {
      throw new LocalPathError(`拒绝写入符号链接：${input}`, 'LOCAL_SYMLINK')
    }
    if (!existing.isFile()) {
      throw new LocalPathError(`本地下载目标不是普通文件：${input}`, 'LOCAL_NOT_FILE')
    }
    const real = await realpath(target).catch(() => null)
    if (real === null || !isInside(root, real)) {
      throw new LocalPathError(`本地路径指向工作区外，已拒绝：${input}`, 'LOCAL_PATH_OUTSIDE')
    }
  }
  return target
}
