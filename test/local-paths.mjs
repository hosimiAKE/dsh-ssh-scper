/**
 * Local transfer boundary test for dsh-ssh-scper.
 *
 * `remote_upload` / `remote_download` must never touch anything outside the
 * session's local DSH workspace directory. These checks exercise the pure path
 * helpers directly: lexical escapes, symlink escapes, non-file sources, missing
 * parents, symlinked download targets and reserved Windows device names.
 *
 * Run: node test/local-paths.mjs
 */
import { mkdtemp, mkdir, rm, symlink, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'
import {
  LocalPathError,
  resolveDownloadTarget,
  resolveLocalWorkspace,
  resolveUploadSource,
} from '../lib/local-fs.js'

const base = await mkdtemp(join(tmpdir(), 'dsh-scper-local-'))
const workspace = join(base, 'workspace')
const outside = join(base, 'outside')
await mkdir(join(workspace, 'nested'), { recursive: true })
await mkdir(outside, { recursive: true })
await writeFile(join(workspace, 'inside.txt'), 'inside')
await writeFile(join(workspace, 'nested', 'deep.txt'), 'deep')
await writeFile(join(outside, 'secret.txt'), 'secret')

const failures = []
async function check(label, fn) {
  try {
    await fn()
    console.log(`PASS  ${label}`)
  } catch (error) {
    failures.push(label)
    console.log(`FAIL  ${label} -> ${error?.stack ?? error}`)
  }
}
/** Assert that a promise rejects with one of the given LocalPathError codes. */
async function rejectsWith(promise, codes, label) {
  await assert.rejects(promise, (error) => {
    assert.ok(error instanceof LocalPathError, `${label}: expected LocalPathError, got ${error?.name}: ${error?.message}`)
    assert.ok(codes.includes(error.code), `${label}: expected ${codes.join('/')}, got ${error.code}: ${error.message}`)
    return true
  })
}

const root = await resolveLocalWorkspace(async () => workspace)

await check('workspace root resolves to the canonical directory', () => {
  assert.equal(root, workspace)
})

await check('a missing or unusable local workspace is refused', async () => {
  await assert.rejects(() => resolveLocalWorkspace(async () => undefined), (error) => error.code === 'LOCAL_ROOT_UNAVAILABLE')
  await assert.rejects(() => resolveLocalWorkspace(async () => join(base, 'nope')), (error) => error.code === 'LOCAL_ROOT_UNAVAILABLE')
})

await check('upload accepts a file inside the workspace (absolute and relative)', async () => {
  assert.equal(await resolveUploadSource(root, join(workspace, 'inside.txt')), join(workspace, 'inside.txt'))
  assert.equal(await resolveUploadSource(root, 'nested/deep.txt'), join(workspace, 'nested', 'deep.txt'))
})

await check('upload refuses a parent-directory escape', async () => {
  await rejectsWith(resolveUploadSource(root, '../outside/secret.txt'), ['LOCAL_PATH_OUTSIDE'], '..')
  await rejectsWith(resolveUploadSource(root, join(workspace, '..', 'outside', 'secret.txt')), ['LOCAL_PATH_OUTSIDE'], 'normalized ..')
})

await check('upload refuses an absolute path outside the workspace', async () => {
  await rejectsWith(resolveUploadSource(root, join(outside, 'secret.txt')), ['LOCAL_PATH_OUTSIDE'], 'absolute')
})

await check('upload refuses a sibling directory sharing the workspace name prefix', async () => {
  const sibling = `${workspace}-evil`
  await mkdir(sibling, { recursive: true })
  await writeFile(join(sibling, 'secret.txt'), 'secret')
  await rejectsWith(resolveUploadSource(root, join(sibling, 'secret.txt')), ['LOCAL_PATH_OUTSIDE'], 'prefix sibling')
})

await check('upload refuses a directory, a missing file and an empty path', async () => {
  await rejectsWith(resolveUploadSource(root, 'nested'), ['LOCAL_NOT_FILE'], 'directory')
  await rejectsWith(resolveUploadSource(root, 'missing.txt'), ['LOCAL_FILE_UNREADABLE'], 'missing')
  await rejectsWith(resolveUploadSource(root, '   '), ['LOCAL_PATH_INVALID'], 'empty')
})

await check('upload refuses a symlink that resolves outside the workspace', async () => {
  const link = join(workspace, 'link-out')
  try {
    await symlink(join(outside, 'secret.txt'), link, 'file')
  } catch (error) {
    if (error?.code === 'EPERM' || error?.code === 'EACCES') {
      console.log('SKIP  symlink tests (cannot create symlinks in this environment)')
      return
    }
    throw error
  }
  await rejectsWith(resolveUploadSource(root, 'link-out'), ['LOCAL_PATH_OUTSIDE'], 'symlink file')
  await rejectsWith(resolveDownloadTarget(root, 'link-out'), ['LOCAL_SYMLINK'], 'symlink target')
})

await check('download accepts a destination whose parent exists inside the workspace', async () => {
  assert.equal(await resolveDownloadTarget(root, join(workspace, 'nested', 'new.txt')), join(workspace, 'nested', 'new.txt'))
  assert.equal(await resolveDownloadTarget(root, 'nested/other.txt'), join(workspace, 'nested', 'other.txt'))
})

await check('download refuses escapes, missing parents and root itself', async () => {
  await rejectsWith(resolveDownloadTarget(root, '../outside/new.txt'), ['LOCAL_PATH_OUTSIDE'], 'parent escape')
  await rejectsWith(resolveDownloadTarget(root, join(outside, 'new.txt')), ['LOCAL_PATH_OUTSIDE'], 'absolute outside')
  await rejectsWith(resolveDownloadTarget(root, 'missing-dir/new.txt'), ['LOCAL_PARENT_MISSING'], 'missing parent')
  await rejectsWith(resolveDownloadTarget(root, '.'), ['LOCAL_PATH_INVALID'], 'directory target')
})

await check('download refuses Windows reserved device names', async () => {
  if (process.platform !== 'win32') {
    console.log('SKIP  reserved device names (not Windows)')
    return
  }
  await rejectsWith(resolveDownloadTarget(root, 'nested/NUL'), ['LOCAL_PATH_INVALID'], 'NUL')
  await rejectsWith(resolveDownloadTarget(root, 'COM1.txt'), ['LOCAL_PATH_INVALID'], 'COM1.txt')
})

await check('download refuses an existing directory as the target', async () => {
  await rejectsWith(resolveDownloadTarget(root, 'nested'), ['LOCAL_NOT_FILE'], 'existing directory')
})

await rm(base, { recursive: true, force: true })

console.log(`\nRESULT: ${failures.length === 0 ? 'PASS' : 'FAIL'} (${failures.length} failure(s))`)
if (failures.length > 0) process.exitCode = 1
