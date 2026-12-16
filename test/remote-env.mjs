/**
 * Pure unit checks for the native remote-environment adapter: POSIX and
 * Windows path handling, SFTP spelling, shell wrappers, capability detection,
 * glob matching and the Codex-style patch utilities. No server is required.
 *
 * Run: node test/remote-env.mjs
 */
import assert from 'node:assert/strict'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { applyHunks, parsePatch } from '../lib/patch.js'
import {
  RemoteConnection,
  buildPosixScript,
  buildPowerShellScript,
  globMatcher,
  normalizePosix,
  normalizeWin,
} from '../lib/ssh.js'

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

function stubConnection(overrides = {}) {
  const connection = new RemoteConnection({ remoteRoot: '.', readOnly: false }, { localWorkspaceRoot: process.cwd() })
  Object.assign(connection, overrides)
  return connection
}

await check('POSIX path resolution stays inside the workspace', () => {
  const c = stubConnection({ platform: 'posix', remoteRoot: '/srv/app', remoteHome: '/home/dev' })
  assert.equal(normalizePosix('/srv/app/src/../lib/a.ts'), '/srv/app/lib/a.ts')
  assert.equal(c.resolvePath('src/a.ts'), '/srv/app/src/a.ts')
  assert.equal(c.resolvePath('~/notes.txt'), '/home/dev/notes.txt')
  assert.equal(c.resolvePath('/srv/app/readme.md'), '/srv/app/readme.md')
  assert.equal(c.resolvePath(join(process.cwd(), 'src', 'local.ts')), '/srv/app/src/local.ts')
  assert.throws(() => c.resolvePath('/etc/passwd'), /不在远端工作区/)
  assert.throws(() => c.resolvePath('../outside'), /不在远端工作区/)
  assert.equal(c.relativePath('/srv/app/src/a.ts'), 'src/a.ts')
  assert.equal(c.toSftpPath('/srv/app/a.ts'), '/srv/app/a.ts')
})

await check('Windows path resolution is case-insensitive and supports both SFTP spellings', () => {
  const c = stubConnection({ platform: 'windows', remoteRoot: 'C:\\srv\\app', remoteHome: 'C:\\Users\\dev' })
  assert.equal(normalizeWin('C:/srv/app/a/../b.ts'), 'C:\\srv\\app\\b.ts')
  assert.equal(c.resolvePath('src\\a.ts'), 'C:\\srv\\app\\src\\a.ts')
  assert.equal(c.resolvePath('c:/SRV/APP/src/a.ts').toLowerCase(), 'c:\\srv\\app\\src\\a.ts')
  assert.equal(c.resolvePath('/C:/srv/app/src/a.ts'), 'C:\\srv\\app\\src\\a.ts')
  assert.equal(c.resolvePath('~/notes.txt'), 'C:\\Users\\dev\\notes.txt')
  assert.equal(c.resolvePath(join(process.cwd(), 'src', 'local.ts')), 'C:\\srv\\app\\src\\local.ts')
  assert.throws(() => c.resolvePath('C:\\Windows\\System32'), /不在远端工作区/)
  assert.throws(() => c.resolvePath('/etc/passwd'), /不在远端工作区/)
  assert.throws(() => c.resolvePath('..\\outside'), /不在远端工作区/)
  assert.equal(c.relativePath('c:\\SRV\\app\\src\\a.ts'), 'src/a.ts')
  c.sftpWindowsStyle = 'plain'
  assert.equal(c.toSftpPath('C:\\srv\\app\\a.ts'), 'C:/srv/app/a.ts')
  c.sftpWindowsStyle = 'leading'
  assert.equal(c.toSftpPath('C:\\srv\\app\\a.ts'), '/C:/srv/app/a.ts')
})

await check('POSIX shell wrapper quotes cwd and command', () => {
  const script = buildPosixScript("printf 'hi'", "/srv/it's app", 'posix')
  assert.match(script, /^cd -- '\/srv\/it'\\''s app' \|\| exit 1; /)
  assert.match(script, /exec bash -c 'printf '\\''hi'\\'''/)
  const windowsBash = buildPosixScript('pwd', 'C:\\Users\\dev\\app', 'windows')
  assert.match(windowsBash, /cd -- 'C:\/Users\/dev\/app' \|\| exit 1;/)
})

await check('PowerShell script anchors cwd and preserves exit codes', () => {
  const script = buildPowerShellScript("Write-Output 'hi'", "C:\\Users\\O'Brien\\app")
  assert.match(script, /Set-Location -LiteralPath 'C:\\Users\\O''Brien\\app'/)
  assert.match(script, /Write-Output 'hi'/)
  assert.match(script, /exit \[int\]\$LASTEXITCODE/)
})

await check('POSIX pwsh runs through a BOM script uploaded via SFTP', async () => {
  const c = stubConnection()
  c.platform = 'posix'
  c.remoteRoot = '/srv/app'
  c.remoteHome = '/home/dev'
  c.bashAvailable = true
  c.loginShell = 'bash'
  c.defaultDialect = 'bash'
  c.pwshCommand = 'pwsh'
  let invocation = ''
  let script = ''
  let removed = ''
  c.execRaw = async (command) => {
    invocation = command
    return { code: 0, stdout: 'ok', stderr: '', signal: null, truncated: false }
  }
  c.writeExecutionScript = async (value) => {
    script = value
    return '/srv/app/.dsh-ssh/exec-test.ps1'
  }
  c.unlink = async (path) => { removed = path }
  await c.exec("Write-Output 'from-posix-pwsh'", { dialect: 'pwsh', cwd: '/srv/app' })
  assert.match(invocation, /^pwsh -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File '\/srv\/app\/\.dsh-ssh\/exec-test\.ps1'$/)
  assert.match(script, /Set-Location -LiteralPath '\/srv\/app'/)
  assert.match(script, /Write-Output 'from-posix-pwsh'/)
  assert.equal(removed, '/srv/app/.dsh-ssh/exec-test.ps1')
})

await check('Windows cmd login invokes PowerShell with a quoted script path', async () => {
  const c = stubConnection()
  c.platform = 'windows'
  c.remoteRoot = 'C:\\srv\\app'
  c.remoteHome = 'C:\\Users\\dev'
  c.bashAvailable = false
  c.loginShell = 'cmd'
  c.defaultDialect = 'cmd'
  c.pwshCommand = 'powershell.exe'
  let invocation = ''
  c.writeExecutionScript = async () => 'C:\\srv\\app\\.dsh-ssh\\exec-test.ps1'
  c.unlink = async () => {}
  c.execRaw = async (command) => {
    invocation = command
    return { code: 0, stdout: '', stderr: '', signal: null, truncated: false }
  }
  await c.exec("Write-Output 'cmd-login'", { dialect: 'pwsh' })
  assert.equal(invocation, 'powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "C:\\srv\\app\\.dsh-ssh\\exec-test.ps1"')
})

await check('Windows PowerShell login executes the script directly without a nested process', async () => {
  const c = stubConnection()
  c.platform = 'windows'
  c.remoteRoot = 'C:\\srv\\app'
  c.remoteHome = 'C:\\Users\\dev'
  c.bashAvailable = false
  c.loginShell = 'pwsh'
  c.defaultDialect = 'pwsh'
  c.pwshCommand = 'powershell.exe'
  let invocation = ''
  c.execRaw = async (command) => {
    invocation = command
    return { code: 0, stdout: '', stderr: '', signal: null, truncated: false }
  }
  await c.exec("Write-Output 'native-pwsh'; exit 4", { dialect: 'pwsh' })
  assert.match(invocation, /Set-Location -LiteralPath 'C:\\srv\\app'/)
  assert.match(invocation, /Write-Output 'native-pwsh'; exit 4/)
  assert.doesNotMatch(invocation, /-File/)
})

await check('POSIX platform detection discovers Linux, bash and optional pwsh', async () => {
  const c = stubConnection()
  c.execRaw = async (command) => {
    if (command === 'uname -s') return { code: 0, stdout: 'Linux\n', stderr: '', signal: null, truncated: false }
    if (command === 'command -v pwsh') return { code: 0, stdout: '/usr/bin/pwsh\n', stderr: '', signal: null, truncated: false }
    return { code: 1, stdout: '', stderr: 'not found', signal: null, truncated: false }
  }
  await c.detectPlatform()
  assert.equal(c.platform, 'posix')
  assert.equal(c.bashAvailable, true)
  assert.equal(c.loginShell, 'bash')
  await c.probePowerShellCandidates()
  assert.equal(c.pwshCommand, 'pwsh')
})

await check('glob matcher mirrors DSH basename and path-anchored semantics', () => {
  const ts = globMatcher('*.ts')
  assert.equal(ts('src/deep/a.ts'), true)
  assert.equal(ts('src/deep/a.js'), false)
  const nested = globMatcher('src/**/*.test.js')
  assert.equal(nested('src/a.test.js'), true)
  assert.equal(nested('src/deep/a.test.js'), true)
  assert.equal(nested('other/src/a.test.js'), false)
  const braces = globMatcher('*.{js,ts}')
  assert.equal(braces('a.ts'), true)
  assert.equal(braces('a.css'), false)
  const classes = globMatcher('file-[0-9].txt')
  assert.equal(classes('file-7.txt'), true)
  assert.equal(classes('file-x.txt'), false)
})

await check('remote upload adds execute permission for shebang scripts from Windows', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'dsh-scper-env-'))
  try {
    const file = join(dir, 'run.sh')
    await writeFile(file, '#!/bin/sh\necho ok\n')
    const c = stubConnection({ platform: 'posix', remoteRoot: '/srv/app' })
    let captured = null
    c.writeFile = async (_path, _content, mode) => { captured = mode }
    await c.upload(file, '/srv/app/run.sh')
    assert.notEqual(captured, undefined)
    assert.equal(captured & 0o111, 0o111)
  } finally {
    await rm(dir, { recursive: true, force: true })
  }
})

await check('Codex-style patch parser and LF hunk applier', () => {
  const operations = parsePatch('*** Begin Patch\n*** Update File: a.txt\n@@\n line1\n-old\n+new\n*** End Patch\n')
  assert.equal(operations.length, 1)
  assert.equal(operations[0].kind, 'update')
  const result = applyHunks('line1\nold\n', operations[0].hunks)
  assert.equal(result.ok, true)
  assert.equal(result.after, 'line1\nnew\n')
  assert.throws(() => parsePatch('not a patch'), /Expected '\*\*\* Begin Patch'/)
  const failed = applyHunks('other\n', operations[0].hunks)
  assert.equal(failed.ok, false)
  assert.equal(failed.failure.hunkLineNumber, 3)
})

const failed = results.filter((result) => !result.ok)
console.log(`\nRESULT: ${results.length - failed.length}/${results.length} checks passed`)
if (failed.length > 0) process.exitCode = 1
