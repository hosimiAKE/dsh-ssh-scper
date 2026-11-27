/**
 * Routing test for the remote file preview, without a browser.
 *
 * The right-Sidebar tab type may claim a Session file address only when that
 * Session belongs to a remote workspace — either because its cwd is a bound
 * placeholder or because the Host half registered the Session on the legacy
 * global channel. This test drives the real client factory against a fake
 * loader, Session catalog and plugin HTTP routes.
 *
 * Run: node test/preview-routing.mjs
 */
import { readFileSync } from 'node:fs'
import vm from 'node:vm'

const clientPath = process.env.DSH_SSH_SCPER_CLIENT || new URL('../client.js', import.meta.url)
const source = readFileSync(clientPath, 'utf8')

const REMOTE_PLACEHOLDER = 'C:\\Users\\tester\\.dsh\\dsh-ssh-scper\\workspaces\\remote-abc'
const args = process.argv.slice(2)
const hostSessionIds = args.includes('--host-session') ? ['s-global'] : []

let registration
const sessions = {
  list: {
    getSnapshot: () => ({
      byId: {
        's-remote': { cwd: REMOTE_PLACEHOLDER },
        's-local': { cwd: 'C:\\Users\\tester\\project' },
        's-global': { cwd: 'C:\\Users\\tester\\legacy' },
      },
    }),
    subscribe: () => () => {},
  },
}

/** Answer the two routing GETs with one remote Workspace and the Host's set. */
async function fakeFetch(url) {
  if (String(url).includes('workspace/list')) {
    return {
      ok: true,
      json: async () => ({
        ok: true,
        workspaces: [{ workspaceId: 'ws-remote', localPath: REMOTE_PLACEHOLDER, remoteRoot: '/srv/app', connectionId: 'c1' }],
      }),
    }
  }
  if (String(url).includes('preview/sessions')) {
    return { ok: true, json: async () => ({ ok: true, sessionIds: hostSessionIds }) }
  }
  return { ok: true, json: async () => ({ connections: [], live: [], enabled: false, activeId: null, workspaces: [] }) }
}

const React = {
  createElement: () => null,
  Fragment: 'fragment',
  useState: (value) => [typeof value === 'function' ? value() : value, () => {}],
  useEffect: () => {},
  useMemo: (factory) => factory(),
  useRef: (value) => ({ current: value }),
  useCallback: (callback) => callback,
}

const sandbox = {
  window: { __ModuleLoader__: { load(entry) { registration = entry } } },
  console,
  fetch: fakeFetch,
  setInterval: () => 1,
  clearInterval: () => {},
  setTimeout,
  clearTimeout,
  confirm: () => false,
  URL,
  JSON,
  Date,
  Math,
  Number,
  String,
  Object,
  Array,
  Error,
  Promise,
  Boolean,
  Buffer,
  AbortController,
  navigator: { clipboard: { writeText: async () => {} } },
}
sandbox.globalThis = sandbox
vm.createContext(sandbox)
vm.runInContext(source, sandbox, { filename: 'client.js', timeout: 5000 })

let definition
const registeredSlots = []
const plugin = registration.factory((name) => {
  if (name === 'react') return React
  throw new Error(`unexpected require(${JSON.stringify(name)})`)
})

const ctx = {
  effect(fn) { fn(); return () => {} },
  on() { return () => {} },
  get(name) { return name === 'sessions' ? sessions : undefined },
  locale: { register() {}, bind() { return (key) => key } },
  uiWorkspace: { openWorkspace: async () => {} },
  slots: {
    inject(_key, callback) { callback() },
    register(options) { registeredSlots.push(options); return () => {} },
    entries: () => [],
  },
  inject(deps, callback) {
    if (Array.isArray(deps) && deps.includes('sessions') && deps.includes('sidebarRightTabs')) {
      callback({
        ...ctx,
        sessions,
        sidebarRightTabs: {
          register(candidate) { definition = candidate; return () => {} },
        },
      })
    }
  },
}

plugin.apply(ctx)
// refreshRouting() is fire-and-forget at apply; give its fake fetch a turn.
await new Promise((resolve) => setTimeout(resolve, 20))

const failures = []
function check(label, fn) {
  try {
    fn()
    console.log(`PASS  ${label}`)
  } catch (error) {
    failures.push(label)
    console.log(`FAIL  ${label} -> ${error?.stack ?? error}`)
  }
}

check('the tab type registers with the right-Sidebar registry', () => {
  if (definition === undefined) throw new Error('no sidebarRightTabs.register call')
  if (definition.id !== 'dsh-ssh-scper/remote-file') throw new Error(`unexpected id ${definition.id}`)
  if (definition.priority !== 'extension') throw new Error('must outrank the fallback preview')
})

check('a bound remote-workspace Session claims its file addresses', () => {
  const address = 'dsh-resource://file/session/s-remote/src/app.ts'
  if (definition.canOpen(address) !== true) throw new Error('bound remote Session was not claimed')
})

check('the legacy global channel Session claims its file addresses', () => {
  const address = 'dsh-resource://file/session/s-global/notes.txt'
  const expected = hostSessionIds.includes('s-global')
  if (definition.canOpen(address) !== expected) {
    throw new Error(`legacy Session claim was ${definition.canOpen(address)}, expected ${expected}`)
  }
})

check('a local Session and an unknown Session are left to the built-in preview', () => {
  for (const address of [
    'dsh-resource://file/session/s-local/src/app.ts',
    'dsh-resource://file/session/s-unknown/src/app.ts',
    'dsh-resource://file/absolute/home/tester/app.ts',
    'not-an-address',
  ]) {
    if (definition.canOpen(address) !== false) throw new Error(`unexpected claim for ${address}`)
  }
})

check('the body registers under the definition id in the tab seat', () => {
  const body = registeredSlots.find((entry) => entry.name === 'sidebar.right.pane.tab')
  if (body === undefined) throw new Error('no sidebar.right.pane.tab registration')
  if (body.key !== 'dsh-ssh-scper/remote-file') throw new Error(`unexpected body key ${body.key}`)
  if (body.locale !== 'sshScper') throw new Error('body must use the plugin locale namespace')
})

console.log(`\nRESULT: ${failures.length === 0 ? 'PASS' : 'FAIL'} (${failures.length} failure(s))`)
if (failures.length > 0) process.exitCode = 1
