/**
 * Render the plugin's Settings page and the new-workspace flow in a plain
 * Node + React environment to prove the hand-written browser bundle evaluates,
 * registers into its slots and renders without throwing. Visual verification in
 * the real DSH Web GUI still requires a browser.
 *
 * Run from a scratch directory with react/react-dom installed:
 *   node render-check.mjs
 */
import { readFileSync } from 'node:fs'
import vm from 'node:vm'
import { createRequire } from 'node:module'
import { fileURLToPath } from 'node:url'
import React from 'react'
import { renderToStaticMarkup } from 'react-dom/server'

const localRequire = createRequire(import.meta.url)
const clientPath = process.env.DSH_SSH_SCPER_CLIENT || fileURLToPath(new URL('../client.js', import.meta.url))
const source = readFileSync(clientPath, 'utf8')

let registration
const sandbox = {
  window: { __ModuleLoader__: { load(entry) { registration = entry } } },
  console,
  fetch: async () => ({ ok: true, json: async () => ({ connections: [], live: [], enabled: false, activeId: null, readOnly: false, lastError: null, workspaces: [] }) }),
  setInterval: () => 1,
  clearInterval: () => {},
  setTimeout: () => 1,
  clearTimeout: () => {},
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
}
sandbox.globalThis = sandbox
vm.createContext(sandbox)
vm.runInContext(source, sandbox, { filename: 'client.js', timeout: 5000 })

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

check('bundle registers a lazy factory with the package id', () => {
  if (registration === undefined) throw new Error('no __ModuleLoader__.load call')
  if (registration.id !== 'dsh-ssh-scper') throw new Error(`unexpected id ${registration.id}`)
  if (typeof registration.factory !== 'function') throw new Error('factory is not a function')
})

let plugin
check('factory evaluates and returns a plugin with apply()', () => {
  plugin = registration.factory((name) => {
    if (name === 'react') return React
    if (name === 'react-dom') return localRequire('react-dom')
    throw new Error(`unexpected require(${JSON.stringify(name)})`)
  })
  if (typeof plugin.apply !== 'function') throw new Error('apply missing')
  if (!Array.isArray(plugin.inject) || !plugin.inject.includes('slots')) throw new Error('inject missing slots')
  if (!plugin.inject.includes('uiWorkspace')) throw new Error('inject missing uiWorkspace')
})

const registered = new Map()
const previewTypes = []
// The three new-workspace holes are `single` slots. The shipped adaptive
// directory picker (@deepseek-ai/dsh-host-directory-picker-auto) occupies each
// of them at the default priority 0, and the real slot core
// (@deepseek-ai/dsh-client-ui-slots) throws on a second registration at the
// same priority — a throw here fails the whole client half, not one surface.
// This fake reproduces that rule so a regression is visible without a browser.
const FLOW_HOLES = [
  'conversation.hero.workspace.directoryFlow',
  'sidebar.workspaces.directoryFlow',
  'workspace.picker.directoryFlow',
]
const occupants = new Map(FLOW_HOLES.map((hole) => [hole, [{ priority: 0, registrant: 'shipped picker' }]]))
function occupy(options) {
  let list = occupants.get(options.name)
  if (list === undefined) {
    list = []
    occupants.set(options.name, list)
  }
  const priority = options.priority ?? 0
  const clash = list.find((occupant) => occupant.priority === priority)
  if (clash !== undefined) {
    throw new Error(`single slot "${options.name}" already has a registration at priority ${priority} (registered by ${clash.registrant}) — register at a different priority to shadow it (lowest renders)`)
  }
  const occupant = { priority, registrant: 'dsh-ssh-scper' }
  list.push(occupant)
  list.sort((a, b) => a.priority - b.priority)
  return () => {
    const at = list.indexOf(occupant)
    if (at !== -1) list.splice(at, 1)
  }
}
check('apply registers the settings page, the three workspace-flow holes, and the remote preview type', () => {
  const sessions = {
    list: {
      getSnapshot: () => ({ byId: {} }),
      subscribe: () => () => {},
    },
  }
  const ctx = {
    effect(fn) { fn(); return () => {} },
    on() { return () => {} },
    get(name) { return name === 'sessions' ? sessions : undefined },
    locale: {
      register() {},
      bind() { return (key) => key },
    },
    uiWorkspace: {
      pickDirectory: async () => 'C:/tmp',
      listDirectory: async () => ({ path: 'C:/tmp', entries: [], crumbs: [] }),
      createDirectory: async () => undefined,
      openWorkspace: async () => undefined,
    },
    slots: {
      inject(key, callback) {
        const result = callback()
        // A generator effect is a transactional multi-registration; running it
        // installs every yielded registration.
        if (result !== undefined && result !== null && typeof result === 'object' && typeof result.next === 'function') {
          for (const _disposer of result) {
            // Registrations install as the generator yields.
          }
        }
      },
      register(options, component) {
        const dispose = occupy(options)
        registered.set(options.name, { options, component })
        return dispose
      },
      entries: () => [],
    },
    inject(deps, callback) {
      if (Array.isArray(deps) && deps.includes('sessions') && deps.includes('sidebarRightTabs')) {
        callback({
          ...ctx,
          sessions,
          sidebarRightTabs: {
            register(definition) {
              previewTypes.push(definition)
              return () => {}
            },
          },
        })
      }
    },
  }
  plugin.apply(ctx)
  for (const name of ['settings.section', 'sidebar.right.pane.tab']) {
    if (!registered.has(name)) throw new Error(`missing registration for ${name}`)
  }
  for (const hole of FLOW_HOLES) {
    const entry = registered.get(hole)
    if (entry === undefined) throw new Error(`missing registration for ${hole}`)
    if (typeof entry.options.priority !== 'number' || entry.options.priority >= 0) {
      throw new Error(`${hole} must register below the shipped priority 0, got ${entry.options.priority}`)
    }
    const list = occupants.get(hole)
    if (list.length !== 2) throw new Error(`${hole} should hold the shipped occupant plus ours, got ${list.length}`)
    if (list[0].registrant !== 'dsh-ssh-scper') throw new Error(`${hole} leaves the shipped picker rendering`)
  }
  if (previewTypes.length !== 1) throw new Error(`expected one remote preview type, got ${previewTypes.length}`)
  const [definition] = previewTypes
  if (definition.id !== 'dsh-ssh-scper/remote-file') throw new Error(`unexpected preview id ${definition.id}`)
  if (definition.priority !== 'extension') throw new Error('remote preview must use the extension band')
  if (definition.patterns === undefined || definition.patterns.length === 0) throw new Error('remote preview must declare address patterns')
  if (definition.canOpen('dsh-resource://file/session/unknown/src/a.ts') !== false) throw new Error('remote preview claimed an unknown Session')
  if (definition.title('dsh-resource://file/session/s1/src/My%20file.ts') !== 'My file.ts') throw new Error('remote preview title is not the decoded basename')
})

check('settings page renders without throwing', () => {
  const entry = registered.get('settings.section')
  const html = renderToStaticMarkup(React.createElement(entry.component, { t: (key) => key }))
  if (html.length < 200) throw new Error('rendered output unexpectedly short')
  if (!html.includes('title')) throw new Error('page title missing from render')
  if (!html.includes('remoteWorkspaces')) throw new Error('remote workspaces section missing from render')
})

check('remote preview body renders its loading state', () => {
  const entry = registered.get('sidebar.right.pane.tab')
  if (entry === undefined) throw new Error('no sidebar.right.pane.tab registration')
  const html = renderToStaticMarkup(React.createElement(entry.component, {
    t: (key) => key,
    sessionId: 's1',
    useTabInfo: () => ({
      tab: {
        id: 'tab-1',
        contentId: 'dsh-resource://file/session/s1/src/a.ts',
        navigation: { params: undefined, revision: 0 },
      },
    }),
  }))
  if (!html.includes('previewLoading')) throw new Error('preview loading state missing from render')
  if (!html.includes('previewRefresh')) throw new Error('preview reload action missing from render')
})

check('new-workspace flow renders Local / Remote choice', () => {
  const entry = registered.get('sidebar.workspaces.directoryFlow')
  const html = renderToStaticMarkup(React.createElement(entry.component, {
    open: true,
    busy: false,
    onPicked: () => {},
    onCancel: () => {},
    onError: () => {},
    listDirectory: async () => ({ path: 'C:/tmp', entries: [], crumbs: [] }),
    createDirectory: async () => undefined,
    t: (key) => key,
  }))
  if (!html.includes('flowTitle')) throw new Error('flow title missing')
  if (!html.includes('tabLocal') || !html.includes('tabRemote')) throw new Error('local/remote tabs missing')
  if (!html.includes('localBrowseExplorer')) throw new Error('Explorer browse action missing')
  if (!html.includes('localPathGo')) throw new Error('manual path entry missing')
})

check('primary buttons use the theme-aware inverted label', () => {
  const entry = registered.get('sidebar.workspaces.directoryFlow')
  const html = renderToStaticMarkup(React.createElement(entry.component, {
    open: true,
    busy: false,
    onPicked: () => {},
    onCancel: () => {},
    onError: () => {},
    pickDirectory: async () => 'C:/tmp',
    t: (key) => key,
  }))
  if (!html.includes('--dsw-alias-label-primary-inverted')) {
    throw new Error('primary button text color is not theme-aware')
  }
  if (/background:var\(--dsw-alias-brand-primary[^"]*"[^>]*color:#fff/.test(html)) {
    throw new Error('a filled brand button still hard-codes white text')
  }
})

console.log(`\nRESULT: ${failures.length === 0 ? 'PASS' : 'FAIL'} (${failures.length} failure(s))`)
if (failures.length > 0) process.exitCode = 1
