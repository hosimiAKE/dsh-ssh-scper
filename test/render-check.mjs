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
        registered.set(options.name, { options, component })
        return () => {}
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
  for (const name of ['settings.section', 'conversation.hero.workspace.directoryFlow', 'sidebar.workspaces.directoryFlow', 'workspace.picker.directoryFlow', 'sidebar.right.pane.tab']) {
    if (!registered.has(name)) throw new Error(`missing registration for ${name}`)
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
