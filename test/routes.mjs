/**
 * Route contract test for the dsh-ssh-scper Host half.
 *
 * Regression: the web server registers prefix routes by an absolute pathname
 * WITHOUT a trailing slash. Registering "/api/dsh-ssh-scper/" made every
 * request fall through to the SPA fallback — the "HTTP 404" the new-workspace
 * dialog showed for local paths, remote probes and saves. This test mounts the
 * real apply() against a fake webServer and speaks HTTP to its handler. The fake
 * resolves the route's `auth` rule before calling the handler, mirroring DSH
 * 0.3.0-rc.2, where Connection's `requestRejection` no longer exists and the
 * web server hands the admitted Peer to the handler.
 *
 * Run: node test/routes.mjs
 */
import { createServer, request as httpRequest } from 'node:http'
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'
import { apply } from '../index.js'

const PREFIX = '/api/dsh-ssh-scper'
const home = await mkdtemp(join(tmpdir(), 'dsh-scper-routes-'))
process.env.DSH_HOME = home
process.env.DSH_SCPER_PICK_DRYRUN = '1'

/** @type {Array<{kind:string,path:string,auth?:string,handler:Function}>} */
const routes = []
/** Services the plugin asked for; the removed `connection` gate must not be among them. */
const injectedDeps = []
/** The admitted Peer the fake web server hands to the handler; undefined = unauthenticated. */
let sessionPeer = { principal: { kind: 'owner' } }

const ctx = {
  get(name) {
    if (name === 'webServer') return ctx.webServer
    return undefined
  },
  on() {
    return () => {}
  },
  inject(deps, callback) {
    if (Array.isArray(deps)) injectedDeps.push(...deps)
    if (Array.isArray(deps) && deps.includes('webServer')) return callback(ctx)
    return () => {}
  },
  effect(factory) {
    const dispose = factory()
    return typeof dispose === 'function' ? dispose : () => {}
  },
  webServer: {
    register(route) {
      assert.equal(route.kind, 'prefix')
      routes.push(route)
      return () => {}
    },
  },
  logger: { warn() {}, info() {} },
}

apply(ctx)

/**
 * Mirror the web server's admission step for one registered route: a route's
 * `auth` rule (default `required`) is resolved before the handler runs, and an
 * unauthenticated `required` request never reaches it.
 */
function admit(route) {
  const policy = typeof route.auth === 'function' ? route.auth() : route.auth ?? 'required'
  if (policy === 'deny') return { status: 403, text: 'forbidden' }
  if (policy === 'anonymous') return { peer: undefined }
  if (sessionPeer === undefined) return { status: 503, text: 'authentication unavailable' }
  return { peer: sessionPeer }
}

const server = createServer((incoming, outgoing) => {
  const pathname = new URL(incoming.url ?? '/', 'http://127.0.0.1').pathname
  if (pathname === PREFIX || pathname.startsWith(`${PREFIX}/`)) {
    const admission = admit(routes[0])
    if (admission.status !== undefined) {
      outgoing.writeHead(admission.status, { 'cache-control': 'no-store' })
      outgoing.end(admission.text)
      return
    }
    void routes[0].handler(incoming, outgoing, admission.peer)
    return
  }
  outgoing.writeHead(404, { 'content-type': 'application/json' })
  outgoing.end(JSON.stringify({ error: `no route ${pathname}` }))
})
await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
const port = server.address().port

/** POST/GET one plugin route and decode its JSON body. */
function callRoute(pathname, options = {}) {
  return new Promise((resolve, reject) => {
    const body = options.body === undefined ? undefined : Buffer.from(JSON.stringify(options.body))
    const request = httpRequest({
      host: '127.0.0.1',
      port,
      path: pathname,
      method: options.method ?? 'GET',
      headers: {
        accept: 'application/json',
        ...(body === undefined ? {} : { 'content-type': 'application/json', 'content-length': String(body.length) }),
        ...(options.headers ?? {}),
      },
    }, (response) => {
      const chunks = []
      response.on('data', (chunk) => chunks.push(chunk))
      response.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8')
        let json
        try { json = JSON.parse(text) } catch { json = undefined }
        resolve({ status: response.statusCode, headers: response.headers, text, json })
      })
    })
    request.on('error', reject)
    if (body !== undefined) request.write(body)
    request.end()
  })
}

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

await check('route is registered without a trailing slash and requires admission', () => {
  assert.equal(routes.length, 1)
  assert.equal(routes[0].path, PREFIX)
  assert.equal(routes[0].auth, 'required')
  assert.equal(injectedDeps.includes('connection'), false)
})

await check('GET state answers 200 JSON through the plugin route', async () => {
  const response = await callRoute(`${PREFIX}/state`)
  assert.equal(response.status, 200, response.text)
  assert.equal(response.json.enabled, false)
  assert.ok(Array.isArray(response.json.connections))
})

await check('POST fs/list lists a local directory through the plugin route', async () => {
  const root = join(home, 'browse-root')
  await mkdir(join(root, 'child'), { recursive: true })
  await writeFile(join(root, 'notes.txt'), 'x')
  const response = await callRoute(`${PREFIX}/fs/list`, { method: 'POST', body: { path: root } })
  assert.equal(response.status, 200, response.text)
  assert.equal(response.json.path, root)
  assert.deepEqual(response.json.entries.map((entry) => entry.name), ['child'])
})

await check('GET preview/sessions lists no remote Session on a fresh Host', async () => {
  const response = await callRoute(`${PREFIX}/preview/sessions`)
  assert.equal(response.status, 200, response.text)
  assert.deepEqual(response.json.sessionIds, [])
})

await check('POST preview/read refuses a Session that is not remote', async () => {
  const response = await callRoute(`${PREFIX}/preview/read`, {
    method: 'POST',
    body: { sessionId: 'not-remote', path: 'src/a.ts' },
  })
  assert.equal(response.status, 400, response.text)
  assert.equal(response.json.code, 'NOT_REMOTE_SESSION')
})

await check('POST connection/save persists a connection through the plugin route', async () => {
  const response = await callRoute(`${PREFIX}/connection/save`, {
    method: 'POST',
    body: {
      name: 'route-test',
      host: '127.0.0.1',
      port: 22,
      username: 'tester',
      authType: 'password',
      password: 'route-secret',
      remoteRoot: '.',
    },
  })
  assert.equal(response.status, 200, response.text)
  assert.equal(response.json.ok, true)
  assert.equal(response.json.connection.hasPassword, true)
  assert.equal(JSON.stringify(response.json).includes('route-secret'), false)
  const state = await callRoute(`${PREFIX}/state`)
  assert.ok(state.json.connections.some((connection) => connection.name === 'route-test'))
})

if (process.platform === 'win32') {
  await check('POST fs/pick-file reaches the bundled native chooser helper', async () => {
    const response = await callRoute(`${PREFIX}/fs/pick-file`, { method: 'POST', body: {} })
    assert.equal(response.status, 200, response.text)
    assert.equal(response.json.ok, true)
    assert.equal(response.json.path, 'DSH_SCPER_PICK_DRYRUN_OK')
  })
} else {
  await check('POST fs/pick-file refuses a platform without the native chooser', async () => {
    const response = await callRoute(`${PREFIX}/fs/pick-file`, { method: 'POST', body: {} })
    assert.equal(response.status, 400)
    assert.equal(response.json.code, 'PICK_UNSUPPORTED')
  })
}

await check('an unknown plugin action answers 404 JSON, not an HTML fallback', async () => {
  const response = await callRoute(`${PREFIX}/not-a-route`)
  assert.equal(response.status, 404)
  assert.match(response.json.error, /no route/)
})

await check('a cross-origin caller is refused', async () => {
  const response = await callRoute(`${PREFIX}/state`, { headers: { origin: 'http://evil.example' } })
  assert.equal(response.status, 403)
})

await check('an unauthenticated caller is refused before the handler runs', async () => {
  sessionPeer = undefined
  try {
    const read = await callRoute(`${PREFIX}/state`)
    assert.equal(read.status, 503, read.text)
    assert.equal(read.text, 'authentication unavailable')
    const write = await callRoute(`${PREFIX}/connection/save`, { method: 'POST', body: { host: 'evil.example' } })
    assert.equal(write.status, 503, write.text)
  } finally {
    sessionPeer = { principal: { kind: 'owner' } }
  }
})

await check('a non-owner Peer is refused by the owner gate', async () => {
  sessionPeer = { principal: { kind: 'viewer' } }
  try {
    const read = await callRoute(`${PREFIX}/state`)
    assert.equal(read.status, 403, read.text)
    assert.equal(read.json.error, 'forbidden')
    const write = await callRoute(`${PREFIX}/connection/save`, { method: 'POST', body: { host: 'evil.example' } })
    assert.equal(write.status, 403, write.text)
  } finally {
    sessionPeer = { principal: { kind: 'owner' } }
  }
})

await check('the bare prefix is not treated as an action', async () => {
  const response = await callRoute(PREFIX)
  assert.equal(response.status, 404)
  assert.match(response.json.error, /no route/)
})

server.close()
await rm(home, { recursive: true, force: true })

console.log(`\nRESULT: ${failures.length === 0 ? 'PASS' : 'FAIL'} (${failures.length} failure(s))`)
if (failures.length > 0) process.exitCode = 1
