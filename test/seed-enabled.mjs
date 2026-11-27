/**
 * Test helper: seed the plugin vault with an enabled channel to the local
 * paramiko test server, so a fresh agent can be used to verify remote tools.
 * Run with DSH_HOME pointing at the live harness home.
 */
import { readFile } from 'node:fs/promises'
import { Vault, vaultPath } from '../lib/vault.js'

const home = process.env.DSH_HOME || process.env.USERPROFILE + '\\.dsh'
const fingerprint = (await readFile(new URL('../test-ssh-server/host_key_fingerprint.txt', import.meta.url), 'utf8')).trim()
const keyPath = new URL('../test-ssh-server/client_key', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')
const vault = new Vault(vaultPath(home))
const saved = await vault.upsert({
  name: 'local test server',
  host: '127.0.0.1',
  port: 2222,
  username: 'keyuser',
  authType: 'key',
  keyPath,
  remoteRoot: '.',
  fingerprint: { algorithm: 'sha256', value: fingerprint },
})
await vault.updateState({ enabled: true, activeId: saved.id, autoConnect: true })
console.log(JSON.stringify({ home, profileId: saved.id, fingerprint }))
