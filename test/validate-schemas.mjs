/**
 * Validate every registered tool schema against the harness's own enforced
 * JSON-Schema subset. Runs the check inside the DSH runtime so it uses the
 * exact validator a live tool registration uses (plain Node cannot import the
 * harness package from the app.asar).
 *
 * The validator belongs to the installed harness, not to this package, so point
 * DSH_TOOLS_MODULE at it — both a path and a file:// URL work:
 *
 *   <DeepSeek Harness>/resources/app.asar/dsh/node_modules/@deepseek-ai/dsh-tools/lib/index.js
 *
 * Run (Windows):
 *   set DSH_TOOLS_MODULE=file:///C:/.../dsh-tools/lib/index.js
 *   set ELECTRON_RUN_AS_NODE=1
 *   "<DeepSeek Harness.exe>" test/validate-schemas.mjs
 */
import { createRemoteTools } from '../lib/tools.js'

const specifier = process.env.DSH_TOOLS_MODULE
if (!specifier) {
  console.error("DSH_TOOLS_MODULE is not set — point it at the installed harness's")
  console.error('@deepseek-ai/dsh-tools/lib/index.js (a file:// URL is accepted).')
  process.exit(2)
}
const { assertSupportedJsonSchema } = await import(specifier)

const tools = createRemoteTools({
  connection: () => null,
  readOnly: () => false,
  getAgentCwd: async () => undefined,
  ctx: { get: (name) => (name === 'attachments' ? {} : undefined) },
})
let failures = 0
for (const tool of tools) {
  try {
    assertSupportedJsonSchema(tool.output.schema)
    console.log(`PASS  ${tool.name} output.schema`)
  } catch (error) {
    failures += 1
    console.log(`FAIL  ${tool.name} output.schema -> ${String(error?.message ?? error)}`)
  }
}
console.log(`\nRESULT: ${tools.length - failures}/${tools.length} tool schemas accepted`)
if (failures > 0) process.exitCode = 1
