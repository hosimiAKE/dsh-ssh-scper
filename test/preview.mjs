/**
 * Unit checks for the remote-preview classification helpers.
 * Run: node test/preview.mjs
 */
import assert from 'node:assert/strict'
import { classifyPreview, imageMimeOf, previewCapFor, PREVIEW_IMAGE_BYTES, PREVIEW_TEXT_BYTES } from '../lib/preview.js'

const results = []
function check(label, fn) {
  try {
    fn()
    results.push(true)
    console.log(`PASS  ${label}`)
  } catch (error) {
    results.push(false)
    console.log(`FAIL  ${label} -> ${error?.stack ?? error}`)
  }
}

check('UTF-8 text reports its line count', () => {
  const result = classifyPreview('/srv/app/a.txt', Buffer.from('alpha\nbeta\n'))
  assert.equal(result.kind, 'text')
  assert.equal(result.text, 'alpha\nbeta\n')
  assert.equal(result.lines, 2)
  const noTrailing = classifyPreview('/srv/app/a.txt', Buffer.from('alpha\nbeta'))
  assert.equal(noTrailing.lines, 2)
})

check('an empty file is zero text lines', () => {
  const result = classifyPreview('/srv/app/empty.txt', Buffer.alloc(0))
  assert.equal(result.kind, 'text')
  assert.equal(result.lines, 0)
})

check('a NUL byte marks a binary file', () => {
  const result = classifyPreview('/srv/app/a.bin', Buffer.from([0x61, 0x00, 0x62]))
  assert.deepEqual(result, { kind: 'binary', reason: 'binary' })
})

check('invalid UTF-8 is reported by reason', () => {
  const result = classifyPreview('/srv/app/a.dat', Buffer.from([0xff, 0xfe, 0xfd]))
  assert.deepEqual(result, { kind: 'binary', reason: 'encoding' })
})

check('raster images are classified by suffix and get their own cap', () => {
  for (const [path, mime] of [
    ['/srv/app/pixel.PNG', 'image/png'],
    ['/srv/app/photo.jpeg', 'image/jpeg'],
    ['/srv/app/anim.gif', 'image/gif'],
    ['/srv/app/loop.webp', 'image/webp'],
  ]) {
    assert.equal(imageMimeOf(path), mime)
    assert.equal(previewCapFor(path), PREVIEW_IMAGE_BYTES)
    assert.deepEqual(classifyPreview(path, Buffer.from([0x89, 0x50])), { kind: 'image', mime })
  }
  assert.equal(previewCapFor('/srv/app/readme.md'), PREVIEW_TEXT_BYTES)
})

check('SVG stays text so the markup is shown instead of rendered', () => {
  assert.equal(imageMimeOf('/srv/app/logo.svg'), undefined)
  assert.equal(classifyPreview('/srv/app/logo.svg', Buffer.from('<svg/>')).kind, 'text')
})

console.log(`\nRESULT: ${results.every(Boolean) ? 'PASS' : 'FAIL'} (${results.filter((ok) => !ok).length} failure(s))`)
if (results.some((ok) => !ok)) process.exitCode = 1
