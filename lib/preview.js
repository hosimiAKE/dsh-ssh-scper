/**
 * dsh-ssh-scper — remote file preview helpers.
 *
 * The right-Sidebar preview reads a file over SFTP and hands the browser a
 * bounded, already-classified payload. Keeping the classification pure makes
 * it testable without a connection: an image is named by extension, a UTF-8
 * text file becomes `text`, and anything else is reported as binary rather
 * than rendered as mojibake.
 */

/** Bytes of text one preview may transfer; larger files show their head. */
export const PREVIEW_TEXT_BYTES = 2 * 1024 * 1024

/** Hard cap on one image preview; an image is never truncated for display. */
export const PREVIEW_IMAGE_BYTES = 8 * 1024 * 1024

/** MIME types the viewer can draw in an `<img>` without loading a renderer. */
const IMAGE_MIME = new Map([
  ['png', 'image/png'],
  ['jpg', 'image/jpeg'],
  ['jpeg', 'image/jpeg'],
  ['gif', 'image/gif'],
  ['webp', 'image/webp'],
  ['bmp', 'image/bmp'],
  ['ico', 'image/x-icon'],
  ['avif', 'image/avif'],
])

/** Suffix of a remote path, lower-cased, or `''`. */
function suffixOf(path) {
  const name = String(path ?? '')
  const slash = name.lastIndexOf('/')
  const base = slash === -1 ? name : name.slice(slash + 1)
  const dot = base.lastIndexOf('.')
  return dot <= 0 || dot === base.length - 1 ? '' : base.slice(dot + 1).toLowerCase()
}

/**
 * The `<img>` MIME for a raster image path, or `undefined`.
 *
 * SVG is deliberately absent: it is served as source text so the preview can
 * show and select the markup, and an `<img>` would silently render it instead.
 * @param {string} path - remote file path.
 * @returns {string|undefined}
 */
export function imageMimeOf(path) {
  return IMAGE_MIME.get(suffixOf(path))
}

/**
 * Classify one bounded read.
 *
 * A NUL byte in the first 8 KiB marks a binary file even when the rest decodes;
 * invalid UTF-8 also means the viewer cannot show it faithfully. Both report
 * `kind: 'binary'` with a stable `reason`.
 * @param {string} path - remote file path, used only to name an image's MIME.
 * @param {Buffer} buffer - the file's bytes (possibly a prefix).
 * @returns {{kind:'text', text:string, lines:number}|{kind:'image', mime:string}|{kind:'binary', reason:'binary'|'encoding'}}
 */
export function classifyPreview(path, buffer) {
  const mime = imageMimeOf(path)
  if (mime !== undefined) return { kind: 'image', mime }
  if (buffer.subarray(0, 8192).includes(0)) return { kind: 'binary', reason: 'binary' }
  let text
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(buffer)
  } catch {
    return { kind: 'binary', reason: 'encoding' }
  }
  let lines = 0
  for (let index = 0; index < text.length; index += 1) {
    if (text.charCodeAt(index) === 10) lines += 1
  }
  if (text !== '' && !text.endsWith('\n')) lines += 1
  return { kind: 'text', text, lines }
}

/**
 * Resolve a preview-sized byte cap for one path.
 * @param {string} path - remote file path.
 * @returns {number} the image cap for an image, the text cap otherwise.
 */
export function previewCapFor(path) {
  return imageMimeOf(path) === undefined ? PREVIEW_TEXT_BYTES : PREVIEW_IMAGE_BYTES
}
