/**
 * dsh-ssh-scper — model-facing tools.
 *
 * These definitions sit in the same names the shipped filesystem/shell tools
 * use (`read`, `write`, `edit`, `grep`, `glob`, `bash`) and are registered on
 * each new agent's scoped context while a remote channel is active, so they
 * shadow the local variants for that agent only. The model therefore keeps its
 * familiar tool catalog while every operation actually runs on the SSH host.
 *
 * Formats and limits follow the shipped tools so results render and read the
 * same way: line-numbered read windows, the `<path>/<type>/<content>` envelope,
 * `Line N:` grep rows, modification-ordered glob paths, and the bash
 * stdout/[stderr]/exit-marker layout.
 */

import {
  LocalPathError,
  resolveDownloadTarget,
  resolveLocalWorkspace,
  resolveUploadSource,
} from './local-fs.js'

const READ_LIMIT = 2000
const READ_MAX_LINE_LENGTH = 2000
const READ_MAX_BYTES = 50 * 1024
const READ_FILE_MAX_BYTES = 8 * 1024 * 1024
const GREP_MAX_MATCHES = 250
const GREP_MAX_LINE_BYTES = 2000
const GREP_RAW_LIMIT = 5000
const GLOB_MAX_RESULTS = 100
const SHELL_DEFAULT_TIMEOUT_MS = 120_000
const SHELL_MAX_TIMEOUT_MS = 600_000
const SHELL_STREAM_BYTES = 64 * 1024
const DIFF_BASIS_MAX_BYTES = 10 * 1024 * 1024

/** A user-facing tool argument failure, matching the shipped message style. */
class ArgsError extends Error {
  /**
   * @param {string[]} violations - one or more argument violations.
   */
  constructor(violations) {
    super(`invalid arguments: ${violations.join('; ')}`)
    this.name = 'ArgsError'
    this.code = 'INVALID_ARGS'
  }
}

/** `Error: <message>` is produced by the executor; keep messages plain. */
function fail(message, code = 'REMOTE_TOOL_FAILED') {
  const error = new Error(message)
  error.code = code
  return error
}

/** Assert a positive integer argument. */
function positiveInteger(value, name) {
  if (typeof value !== 'number' || !Number.isFinite(value) || !Number.isInteger(value) || value < 1) {
    throw new ArgsError([`${name} must be a positive integer`])
  }
  return value
}

/** Render a long line preview the way the shipped grep tool does. */
function previewLine(line, maxBytes = GREP_MAX_LINE_BYTES) {
  const buffer = Buffer.from(String(line), 'utf8')
  if (buffer.length <= maxBytes) return String(line)
  let cut = maxBytes
  while (cut > 0 && (buffer[cut] & 0xc0) === 0x80) cut -= 1
  return `${buffer.subarray(0, cut).toString('utf8')} (line truncated)`
}

/** Relative display path: absolute paths under the workspace become relative. */
function relativeDisplay(absolutePath, root) {
  const normalizedPath = String(absolutePath).replace(/\\/g, '/')
  const prefix = String(root).replace(/\\/g, '/').replace(/\/+$/, '')
  if (normalizedPath === prefix) return '.'
  return normalizedPath.startsWith(`${prefix}/`) ? normalizedPath.slice(prefix.length + 1) : normalizedPath
}

/** Split text into lines the way the read tool does (trailing CR stripped). */
function splitLines(text) {
  if (text === '') return []
  const raw = text.split('\n')
  if (raw.length > 0 && raw[raw.length - 1] === '') raw.pop()
  return raw.map((line) => (line.endsWith('\r') ? line.slice(0, -1) : line))
}

/** Build the read line window with the shipped byte/line/line-length caps. */
function buildReadWindow(text, offset, limit) {
  const all = splitLines(text)
  const totalLines = all.length
  const lines = []
  let bytes = 0
  let truncatedByBytes = false
  for (let index = 0; index < all.length; index += 1) {
    const number = index + 1
    if (number < offset || number >= offset + limit) continue
    let line = all[index]
    if (line.length > READ_MAX_LINE_LENGTH) {
      line = `${line.substring(0, READ_MAX_LINE_LENGTH)}... (line truncated to ${READ_MAX_LINE_LENGTH} chars)`
    }
    const size = Buffer.byteLength(line, 'utf8') + (lines.length > 0 ? 1 : 0)
    if (bytes + size > READ_MAX_BYTES) {
      truncatedByBytes = true
      break
    }
    bytes += size
    lines.push({ number, text: line })
  }
  return { lines, totalLines, truncatedByBytes }
}

/** Format one read result exactly like the shipped renderer. */
function formatReadOutput(displayPath, outcome) {
  const endLine = outcome.lines.at(-1)?.number ?? Math.max(0, outcome.offset - 1)
  let footer
  if (outcome.truncatedByBytes) {
    footer = `(Output capped. Showing lines ${outcome.offset}-${endLine}. Use offset=${endLine + 1} to continue.)`
  } else if (endLine < outcome.totalLines) {
    footer = `(Showing lines ${outcome.offset}-${endLine} of ${outcome.totalLines}. Use offset=${endLine + 1} to continue.)`
  } else {
    footer = `(End of file - total ${outcome.totalLines} lines)`
  }
  const body = outcome.lines.length > 0
    ? `${outcome.lines.map((line) => `${line.number}: ${line.text}`).join('\n')}\n\n${footer}`
    : footer
  return `<path>${displayPath}</path>\n<type>file</type>\n<content>\n${body}\n</content>`
}

/** Format one write acknowledgement. */
function formatWriteOutput(displayPath, operation) {
  const verb = operation === 'create' ? 'Created' : 'Updated'
  return `<path>${displayPath}</path>\n<type>file</type>\n<content>\n${verb} file\n</content>`
}

/** Format a shell result using the shipped markers. */
function formatShellOutput(result) {
  const streamText = (output) => {
    if (!output.truncated) return output.text
    return `${output.text}\n[output truncated; full output: (unavailable)]`
  }
  let body = streamText(result.stdout)
  const err = streamText(result.stderr)
  if (err.length > 0) {
    if (body.length > 0 && !body.endsWith('\n')) body += '\n'
    body += `[stderr]\n${err}`
  }
  if (body.length === 0) body = '(no output)'
  const markers = []
  if (result.timedOut) markers.push(`[timed out after ${result.timeoutMs}ms]`)
  if (result.signal !== null) markers.push(`[killed by signal: ${result.signal}]`)
  else if (result.timedOut) markers.push(`[exit code: ${result.exitCode ?? 143}]`)
  else if (result.exitCode !== 0) markers.push(`[exit code: ${result.exitCode}]`)
  if (markers.length === 0) return body
  if (!body.endsWith('\n')) body += '\n'
  return body + markers.join('\n')
}

/** Detect the dominant line ending of a text. */
function detectEol(text) {
  const crlf = (text.match(/\r\n/g) ?? []).length
  if (crlf === 0) return '\n'
  return crlf >= (text.match(/(?<!\r)\n/g) ?? []).length ? '\r\n' : '\n'
}

/**
 * Build the tool set bound to one live remote channel.
 *
 * @param {object} deps - {connection(): RemoteConnection|null, ctx, getAgentCwd(exec): Promise<string|undefined>, labels}
 * @returns {import('@deepseek-ai/dsh-tools').ToolDefinition[]} normalized tool definitions
 */
export function createRemoteTools(deps) {
  const connection = async () => {
    const live = await deps.connection()
    if (live === null) throw fail('远端工作区尚未连接。请先在「设置 > SSH / SCP-er」连接一个主机。', 'REMOTE_NOT_CONNECTED')
    return live
  }
  const readOnly = () => (typeof deps.readOnly === 'function' ? deps.readOnly() : false)

  /** Resolve a model-supplied path into the remote workspace namespace. */
  const resolvePath = async (exec, input) => {
    const remote = await connection()
    const localRoot = exec.agent === undefined ? undefined : await deps.getAgentCwd(exec.agent, exec.signal)
    return remote.resolvePath(input, { localRoot })
  }

  /**
   * The one local directory this session may read from / write to through the
   * transfer tools: the DSH session workspace (the local placeholder for a
   * remote-workspace session). Anything outside it is refused before touching
   * the filesystem, so a prompt-injected remote workspace cannot turn the
   * transfer tools into an arbitrary local file read/write primitive.
   */
  const resolveLocalPath = async (exec, input, direction) => {
    let root
    try {
      root = await resolveLocalWorkspace(deps.getAgentCwd, exec.agent, exec.signal)
    } catch (error) {
      if (error instanceof LocalPathError) throw fail(error.message, error.code)
      throw error
    }
    try {
      return direction === 'upload'
        ? await resolveUploadSource(root, input)
        : await resolveDownloadTarget(root, input)
    } catch (error) {
      if (error instanceof LocalPathError) throw fail(error.message, error.code)
      throw error
    }
  }

  /** Read a remote text file, rejecting binary content like the shipped backend. */
  const readTextFile = async (path) => {
    const remote = await connection()
    const { buffer, stat } = await remote.readFile(path, READ_FILE_MAX_BYTES)
    if (buffer.subarray(0, 8192).includes(0)) throw fail(`cannot read "${path}": binary file`, 'FS_NOT_TEXT')
    try {
      return { text: new TextDecoder('utf-8', { fatal: true }).decode(buffer), stat }
    } catch {
      throw fail(`cannot read "${path}": invalid UTF-8 text`, 'FS_NOT_TEXT')
    }
  }

  const text = (value) => ({ schema: { type: 'string' }, render: (_args, rendered) => [{ type: 'text', text: String(rendered) }] })
  const tools = []

  tools.push({
    name: 'read',
    description: 'Read a UTF-8 text file and return line-numbered content.',
    parameters: {
      type: 'object',
      properties: {
        file_path: { type: 'string', description: 'Path to read, resolved in the remote workspace.' },
        offset: { type: 'number', description: '1-based first line to return. Defaults to 1.' },
        limit: { type: 'number', description: `Maximum number of lines to return. Defaults to ${READ_LIMIT}.` },
      },
      required: ['file_path'],
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          path: { type: 'string' },
          offset: { type: 'integer' },
          lines: {
            type: 'array',
            items: {
              type: 'object',
              additionalProperties: false,
              properties: {
                number: { type: 'integer' },
                text: { type: 'string' },
              },
              required: ['number', 'text'],
            },
          },
          totalLines: { type: 'integer' },
        },
        required: ['path', 'offset', 'lines', 'totalLines'],
      },
      render: (args, value) => [{
        type: 'text',
        text: formatReadOutput(value.path, {
          offset: value.offset,
          lines: value.lines,
          totalLines: value.totalLines,
          truncatedByBytes: value.lines.length < Math.min(Number(args.limit ?? READ_LIMIT), READ_LIMIT)
            && (value.lines.at(-1)?.number ?? value.offset - 1) < value.totalLines,
        }),
      }],
      presentationMeta: (_args, value) => ({ ...value }),
    },
    async execute(args, exec) {
      if (typeof args.file_path !== 'string' || args.file_path.trim() === '') throw new ArgsError(['file_path must be a non-empty string'])
      const offset = args.offset === undefined ? 1 : positiveInteger(args.offset, 'offset')
      const limit = args.limit === undefined ? READ_LIMIT : positiveInteger(args.limit, 'limit')
      if (limit > READ_LIMIT) throw new ArgsError([`limit must be less than or equal to ${READ_LIMIT}`])
      const path = await resolvePath(exec, args.file_path)
      const remote = await connection()
      const stat = await remote.sftpStat(path).catch(() => null)
      if (stat === null) throw fail(`cannot read "${path}": not found`, 'FS_NOT_FOUND')
      if (stat.type === 'directory') throw fail(`cannot read "${path}": not a regular file`, 'FS_NOT_REGULAR_FILE')
      const { text: content } = await readTextFile(path)
      const window = buildReadWindow(content, offset, limit)
      if (!window.truncatedByBytes && offset > window.totalLines && !(window.totalLines === 0 && offset === 1)) {
        throw fail(`offset ${offset} is out of range for "${path}" (${window.totalLines} lines)`, 'FS_NOT_FOUND')
      }
      return { path, offset, lines: window.lines, totalLines: window.totalLines }
    },
  })

  if (!readOnly()) {
    tools.push({
      name: 'write',
    description: 'Create or fully replace a UTF-8 text file.',
    parameters: {
      type: 'object',
      properties: {
        file_path: { type: 'string', description: 'Path to write, resolved in the remote workspace. Provide `file_path` before `content` in the arguments.' },
        content: { type: 'string', description: 'Full UTF-8 text content to write.' },
      },
      required: ['file_path', 'content'],
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          path: { type: 'string' },
          operation: { type: 'string', enum: ['create', 'update'] },
          before: { oneOf: [{ type: 'string' }, { type: 'null' }] },
          after: { type: 'string' },
        },
        required: ['path', 'operation', 'before', 'after'],
      },
      render: (_args, value) => [{ type: 'text', text: formatWriteOutput(value.path, value.operation) }],
      presentationMeta: (_args, value) => ({ operation: value.operation, path: value.path }),
    },
    async execute(args, exec) {
      if (typeof args.file_path !== 'string' || args.file_path.trim() === '') throw new ArgsError(['file_path must be a non-empty string'])
      if (typeof args.content !== 'string') throw new ArgsError(['content must be a string'])
      const path = await resolvePath(exec, args.file_path)
      const remote = await connection()
      const stat = await remote.sftpStat(path).catch(() => null)
      let before = null
      let operation = 'create'
      if (stat !== null) {
        operation = 'update'
        if (stat.type === 'directory') throw fail(`cannot write "${path}": is a directory`, 'FS_NOT_REGULAR_FILE')
        if (stat.size <= DIFF_BASIS_MAX_BYTES) {
          try {
            before = (await readTextFile(path)).text
          } catch {
            before = null
          }
        }
      }
      const normalized = String(args.content).replace(/\r\n/g, '\n')
      await remote.writeFile(path, Buffer.from(args.content, 'utf8'), stat?.mode)
      return { path, operation, before, after: normalized }
    },
  })

  tools.push({
    name: 'edit',
    description: 'Edit an existing UTF-8 text file by replacing literal text.',
    parameters: {
      type: 'object',
      properties: {
        file_path: { type: 'string', description: 'Path to edit, resolved in the remote workspace. Provide `file_path` before `old_string` and `new_string` in the arguments.' },
        old_string: { type: 'string', description: 'Literal text to replace.' },
        new_string: { type: 'string', description: 'Literal replacement text. Use an empty string to delete the match.' },
        replace_all: { type: 'boolean', description: 'Replace all matches. Defaults to false; when false, old_string must appear exactly once.' },
      },
      required: ['file_path', 'old_string', 'new_string'],
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          path: { type: 'string' },
          before: { type: 'string' },
          after: { type: 'string' },
        },
        required: ['path', 'before', 'after'],
      },
      render: (args, value) => [{
        type: 'text',
        text: args.replace_all === true
          ? `The file ${value.path} has been updated. All occurrences were successfully replaced.`
          : `The file ${value.path} has been updated successfully.`,
      }],
      presentationMeta: (_args, value) => ({ path: value.path }),
    },
    async execute(args, exec) {
      const violations = []
      if (typeof args.file_path !== 'string' || args.file_path.trim() === '') violations.push('file_path must be a non-empty string')
      if (typeof args.old_string !== 'string' || args.old_string.length === 0) violations.push('old_string must be a non-empty string')
      if (typeof args.new_string !== 'string') violations.push('new_string must be a string')
      if (violations.length > 0) throw new ArgsError(violations)
      if (args.old_string === args.new_string) throw new ArgsError(['old_string and new_string must differ'])
      const path = await resolvePath(exec, args.file_path)
      const remote = await connection()
      const stat = await remote.sftpStat(path).catch(() => null)
      if (stat === null) throw fail(`cannot edit "${path}": not found`, 'FS_NOT_FOUND')
      if (stat.type !== 'file') throw fail(`cannot edit "${path}": not a regular file`, 'FS_NOT_REGULAR_FILE')
      const { text: original } = await readTextFile(path)
      const eol = detectEol(original)
      const before = original.replace(/\r\n/g, '\n')
      const oldString = args.old_string.replace(/\r\n/g, '\n')
      const newString = args.new_string.replace(/\r\n/g, '\n')
      const occurrences = before.split(oldString).length - 1
      if (occurrences === 0) throw fail(`old_string was not found in "${path}"`, 'FS_EDIT_NOT_FOUND')
      if (args.replace_all !== true && occurrences > 1) {
        throw fail(`old_string matched ${occurrences} times in "${path}"; provide a more specific old_string or set replace_all to true`, 'FS_AMBIGUOUS_EDIT')
      }
      const after = args.replace_all === true
        ? before.split(oldString).join(newString)
        : before.replace(oldString, newString)
      const restored = eol === '\r\n' ? after.replace(/\n/g, '\r\n') : after
      await remote.writeFile(path, Buffer.from(restored, 'utf8'), stat.mode)
      return { path, before, after }
    },
  })
  }

  tools.push({
    name: 'grep',
    description: 'Search remote file contents with a ripgrep regular expression. Returns matching lines with line numbers, grouped by file. '
      + `Returns up to ${GREP_MAX_MATCHES} matches; a larger result reports that the complete match list could not be saved.`,
    parameters: {
      type: 'object',
      properties: {
        pattern: { type: 'string', description: 'Regular expression to search for (ripgrep syntax).' },
        path: { type: 'string', description: 'File or directory to search on the remote host. Defaults to the workspace root; a relative path resolves against it.' },
        include: { type: 'string', description: 'One glob filter for which files to search (e.g. "*.ts", "*.{js,jsx}"). Not a list; negation is not supported.' },
      },
      required: ['pattern'],
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          matches: {
            type: 'array',
            items: {
              type: 'object',
              additionalProperties: false,
              properties: {
                path: { type: 'string' },
                lineNumber: { type: 'integer' },
                line: { type: 'string' },
              },
              required: ['path', 'lineNumber', 'line'],
            },
          },
        },
        required: ['matches'],
      },
      render: (_args, value) => {
        const all = value.matches ?? []
        if (all.length === 0) return [{ type: 'text', text: 'No matches found' }]
        const kept = all.slice(0, GREP_MAX_MATCHES)
        const byFile = new Map()
        for (const match of kept) {
          if (!byFile.has(match.path)) byFile.set(match.path, [])
          byFile.get(match.path).push(match)
        }
        const body = [...byFile].map(([path, group]) => `${path}\n${group.map((m) => `Line ${m.lineNumber}: ${previewLine(m.line)}`).join('\n')}`).join('\n\n')
        if (all.length <= GREP_MAX_MATCHES) {
          const noun = all.length === 1 ? 'match' : 'matches'
          return [{ type: 'text', text: `Found ${all.length} ${noun}\n\n${body}` }]
        }
        return [{
          type: 'text',
          text: `Found ${GREP_MAX_MATCHES} of ${all.length} matches\n\n${body}\n\n(The complete result could not be saved; narrow pattern, path, or include to see more.)`,
        }]
      },
      presentationMeta: (_args, value) => ({ shape: 'matches', total: (value.matches ?? []).length }),
    },
    async execute(args, exec) {
      if (typeof args.pattern !== 'string' || args.pattern.length === 0) throw new ArgsError(['pattern must be a non-empty string'])
      if (args.path !== undefined && (typeof args.path !== 'string' || args.path.trim().length === 0)) throw new ArgsError(['path must be a non-empty string when given'])
      let include = args.include === '' ? undefined : args.include
      if (include !== undefined) {
        if (typeof include !== 'string' || include.trim().length === 0) throw new ArgsError(['include must be a non-empty glob when given'])
        if (include.startsWith('!')) throw new ArgsError(['include must be a positive glob filter; negated patterns ("!…") are not supported'])
      }
      const remote = await connection()
      const base = await resolvePath(exec, args.path ?? '.')
      const result = await remote.grep({
        pattern: args.pattern,
        path: base,
        include,
        caseInsensitive: false,
        fixed: false,
        outputMode: 'content',
        maxMatches: GREP_RAW_LIMIT,
      })
      const matches = (result.matches ?? []).map((match) => ({
        path: relativeDisplay(match.path, remote.remoteRoot),
        lineNumber: Number(match.line),
        line: match.text,
      }))
      return { matches }
    },
  })

  tools.push({
    name: 'glob',
    description: 'Find remote files, not directories, whose paths match a glob pattern, including hidden and ignored files. '
      + `Returns up to ${GLOB_MAX_RESULTS} paths in modification-time order; a larger result keeps the first paths and reports that the complete list could not be saved.`,
    parameters: {
      type: 'object',
      properties: {
        pattern: {
          type: 'string',
          description: 'Glob pattern to match file paths against (e.g. "**/*.ts", "src/**/*.test.js"). A pattern with no "/" matches the basename at any depth, so "*" and "*.ts" both search the whole tree; include a separator to anchor the depth.',
        },
        path: { type: 'string', description: 'Directory to search in on the remote host. Defaults to the workspace root; a relative path resolves against it.' },
      },
      required: ['pattern'],
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          root: { type: 'string' },
          paths: { type: 'array', items: { type: 'string' } },
        },
        required: ['root', 'paths'],
      },
      render: (_args, value) => {
        const paths = value.paths ?? []
        if (paths.length === 0) return [{ type: 'text', text: 'No files found' }]
        if (paths.length <= GLOB_MAX_RESULTS) return [{ type: 'text', text: paths.join('\n') }]
        const page = paths.slice(0, GLOB_MAX_RESULTS)
        return [{
          type: 'text',
          text: `${page.join('\n')}\n\n(Showing ${page.length} of ${paths.length} paths. The complete result could not be saved; narrow pattern or path to see more.)`,
        }]
      },
      presentationMeta: (_args, value) => ({ shape: 'paths', total: (value.paths ?? []).length }),
    },
    async execute(args, exec) {
      if (typeof args.pattern !== 'string' || args.pattern.trim().length === 0) throw new ArgsError(['pattern must be a non-empty string'])
      if (args.path !== undefined && (typeof args.path !== 'string' || args.path.trim().length === 0)) throw new ArgsError(['path must be a non-empty string when given'])
      const remote = await connection()
      const base = await resolvePath(exec, args.path ?? '.')
      const files = await remote.globFiles({
        path: base,
        pattern: args.pattern,
        hidden: true,
        maxResults: GREP_RAW_LIMIT,
      })
      const paths = files
        .map((file) => ({ ...file, relative: relativeDisplay(file.path, remote.remoteRoot) }))
        .sort((a, b) => (b.mtime ?? 0) - (a.mtime ?? 0))
        .map((file) => file.relative)
      return { root: args.path === undefined ? '.' : relativeDisplay(base, remote.remoteRoot) || '.', paths }
    },
  })

  if (!readOnly()) {
    tools.push({
      name: 'bash',
      description: 'Execute a bash command on the remote host (`bash -c`) and return its stdout/stderr. '
        + 'Each call runs in a fresh shell; pass `workdir` instead of using `cd`. '
        + 'The working directory defaults to the remote workspace root. '
        + 'Long output is truncated to its tail. Provide `description` before `command` in the arguments. '
        + 'Before any delete or move, verify the resolved absolute target path is the intended one; never run it against a computed path you have not checked.',
      parameters: {
        type: 'object',
        properties: {
          description: {
            type: 'string',
            description: 'Clear, concise description of what this command does in active voice, 5-10 words (shown in the UI). Examples: "ls" → "List files in current directory"; "git status" → "Show working tree status".',
          },
          command: { type: 'string', description: 'The bash command to execute.' },
          timeoutMs: {
            type: 'number',
            description: 'Timeout in milliseconds. The executor applies its configured default and cap, and kills the command on expiry.',
          },
          workdir: { type: 'string', description: 'Working directory for this command. Defaults to the remote workspace root; a relative path is resolved against it.' },
        },
        required: ['description', 'command'],
      },
      output: {
        schema: {
          type: 'object',
          additionalProperties: false,
          properties: {
            kind: { type: 'string', const: 'foreground' },
            cwd: { type: 'string' },
            exitCode: { oneOf: [{ type: 'integer' }, { type: 'null' }] },
            signal: { oneOf: [{ type: 'string' }, { type: 'null' }] },
            timedOut: { type: 'boolean' },
            aborted: { type: 'boolean' },
            timeoutMs: { type: 'number' },
            stdout: {
              type: 'object',
              additionalProperties: false,
              properties: {
                text: { type: 'string' },
                truncated: { type: 'boolean' },
              },
              required: ['text', 'truncated'],
            },
            stderr: {
              type: 'object',
              additionalProperties: false,
              properties: {
                text: { type: 'string' },
                truncated: { type: 'boolean' },
              },
              required: ['text', 'truncated'],
            },
          },
          required: ['kind', 'cwd', 'exitCode', 'signal', 'timedOut', 'aborted', 'timeoutMs', 'stdout', 'stderr'],
        },
        render: (_args, value) => [{ type: 'text', text: formatShellOutput(value) }],
        presentationMeta: (_args, value) => ({ cwd: value.cwd }),
      },
      async execute(args, exec) {
        const violations = []
        if (typeof args.command !== 'string' || args.command.trim().length === 0) violations.push('invalid command: expected a non-empty string')
        if (typeof args.description !== 'string' || args.description.trim().length === 0) violations.push('invalid description: expected a non-empty string')
        if (args.timeoutMs !== undefined && (typeof args.timeoutMs !== 'number' || !Number.isFinite(args.timeoutMs) || args.timeoutMs <= 0)) {
          violations.push(`invalid timeoutMs: expected a positive number, got ${JSON.stringify(args.timeoutMs)}`)
        }
        if (violations.length > 0) throw new ArgsError(violations)
        const remote = await connection()
        let cwd = remote.remoteRoot
        if (args.workdir !== undefined && args.workdir !== '') {
          cwd = await resolvePath(exec, args.workdir)
        }
        const timeoutMs = Math.min(Math.max(args.timeoutMs === undefined ? SHELL_DEFAULT_TIMEOUT_MS : Number(args.timeoutMs), 1_000), SHELL_MAX_TIMEOUT_MS)
        try {
          const result = await remote.exec(args.command, {
            cwd,
            timeoutMs,
            maxBytes: 4 * 1024 * 1024,
            signal: exec.signal,
          })
          const stdoutTruncated = result.truncated || Buffer.byteLength(result.stdout, 'utf8') > SHELL_STREAM_BYTES
          const stderrTruncated = Buffer.byteLength(result.stderr, 'utf8') > SHELL_STREAM_BYTES
          return {
            kind: 'foreground',
            cwd,
            exitCode: result.code,
            signal: result.signal,
            timedOut: false,
            aborted: false,
            timeoutMs,
            stdout: { text: tailBytes(result.stdout, SHELL_STREAM_BYTES), truncated: stdoutTruncated },
            stderr: { text: tailBytes(result.stderr, SHELL_STREAM_BYTES), truncated: stderrTruncated },
          }
        } catch (error) {
          if (error?.code === 'TIMEOUT') {
            return {
              kind: 'foreground',
              cwd,
              exitCode: null,
              signal: null,
              timedOut: true,
              aborted: false,
              timeoutMs,
              stdout: { text: '', truncated: false },
              stderr: { text: '', truncated: false },
            }
          }
          if (error?.code === 'ABORTED' || exec.signal?.aborted === true) {
            const aborted = new Error('tool call aborted')
            aborted.name = 'AbortError'
            throw aborted
          }
          throw error
        }
      },
    })

    tools.push({
      name: 'remote_upload',
      description: 'Upload a local file to the remote workspace over SFTP. The local file must live in this session\'s local DSH workspace directory (the workspace folder shown in the sidebar); relative paths resolve there and any path that resolves outside it is refused.',
      parameters: {
        type: 'object',
        properties: {
          local_path: { type: 'string', description: 'Local file path inside the session\'s local DSH workspace directory (absolute, or relative to that directory).' },
          remote_path: { type: 'string', description: 'Destination path in the remote workspace; relative paths resolve against the workspace root.' },
        },
        required: ['local_path', 'remote_path'],
      },
      output: text(''),
      async execute(args, exec) {
        if (typeof args.local_path !== 'string' || args.local_path.trim() === '') throw new ArgsError(['local_path must be a non-empty string'])
        if (typeof args.remote_path !== 'string' || args.remote_path.trim() === '') throw new ArgsError(['remote_path must be a non-empty string'])
        const local = await resolveLocalPath(exec, args.local_path, 'upload')
        const remote = await connection()
        const destination = await resolvePath(exec, args.remote_path)
        const result = await remote.upload(local, destination)
        return `Uploaded ${result.bytes} bytes to ${destination}`
      },
    })
  }

  tools.push({
    name: 'remote_download',
    description: 'Download a remote file to a local path over SFTP. The local destination must live in this session\'s local DSH workspace directory (the workspace folder shown in the sidebar); relative paths resolve there and any path that resolves outside it, or a symlinked destination, is refused.',
    parameters: {
      type: 'object',
      properties: {
        remote_path: { type: 'string', description: 'Remote file to download; relative paths resolve against the workspace root.' },
        local_path: { type: 'string', description: 'Local destination path inside the session\'s local DSH workspace directory (absolute, or relative to that directory).' },
      },
      required: ['remote_path', 'local_path'],
    },
    output: text(''),
    async execute(args, exec) {
      if (typeof args.remote_path !== 'string' || args.remote_path.trim() === '') throw new ArgsError(['remote_path must be a non-empty string'])
      if (typeof args.local_path !== 'string' || args.local_path.trim() === '') throw new ArgsError(['local_path must be a non-empty string'])
      const local = await resolveLocalPath(exec, args.local_path, 'download')
      const remote = await connection()
      const source = await resolvePath(exec, args.remote_path)
      const result = await remote.download(source, local)
      return `Downloaded ${result.bytes} bytes to ${local}`
    },
  })

  return tools
}

/** Keep the last `maxBytes` bytes of a UTF-8 stream without splitting a code point. */
function tailBytes(value, maxBytes) {
  const buffer = Buffer.from(String(value), 'utf8')
  if (buffer.length <= maxBytes) return String(value)
  let start = buffer.length - maxBytes
  while (start < buffer.length && (buffer[start] & 0xc0) === 0x80) start += 1
  return buffer.subarray(start).toString('utf8')
}
