/**
 * dsh-ssh-scper — browser half.
 *
 * Hand-written lazy-CJS plugin: Settings page under Settings > SSH / SCP-er.
 * Talks to the Host half through same-origin HTTP routes (document-relative so
 * sub-path deployments keep working) and never receives a credential value.
 */
window.__ModuleLoader__.load({
  id: 'dsh-ssh-scper',
  factory(require) {
    const React = require('react')
    const h = React.createElement

    const NS = 'sshScper'
    const ROUTE = 'api/dsh-ssh-scper/'
    const API = {
      state: ROUTE + 'state',
      save: ROUTE + 'connection/save',
      remove: ROUTE + 'connection/delete',
      test: ROUTE + 'connection/test',
      connect: ROUTE + 'connection/connect',
      disconnect: ROUTE + 'connection/disconnect',
      pin: ROUTE + 'connection/pin',
      clearFingerprint: ROUTE + 'connection/clear-fingerprint',
      disable: ROUTE + 'channel/disable',
      readOnly: ROUTE + 'channel/read-only',
      autoConnect: ROUTE + 'channel/auto-connect',
      importPreview: ROUTE + 'import/preview',
      importCommit: ROUTE + 'import/commit',
      workspaceCreate: ROUTE + 'workspace/create',
      workspaceList: ROUTE + 'workspace/list',
      workspaceRemove: ROUTE + 'workspace/remove',
      fsList: ROUTE + 'fs/list',
      fsPickFile: ROUTE + 'fs/pick-file',
      previewRead: ROUTE + 'preview/read',
      previewSessions: ROUTE + 'preview/sessions',
    }

    async function call(path, body) {
      const init = body === undefined
        ? { method: 'GET', headers: { accept: 'application/json' } }
        : {
            method: 'POST',
            headers: { 'content-type': 'application/json', accept: 'application/json' },
            body: JSON.stringify(body),
          }
      const response = await fetch(path, init)
      let payload
      try {
        payload = await response.json()
      } catch {
        payload = undefined
      }
      if (!response.ok) {
        const error = new Error((payload && payload.error) || `HTTP ${response.status}`)
        error.code = payload && payload.code
        error.id = payload && payload.id
        error.fingerprint = payload && payload.fingerprint
        error.previousFingerprint = payload && payload.previousFingerprint
        throw error
      }
      return payload
    }

    // ---------------------------------------------------------------------
    // Remote preview routing
    //
    // A file click opens a `dsh-resource://file/session/<id>/<path>` address in
    // the right Sidebar. The shipped text preview reads it through the local
    // Session filesystem, which for a remote workspace is only the empty local
    // placeholder — the click therefore used to fail. This half registers an
    // extension-band tab type that claims those addresses for remote sessions
    // and reads the file over the plugin's SSH channel instead.
    // ---------------------------------------------------------------------

    /** Tab implementation id: unique across every right-Sidebar registration. */
    const PREVIEW_ID = 'dsh-ssh-scper/remote-file'
    /** Tab kind owned by this plugin (the body is keyed by id, not kind). */
    const PREVIEW_KIND = 'ssh-scper-file'
    /** Whole-address glob; `canOpen` narrows it to remote Sessions. */
    const PREVIEW_PATTERNS = ['dsh-resource://file/[\\s\\S]+']
    const FILE_ADDRESS_PREFIX = 'dsh-resource://file/'
    const ROUTING_CACHE_KEY = 'dsh-ssh-scper.preview-routing.v1'

    /** Cached routing facts, refreshed from the Host half. */
    const routing = {
      byRoot: new Map(),
      sessionIds: new Set(),
      workspaceIds: new Set(),
      refreshed: false,
      attempts: 0,
    }
    /** The client context, for reading the Session catalog inside `canOpen`. */
    let clientCtx

    /** Compare local workspace spellings like the Host vault does. */
    function normalizeLocalPath(value) {
      return String(value ?? '')
        .replace(/\//g, '\\')
        .replace(/\\+$/, '')
        .toLowerCase()
    }

    /** Decode the last address segment, falling back to the raw text. */
    function fileNameOf(address) {
      const name = String(address ?? '').slice(String(address ?? '').lastIndexOf('/') + 1)
      if (name === '') return String(address ?? '')
      try {
        return decodeURIComponent(name)
      } catch {
        return name
      }
    }

    /**
     * Parse a Session file address (the grammar in
     * `@deepseek-ai/dsh-util-workspace-path`), returning `undefined` for any
     * other scope or for a malformed escape.
     */
    function parseSessionFileAddress(address) {
      try {
        if (typeof address !== 'string' || !address.startsWith(FILE_ADDRESS_PREFIX)) return undefined
        const end = address.search(/[?#]/)
        const body = address.slice(FILE_ADDRESS_PREFIX.length, end === -1 ? undefined : end)
        const parts = body.split('/')
        if (parts[0] !== 'session') return undefined
        const sessionId = decodeURIComponent(parts[1] ?? '')
        if (sessionId === '' || parts.length < 3) return undefined
        const segments = parts.slice(2).map((segment) => decodeURIComponent(segment))
        return { sessionId, path: segments.join('/') }
      } catch {
        return undefined
      }
    }

    /** The recorded cwd of one Session, or `''` while the catalog is loading. */
    function sessionCwdOf(sessionId) {
      try {
        const sessions = clientCtx === undefined ? undefined : clientCtx.get('sessions')
        const summary = sessions?.list?.getSnapshot?.().byId?.[sessionId]
        return typeof summary?.cwd === 'string' ? summary.cwd : ''
      } catch {
        return ''
      }
    }

    /** The persisted remote-workspace row whose local path is this Session's cwd. */
    function bindingForSession(sessionId) {
      const cwd = sessionCwdOf(sessionId)
      if (cwd === '') return undefined
      return routing.byRoot.get(normalizeLocalPath(cwd))
    }

    /** Whether one Session's file tools run on the SSH host. */
    function isRemoteSession(sessionId) {
      if (typeof sessionId !== 'string' || sessionId === '') return false
      if (routing.sessionIds.has(sessionId)) return true
      return bindingForSession(sessionId) !== undefined
    }

    /** Refresh the cached bindings and remote Session ids from the Host half. */
    let routingRequest = 0
    async function refreshRouting() {
      const request = routingRequest + 1
      routingRequest = request
      try {
        const [workspaces, sessions] = await Promise.all([
          call(API.workspaceList),
          call(API.previewSessions),
        ])
        if (request !== routingRequest) return
        const rows = Array.isArray(workspaces?.workspaces) ? workspaces.workspaces : []
        const byRoot = new Map()
        for (const row of rows) {
          const key = normalizeLocalPath(row?.localPath)
          if (key !== '') byRoot.set(key, row)
        }
        routing.byRoot = byRoot
        routing.workspaceIds = new Set(rows.map((row) => String(row?.workspaceId ?? '')).filter(Boolean))
        routing.sessionIds = new Set(
          Array.isArray(sessions?.sessionIds) ? sessions.sessionIds.map((id) => String(id)) : [],
        )
        routing.refreshed = true
        rememberRouting(rows)
        markRemoteWorkspaceRows()
      } catch {
        // The Host half may still be starting, or predate these routes; the
        // Session-catalog subscription and the Settings page retry.
        routing.attempts += 1
      }
    }

    /** Persist only the routing fields, never a credential or a Session id. */
    function rememberRouting(rows) {
      try {
        const compact = rows.map((row) => ({
          workspaceId: row?.workspaceId,
          localPath: row?.localPath,
          remoteRoot: row?.remoteRoot,
          connectionId: row?.connectionId,
          title: row?.title,
          host: row?.host,
          username: row?.username,
        }))
        window.localStorage.setItem(ROUTING_CACHE_KEY, JSON.stringify(compact))
      } catch {
        // Private mode or a storage quota must not break preview routing.
      }
    }

    /**
     * Restore the last known bindings synchronously, so a page reload can claim
     * a remote file click before the first Host round trip completes.
     */
    function hydrateRouting() {
      try {
        const raw = window.localStorage.getItem(ROUTING_CACHE_KEY)
        if (typeof raw !== 'string' || raw === '') return
        const rows = JSON.parse(raw)
        if (!Array.isArray(rows)) return
        const byRoot = new Map()
        for (const row of rows) {
          const key = normalizeLocalPath(row?.localPath)
          if (key !== '') byRoot.set(key, row)
        }
        routing.byRoot = byRoot
        routing.workspaceIds = new Set(rows.map((row) => String(row?.workspaceId ?? '')).filter(Boolean))
      } catch {
        // A malformed or unavailable cache is ignored; the Host refresh wins.
      }
    }

    hydrateRouting()

    // ---------------------------------------------------------------------
    // Remote workspace icon
    //
    // The shipped sidebar renders every Workspace with the same folder glyph
    // and identifies each row as `data-row-key="workspace:<workspaceId>"`.
    // There is no icon slot on that row, so decorate the live row element and
    // mask its SVG with a folder-plus-globe glyph. The mutation observer keeps
    // the mark in sync as React re-renders the list; any DOM failure is ignored
    // so it can never take the rest of the client bundle down.
    // ---------------------------------------------------------------------
    const REMOTE_ROW_ATTR = 'data-dsh-ssh-scper-remote-workspace'
    const REMOTE_STYLE_ID = 'dsh-ssh-scper-remote-workspace-icons'
    const REMOTE_FOLDER_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#000" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7.5A2.5 2.5 0 0 1 5.5 5h4l2 2h5A2.5 2.5 0 0 1 18 9.5v2.2"/><path d="M3 7.5v9A2.5 2.5 0 0 0 5.5 19H11"/><circle cx="17.5" cy="17" r="4"/><path d="M13.5 17h8M17.5 13c1.8 1.4 1.8 6.6 0 8M17.5 13c-1.8 1.4-1.8 6.6 0 8"/></svg>'
    const REMOTE_FOLDER_MASK = `url("data:image/svg+xml,${encodeURIComponent(REMOTE_FOLDER_SVG)}")`

    /** Mark the live sidebar rows whose workspace id belongs to a remote binding. */
    function markRemoteWorkspaceRows() {
      if (typeof document === 'undefined') return
      try {
        const rows = document.querySelectorAll('[data-row-key^="workspace:"]')
        for (const row of rows) {
          const key = String(row.getAttribute('data-row-key') || '')
          const id = key.startsWith('workspace:') ? key.slice('workspace:'.length) : ''
          const remote = id !== '' && routing.workspaceIds.has(id)
          if (remote) {
            if (row.getAttribute(REMOTE_ROW_ATTR) !== 'true') row.setAttribute(REMOTE_ROW_ATTR, 'true')
          } else if (row.hasAttribute(REMOTE_ROW_ATTR)) {
            row.removeAttribute(REMOTE_ROW_ATTR)
          }
        }
      } catch {
        // Decoration only; never break the sidebar.
      }
    }

    /** Install the remote-row marker and its theme-aware mask icon for this plugin lifetime. */
    function installRemoteWorkspaceIcons() {
      if (typeof document === 'undefined' || document.head === undefined) return () => {}
      let style = document.getElementById(REMOTE_STYLE_ID)
      if (style === null) {
        style = document.createElement('style')
        style.id = REMOTE_STYLE_ID
        style.textContent = [
          `[${REMOTE_ROW_ATTR}="true"] > span:first-child { color: var(--dsw-alias-state-business-primary, #4d6bfe) !important; }`,
          `[${REMOTE_ROW_ATTR}="true"] > span:first-child > svg { display: block !important; width: 16px !important; height: 16px !important; background-color: currentColor !important; -webkit-mask: ${REMOTE_FOLDER_MASK} center / 16px 16px no-repeat !important; mask: ${REMOTE_FOLDER_MASK} center / 16px 16px no-repeat !important; }`,
          `[${REMOTE_ROW_ATTR}="true"] > span:first-child > svg > * { display: none !important; }`,
        ].join('\n')
        document.head.appendChild(style)
      }
      markRemoteWorkspaceRows()
      let observer
      if (typeof MutationObserver === 'function') {
        const target = document.body || document.documentElement
        if (target !== null && target !== undefined) {
          observer = new MutationObserver(() => markRemoteWorkspaceRows())
          observer.observe(target, { childList: true, subtree: true, attributes: true, attributeFilter: ['data-row-key'] })
        }
      }
      return () => {
        try { observer?.disconnect() } catch { /* ignore */ }
        try { style?.remove() } catch { /* ignore */ }
        try {
          for (const row of document.querySelectorAll(`[${REMOTE_ROW_ATTR}]`)) row.removeAttribute(REMOTE_ROW_ATTR)
        } catch {
          // ignore
        }
      }
    }

    /** `formatBytes` for a short file-size label. */
    function formatBytes(value) {
      const bytes = Number(value)
      if (!Number.isFinite(bytes) || bytes < 0) return '?'
      if (bytes < 1024) return `${bytes} B`
      if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
      return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
    }

    const colors = {
      bg: 'var(--dsw-alias-bg-layer-1, #ffffff)',
      bgSoft: 'var(--dsw-alias-bg-layer-2, #f7f7f8)',
      bgBase: 'var(--dsw-alias-bg-base, #ffffff)',
      border: 'var(--dsw-alias-border-l2, #d9d9de)',
      borderSoft: 'var(--dsw-alias-border-l1, #e8e8ec)',
      text: 'var(--dsw-alias-label-primary, #1f2329)',
      textDim: 'var(--dsw-alias-label-secondary, #646a73)',
      textFaint: 'var(--dsw-alias-label-tertiary, #8f959e)',
      accent: 'var(--dsw-alias-brand-primary, #4d6bfe)',
      // Filled brand surfaces need the inverted label: the dark theme paints
      // brand-primary near-white, so a hard-coded #fff label disappears there.
      onAccent: 'var(--dsw-alias-label-primary-inverted, #ffffff)',
      onError: 'var(--dsw-alias-label-on-color, #ffffff)',
      success: 'var(--dsw-alias-state-success-primary, #2ea44f)',
      error: 'var(--dsw-alias-state-error-primary, #d93026)',
      warn: 'var(--dsw-alias-state-warn-primary, #d97706)',
      // The theme's bg-overlay token is an opaque surface colour, not a scrim;
      // a fixed translucent black reads correctly over light and dark pages.
      overlay: 'rgba(0, 0, 0, .48)',
      radiusSm: 'var(--dsw-radius-sm, 8px)',
      radiusMd: 'var(--dsw-radius-md, 12px)',
    }

    const styles = {
      page: { display: 'grid', gap: 14, color: colors.text, fontSize: 13, lineHeight: 1.5, maxWidth: 760, minWidth: 0 },
      title: { margin: 0, fontSize: 18, fontWeight: 600 },
      intro: { margin: 0, color: colors.textFaint },
      card: {
        border: `1px solid ${colors.border}`,
        background: colors.bg,
        borderRadius: colors.radiusMd,
        padding: 12,
        minWidth: 0,
      },
      row: { display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', minWidth: 0 },
      between: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap' },
      list: { display: 'grid', gap: 10, margin: 0, padding: 0, listStyle: 'none' },
      input: {
        width: '100%',
        boxSizing: 'border-box',
        padding: '6px 8px',
        borderRadius: colors.radiusSm,
        border: `1px solid ${colors.border}`,
        background: colors.bgBase,
        color: colors.text,
        fontSize: 13,
        fontFamily: 'inherit',
      },
      label: { display: 'grid', gap: 4, fontSize: 12, color: colors.textDim, minWidth: 0 },
      hint: { margin: 0, fontSize: 12, color: colors.textFaint },
      button: {
        padding: '5px 11px',
        borderRadius: colors.radiusSm,
        border: `1px solid ${colors.border}`,
        background: colors.bgSoft,
        color: colors.text,
        cursor: 'pointer',
        fontSize: 13,
        fontFamily: 'inherit',
        whiteSpace: 'nowrap',
      },
      primary: {
        padding: '5px 12px',
        borderRadius: colors.radiusSm,
        border: '1px solid transparent',
        background: colors.accent,
        color: colors.onAccent,
        cursor: 'pointer',
        fontSize: 13,
        fontFamily: 'inherit',
        whiteSpace: 'nowrap',
      },
      danger: {
        padding: '5px 11px',
        borderRadius: colors.radiusSm,
        border: `1px solid ${colors.error}`,
        background: 'transparent',
        color: colors.error,
        cursor: 'pointer',
        fontSize: 13,
        fontFamily: 'inherit',
        whiteSpace: 'nowrap',
      },
      dangerSolid: {
        padding: '5px 12px',
        borderRadius: colors.radiusSm,
        border: '1px solid transparent',
        background: colors.error,
        color: colors.onError,
        cursor: 'pointer',
        fontSize: 13,
        fontFamily: 'inherit',
        whiteSpace: 'nowrap',
      },
      badge: (tone) => ({
        display: 'inline-flex',
        alignItems: 'center',
        gap: 5,
        padding: '1px 8px',
        borderRadius: 999,
        fontSize: 12,
        border: `1px solid ${tone}`,
        color: tone,
        whiteSpace: 'nowrap',
      }),
      mono: { fontFamily: 'ui-monospace, SFMono-Regular, Consolas, monospace', fontSize: 12, wordBreak: 'break-all', overflowWrap: 'anywhere' },
      notice: (tone) => ({
        border: `1px solid ${tone}`,
        color: tone,
        borderRadius: colors.radiusSm,
        padding: '7px 10px',
        background: 'transparent',
        wordBreak: 'break-word',
        overflowWrap: 'anywhere',
      }),
      modal: {
        position: 'fixed',
        inset: 0,
        background: colors.overlay,
        display: 'grid',
        placeItems: 'center',
        zIndex: 1000,
        padding: 16,
      },
      modalCard: {
        background: colors.bg,
        color: colors.text,
        borderRadius: colors.radiusMd,
        border: `1px solid ${colors.border}`,
        padding: 16,
        width: 'min(560px, 100%)',
        maxHeight: '85vh',
        overflow: 'auto',
        display: 'grid',
        gap: 10,
        minWidth: 0,
      },
      field: { display: 'grid', gap: 4, minWidth: 0 },
      switchRow: { display: 'flex', alignItems: 'center', gap: 6, cursor: 'pointer', userSelect: 'none' },
      textColumn: { display: 'grid', gap: 2, minWidth: 0, overflowWrap: 'anywhere' },
      localStyle: `
        [data-dsh-ssh-scper] button:disabled { opacity: .55; cursor: default; }
        [data-dsh-ssh-scper] button:focus-visible,
        [data-dsh-ssh-scper] input:focus-visible,
        [data-dsh-ssh-scper] select:focus-visible,
        [data-dsh-ssh-scper] textarea:focus-visible {
          outline: 2px solid var(--dsw-alias-brand-primary, #4d6bfe);
          outline-offset: 2px;
        }
      `,
    }

    const zh = {
      nav: 'SSH 远程',
      title: 'SSH / SCP-er 远程工作区',
      intro: '保存 SSH 连接，确认主机指纹并打通一条通道。通道启用后，新建会话在远端读取、编辑、搜索文件并执行命令；凭据只在本机加密保存。',
      statusEnabled: '远程通道已启用',
      statusDisabled: '远程通道未启用',
      readOnly: '通道只读（重连后生效）',
      readOnlyConn: '此连接只读',
      readOnlyHint: '只读模式只提供读取、搜索与下载工具，不提供写入与执行工具。',
      connections: '已保存的连接',
      empty: '还没有保存的 SSH 连接。先新建连接，测试连通并确认指纹，再启用通道。',
      add: '新建连接',
      importBtn: '从 SSH-SCP-er 导入',
      importTitle: '从 SSH-SCP-er 导入连接',
      importEmpty: '没有找到可导入的连接。',
      importSource: '保险箱',
      importHint: '选择要导入的连接。凭据会重新加密保存到本插件自己的保险箱；导入不会修改 SSH-SCP-er 的数据。',
      importDo: '导入所选',
      test: '检查连通',
      testHint: '只验证连通性并读取主机指纹，不会在远端写入任何文件。',
      connect: '启用此通道',
      switchChannel: '切换到此连接',
      disconnect: '断开通道',
      disable: '停用远程模式',
      disableHint: '停用只会关闭通道，不会删除已保存的连接。',
      edit: '编辑',
      remove: '删除',
      removeConfirm: '删除该连接？已保存的密码会一并删除；如果它正是当前通道，远程模式也会停用（新建会话回到本地工具）。远端已上传的 .dsh-ssh/agent.py 不会被删除。',
      clearPin: '清除指纹',
      clearPinConfirm: '清除已固定的主机指纹？如果该连接正在使用，通道会先断开、远程模式停用；下次连接需要重新确认指纹。',
      pin: '指纹',
      pinned: '已固定',
      unpinned: '未验证',
      root: '远端目录',
      name: '连接名称',
      host: '主机地址',
      port: '端口',
      username: '用户名',
      authType: '认证方式',
      password: '登录密码',
      passwordOption: '密码',
      keyOption: '私钥',
      keyPath: '私钥文件路径',
      passphrase: '私钥口令（可选）',
      passwordKeepHint: '留空表示保持已保存的密码不变。',
      passphraseKeepHint: '留空表示保持已保存的口令不变。',
      save: '保存',
      saveAndConnect: '保存并启用',
      cancel: '取消',
      testing: '正在检查…',
      connecting: '正在连接…',
      reconnecting: '正在重连…',
      saving: '正在保存…',
      helper: '远端助手',
      helperOk: '可用',
      helperFallback: '未启用（改用 shell 回退）',
      helperPython: 'Python',
      ripgrep: 'ripgrep',
      nativeAdapter: '原生适配',
      searchViaSftp: 'SFTP 直接搜索（无需远端依赖）',
      remoteFolderLegend: 'SSH 远程工作区',
      latency: '延迟',
      hostKeyTitle: '确认主机身份',
      hostKeyTarget: '连接',
      hostKeyBody: '首次连接需要核对主机 SHA256 指纹。请与服务器管理员核对后再信任。',
      hostKeyChanged: '警告：服务器返回的指纹与保存的不同。服务器重装可能造成此变化，但如果是中间人攻击，继续连接会泄露凭据。',
      hostKeyPrevious: '上次指纹',
      hostKeyTrust: '信任并启用',
      hostKeyPin: '信任并保存指纹',
      hostKeyChangedTrust: '替换指纹并启用',
      hostKeyChangedPin: '替换并保存指纹',
      saved: '连接已保存。',
      pinSaved: '主机指纹已保存。现在可以启用通道。',
      imported: '已导入 {n} 个连接。',
      connected: '远程通道已启用；仅对启用后新建的会话生效，请打开一个新会话。',
      disconnected: '远程通道已断开，新建会话使用本地工具。',
      disabled: '远程模式已停用，新建会话使用本地工具。',
      testedOk: '连通性正常（{ms} 毫秒）；指纹未变化。',
      testedUnpinned: '连通性正常（{ms} 毫秒），已读取到未验证的主机指纹。',
      notConnected: '未连接',
      enabledForNewSessions: '对启用后新建的会话生效；已有会话保持本地工具。',
      autoConnect: '启动时自动重连上次通道',
      autoConnectHint: '开启后每次启动都会用已保存凭据重连该通道；关掉则需手动启用。',
      errorPrefix: '操作失败：',
      busy: '处理中…',
      deleteSideEffect: '删除当前通道的连接会停用远程模式。',
      platformVault: '凭据使用本机操作系统保护（Windows 为 DPAPI）加密保存。',
      activeRoot: '当前远端目录',
      validationName: '请填写连接名称。',
      validationHost: '请填写主机地址。',
      validationUsername: '请填写用户名。',
      validationPort: '端口必须是 1–65535 的整数。',
      validationPassword: '请填写密码，或改用私钥认证。',
      validationKey: '请选择私钥文件。',
      autoEnable: '启用通道',
      lastError: '上次通道操作失败',
      flowTitle: '新建工作区',
      tabLocal: '本地目录',
      tabRemote: '远程 SSH',
      localHint: '选择一个本机目录作为工作区。',
      localUp: '上一级',
      localRefresh: '刷新',
      localSelect: '选择此目录',
      localEmpty: '没有子目录。',
      localLoading: '正在读取目录…',
      remoteHint: '选择一个已保存的 SSH 连接和远端目录，创建后新工作区的会话将在远端执行。',
      remoteConnection: 'SSH 连接',
      remoteConnectionEmpty: '还没有已保存的 SSH 连接。点下方「新建 SSH 服务器」直接添加。',
      remoteRootLabel: '远端工作目录',
      remoteNameLabel: '工作区名称（可选）',
      remoteCreate: '创建远程工作区',
      remoteNeedPin: '该连接尚未确认主机指纹。点「测试连接」核对并信任后即可创建。',
      remoteCreating: '正在创建…',
      remoteCreated: '远程工作区已创建，正在打开…',
      remoteWorkspaces: '远程工作区',
      remoteWorkspaceEmpty: '还没有远程工作区。',
      remoteWorkspaceStale: '注册已失效',
      remoteWorkspaceRemove: '移除绑定',
      remoteWorkspaceRemoveConfirm: '从插件移除该远程工作区绑定？DSH 中的工作区本身不会被删除。',
      browse: '浏览…',
      browsing: '正在打开…',
      keyBrowseHint: '可点「浏览…」在系统文件选择器中选择私钥文件，自动填入绝对路径。',
      keyBrowseFailed: '无法打开系统文件选择器：',
      keyBrowseUnavailable: '当前显示环境拿不到文件的绝对路径，请手动填写私钥路径。',
      keyDialogTitle: '选择私钥文件',
      localBrowseExplorer: '在资源管理器中浏览…',
      localBrowseFailed: '系统文件夹选择器不可用，请使用下方目录列表或手动输入路径。',
      localPathPlaceholder: '输入本机目录的绝对路径',
      localPathGo: '前往',
      remoteAddServer: '新建 SSH 服务器',
      remoteBackToExisting: '返回已保存的连接',
      remoteTest: '测试连接',
      remoteTesting: '正在测试…',
      remoteTested: '连接正常（{ms} 毫秒）。',
      remoteTestFailed: '连通性测试失败。',
      remotePinRequired: '请先测试并确认主机指纹，再创建远程工作区。',
      remotePinnedNotice: '主机指纹已确认，现在可以创建远程工作区。',
      remoteNewHint: '在这里直接填写新的 SSH 服务器；保存后会自动测试连通性。',
      remoteServerSaved: 'SSH 服务器已保存。',
      pinFailed: '确认主机指纹失败：',
      hostOutdated: '插件后端未加载或版本不匹配，请重启 DeepSeek Harness 后重试。',
      previewLoading: '正在从远端读取文件…',
      previewRefresh: '重新读取',
      previewRetry: '重试',
      previewWrapOn: '自动换行',
      previewWrapOff: '取消换行',
      previewCopy: '复制内容',
      previewCopied: '已复制',
      previewCopyFailed: '复制失败',
      previewEmpty: '（空文件）',
      previewBinary: '该文件是二进制内容，无法按文本预览。',
      previewEncoding: '该文件不是有效的 UTF-8 文本，无法按文本预览。',
      previewTruncated: '文件较大，这里只显示开头的 {size}。',
      previewMoreLines: '显示更多行',
      previewLines: '{n} 行',
      previewRemoteBadge: 'SSH 远端',
      previewHint: '内容通过 SSH 直接在远端读取，不会落到本机磁盘。',
      previewInvalidAddress: '这个地址不是会话文件地址，无法从远端预览。',
      previewNotRemote: '该会话不在 SSH 远程工作区中。',
      previewUnavailable: '无法预览远端文件',
    }

    const en = {
      nav: 'SSH Remote',
      title: 'SSH / SCP-er remote workspace',
      intro: 'Save SSH connections, confirm host keys and open a channel. While the channel is on, new sessions read, edit, search and run commands on the remote host; credentials are only stored locally in an encrypted vault.',
      statusEnabled: 'Remote channel active',
      statusDisabled: 'Remote channel inactive',
      readOnly: 'Read-only channel (reconnect)',
      readOnlyConn: 'Read-only connection',
      readOnlyHint: 'Read-only channels expose read, search and download tools only.',
      connections: 'Saved connections',
      empty: 'No SSH connection saved yet. Add one, test it, confirm its fingerprint, then enable the channel.',
      add: 'New connection',
      importBtn: 'Import from SSH-SCP-er',
      importTitle: 'Import SSH-SCP-er connections',
      importEmpty: 'No importable connection found.',
      importSource: 'Vault',
      importHint: 'Pick the connections to import. Credentials are re-encrypted into this plugin’s own vault; SSH-SCP-er is not modified.',
      importDo: 'Import selected',
      test: 'Check reachability',
      testHint: 'Only verifies reachability and reads the host fingerprint; nothing is written to the remote host.',
      connect: 'Enable channel',
      switchChannel: 'Switch to this connection',
      disconnect: 'Disconnect',
      disable: 'Disable remote mode',
      disableHint: 'Disabling only closes the channel; it keeps the saved connection.',
      edit: 'Edit',
      remove: 'Delete',
      removeConfirm: 'Delete this connection? Its stored password is deleted too; if it is the current channel, remote mode is disabled (new sessions go back to local tools). Files already uploaded to the host (.dsh-ssh/agent.py) are not removed.',
      clearPin: 'Clear pin',
      clearPinConfirm: 'Clear the pinned host key? If this connection is live, the channel disconnects and remote mode is disabled; the next connection asks again.',
      pin: 'Fingerprint',
      pinned: 'Pinned',
      unpinned: 'Unverified',
      root: 'Remote root',
      name: 'Name',
      host: 'Host',
      port: 'Port',
      username: 'Username',
      authType: 'Authentication',
      password: 'Password',
      passwordOption: 'Password',
      keyOption: 'Private key',
      keyPath: 'Private key path',
      passphrase: 'Key passphrase (optional)',
      passwordKeepHint: 'Leave empty to keep the stored password.',
      passphraseKeepHint: 'Leave empty to keep the stored passphrase.',
      save: 'Save',
      saveAndConnect: 'Save and enable',
      cancel: 'Cancel',
      testing: 'Checking…',
      connecting: 'Connecting…',
      reconnecting: 'Reconnecting…',
      saving: 'Saving…',
      helper: 'Remote helper',
      helperOk: 'available',
      helperFallback: 'off (shell fallback)',
      helperPython: 'Python',
      ripgrep: 'ripgrep',
      nativeAdapter: 'Native adapter',
      searchViaSftp: 'SFTP search (no remote dependencies)',
      remoteFolderLegend: 'SSH remote workspace',
      latency: 'Latency',
      hostKeyTitle: 'Confirm host identity',
      hostKeyTarget: 'Connection',
      hostKeyBody: 'Verify the server SHA256 fingerprint before trusting it.',
      hostKeyChanged: 'Warning: the server fingerprint differs from the saved one. A reinstalled server can cause this, but a man-in-the-middle attack would expose credentials.',
      hostKeyPrevious: 'Previous fingerprint',
      hostKeyTrust: 'Trust and enable',
      hostKeyPin: 'Trust and save fingerprint',
      hostKeyChangedTrust: 'Replace pin and enable',
      hostKeyChangedPin: 'Replace pin and save',
      saved: 'Connection saved.',
      pinSaved: 'Host fingerprint saved. You can enable the channel now.',
      imported: 'Imported {n} connection(s).',
      connected: 'Remote channel enabled; it applies to sessions created after enabling — open a new session.',
      disconnected: 'Remote channel disconnected; new sessions use local tools.',
      disabled: 'Remote mode disabled; new sessions use local tools.',
      testedOk: 'Reachable ({ms} ms); the fingerprint is unchanged.',
      testedUnpinned: 'Reachable ({ms} ms); an unverified host fingerprint was read.',
      notConnected: 'not connected',
      enabledForNewSessions: 'Applies to sessions created after enabling; existing sessions keep local tools.',
      autoConnect: 'Reconnect the last channel at startup',
      autoConnectHint: 'When on, every start reconnects this channel with the stored credentials; when off, enable it manually.',
      errorPrefix: 'Failed: ',
      busy: 'Working…',
      deleteSideEffect: 'Deleting the active channel disables remote mode.',
      platformVault: 'Credentials are encrypted with the local OS protection (Windows DPAPI).',
      activeRoot: 'Active remote root',
      validationName: 'Enter a connection name.',
      validationHost: 'Enter a host.',
      validationUsername: 'Enter a username.',
      validationPort: 'Port must be an integer from 1 to 65535.',
      validationPassword: 'Enter a password or switch to private-key authentication.',
      validationKey: 'Choose a private-key file.',
      autoEnable: 'Enable channel',
      lastError: 'Last channel operation failed',
      flowTitle: 'New workspace',
      tabLocal: 'Local folder',
      tabRemote: 'Remote SSH',
      localHint: 'Pick a folder on this machine as the workspace.',
      localUp: 'Up',
      localRefresh: 'Refresh',
      localSelect: 'Use this folder',
      localEmpty: 'No subfolders.',
      localLoading: 'Reading folder…',
      remoteHint: 'Pick a saved SSH connection and a remote directory. New sessions in this workspace run on the remote host.',
      remoteConnection: 'SSH connection',
      remoteConnectionEmpty: 'No SSH connection saved yet. Add one with New SSH server below.',
      remoteRootLabel: 'Remote directory',
      remoteNameLabel: 'Workspace name (optional)',
      remoteCreate: 'Create remote workspace',
      remoteNeedPin: 'This connection has no confirmed host fingerprint. Test it and trust the key before creating the workspace.',
      remoteCreating: 'Creating…',
      remoteCreated: 'Remote workspace created; opening it…',
      remoteWorkspaces: 'Remote workspaces',
      remoteWorkspaceEmpty: 'No remote workspace yet.',
      remoteWorkspaceStale: 'registration missing',
      remoteWorkspaceRemove: 'Remove binding',
      remoteWorkspaceRemoveConfirm: 'Remove this remote workspace binding from the plugin? The DSH workspace itself is not deleted.',
      browse: 'Browse…',
      browsing: 'Opening…',
      keyBrowseHint: 'Use Browse… to pick the private-key file in the system dialog; the absolute path is filled in automatically.',
      keyBrowseFailed: 'Could not open the system file dialog: ',
      keyBrowseUnavailable: 'This display environment cannot reveal the file path; type the key path instead.',
      keyDialogTitle: 'Select private key file',
      localBrowseExplorer: 'Browse in Explorer…',
      localBrowseFailed: 'The system folder picker is unavailable; use the list below or type a path.',
      localPathPlaceholder: 'Absolute local directory path',
      localPathGo: 'Go',
      remoteAddServer: 'New SSH server',
      remoteBackToExisting: 'Back to saved connections',
      remoteTest: 'Test connection',
      remoteTesting: 'Testing…',
      remoteTested: 'Reachable ({ms} ms).',
      remoteTestFailed: 'Reachability test failed.',
      remotePinRequired: 'Test the connection and confirm the host fingerprint before creating the workspace.',
      remotePinnedNotice: 'Host fingerprint confirmed; the workspace can be created now.',
      remoteNewHint: 'Add a new SSH server here; it is tested as soon as it is saved.',
      remoteServerSaved: 'SSH server saved.',
      pinFailed: 'Host fingerprint confirmation failed: ',
      hostOutdated: 'The plugin Host half is not loaded or is out of date; restart DeepSeek Harness and retry.',
      previewLoading: 'Reading the file from the remote host…',
      previewRefresh: 'Reload',
      previewRetry: 'Retry',
      previewWrapOn: 'Wrap lines',
      previewWrapOff: 'No wrap',
      previewCopy: 'Copy contents',
      previewCopied: 'Copied',
      previewCopyFailed: 'Copy failed',
      previewEmpty: '(empty file)',
      previewBinary: 'This file is binary and cannot be shown as text.',
      previewEncoding: 'This file is not valid UTF-8 text and cannot be shown.',
      previewTruncated: 'The file is large; only the first {size} is shown.',
      previewMoreLines: 'Show more lines',
      previewLines: '{n} lines',
      previewRemoteBadge: 'SSH remote',
      previewHint: 'Read over the SSH connection on the remote host; nothing is written to this machine.',
      previewInvalidAddress: 'This address is not a Session file address, so it cannot be previewed remotely.',
      previewNotRemote: 'This Session is not in an SSH remote workspace.',
      previewUnavailable: 'Cannot preview the remote file',
    }

    /** Translated fallback for the stable Host error codes. */
    function errorText(t, failure) {
      const code = failure && failure.code
      const byCode = {
        INVALID_PORT: t('validationPort'),
        INVALID_HOST: t('validationHost'),
        INVALID_USERNAME: t('validationUsername'),
        INVALID_PASSWORD: t('validationPassword'),
        INVALID_KEY_PATH: t('validationKey'),
      }
      if (code && byCode[code]) return byCode[code]
      const message = String((failure && (failure.message || failure.error)) || failure || 'unknown error')
      // The exact symptom of a Host half that predates the route fix: every
      // plugin request misses the prefix route and falls back to the SPA 404.
      if (/^HTTP 404\b/.test(message)) return `${message} — ${t('hostOutdated')}`
      return message
    }

    /** Filled by apply() with the locale-bound translator the page falls back to. */
    let boundT = (key) => key

    function Badge(props) {
      return h('span', { style: styles.badge(props.tone) }, props.children)
    }

    /** Remote-workspace glyph: a folder with a small network globe badge. */
    function RemoteFolderGlyph(props) {
      const size = props?.size ?? 16
      return h('svg', {
        width: size,
        height: size,
        viewBox: '0 0 24 24',
        fill: 'none',
        stroke: 'currentColor',
        strokeWidth: 1.8,
        strokeLinecap: 'round',
        strokeLinejoin: 'round',
        'aria-hidden': 'true',
        style: { flex: 'none', color: colors.accent },
      },
        h('path', { d: 'M3 7.5A2.5 2.5 0 0 1 5.5 5h4l2 2h5A2.5 2.5 0 0 1 18 9.5v2.2' }),
        h('path', { d: 'M3 7.5v9A2.5 2.5 0 0 0 5.5 19H11' }),
        h('circle', { cx: 17.5, cy: 17, r: 4 }),
        h('path', { d: 'M13.5 17h8M17.5 13c1.8 1.4 1.8 6.6 0 8M17.5 13c-1.8 1.4-1.8 6.6 0 8' }))
    }

    function Field(props) {
      return h('label', { style: styles.field },
        h('span', null, props.label, props.required === true ? ' *' : ''),
        props.multiline
          ? h('textarea', {
              value: props.value ?? '',
              rows: props.rows ?? 3,
              onChange: (event) => props.onChange(event.target.value),
              style: { ...styles.input, resize: 'vertical', fontFamily: styles.mono.fontFamily },
            })
          : h('input', {
              value: props.value ?? '',
              type: props.type ?? 'text',
              inputMode: props.inputMode,
              placeholder: props.placeholder,
              autoComplete: props.autoComplete ?? 'off',
              onChange: (event) => props.onChange(event.target.value),
              style: styles.input,
            }))
    }

    function ConnectionForm(props) {
      const t = props.t
      const existing = props.initial
      const [draft, setDraft] = React.useState(() => ({
        id: existing ? existing.id : undefined,
        name: existing ? existing.name : '',
        host: existing ? existing.host : '',
        port: existing ? String(existing.port) : '22',
        username: existing ? existing.username : '',
        authType: existing ? existing.authType : 'password',
        keyPath: existing ? existing.keyPath : '',
        remoteRoot: existing ? existing.remoteRoot : '.',
        password: '',
        passphrase: '',
        readOnly: existing ? Boolean(existing.readOnly) : false,
      }))
      const [busy, setBusy] = React.useState(false)
      const [browsingKey, setBrowsingKey] = React.useState(false)
      const [error, setError] = React.useState('')
      const fileInputRef = React.useRef(null)
      const set = (key) => (value) => setDraft((current) => ({ ...current, [key]: value }))

      /** Open the host's native file chooser; fall back to the shell's path bridge. */
      const pickKeyFile = async () => {
        if (browsingKey) return
        setBrowsingKey(true)
        setError('')
        try {
          const result = await call(API.fsPickFile, {
            path: parentDirectory(draft.keyPath),
            title: t('keyDialogTitle'),
          })
          if (result && typeof result.path === 'string' && result.path !== '') set('keyPath')(result.path)
        } catch (failure) {
          if (typeof window !== 'undefined' && window.__DSH_HOST_PATHS__ !== undefined && fileInputRef.current !== null) {
            fileInputRef.current.click()
          } else {
            setError(`${t('keyBrowseFailed')}${errorText(t, failure)}`)
          }
        } finally {
          setBrowsingKey(false)
        }
      }

      /** Resolve a browser File to its host path through the desktop preload bridge. */
      const onKeyFileChosen = (event) => {
        const file = event.target.files && event.target.files[0]
        event.target.value = ''
        if (file === undefined) return
        let path = ''
        try {
          if (typeof window !== 'undefined' && window.__DSH_HOST_PATHS__ !== undefined
            && typeof window.__DSH_HOST_PATHS__.pathFor === 'function') {
            path = String(window.__DSH_HOST_PATHS__.pathFor(file) ?? '')
          }
        } catch {
          path = ''
        }
        if (path === '' && typeof file.path === 'string') path = file.path
        if (path === '') {
          setError(t('keyBrowseUnavailable'))
          return
        }
        set('keyPath')(path)
      }

      const submit = async (connectAfter) => {
        const port = Number(draft.port)
        if (draft.name.trim() === '') return setError(t('validationName'))
        if (draft.host.trim() === '') return setError(t('validationHost'))
        if (draft.username.trim() === '') return setError(t('validationUsername'))
        if (!Number.isInteger(port) || port < 1 || port > 65535) return setError(t('validationPort'))
        if (draft.authType === 'password' && draft.password === '' && !(existing && existing.hasPassword)) {
          return setError(t('validationPassword'))
        }
        if (draft.authType === 'key' && draft.keyPath.trim() === '') return setError(t('validationKey'))
        setBusy(true)
        setError('')
        try {
          const payload = {
            id: draft.id,
            name: draft.name,
            host: draft.host,
            port,
            username: draft.username,
            authType: draft.authType,
            keyPath: draft.keyPath,
            remoteRoot: draft.remoteRoot,
            readOnly: draft.readOnly,
          }
          if (draft.password !== '') payload.password = draft.password
          if (draft.passphrase !== '') payload.passphrase = draft.passphrase
          const saved = await call(API.save, payload)
          props.onSaved(saved.connection, connectAfter === true ? saved.connection.id : undefined)
        } catch (failure) {
          setError(errorText(t, failure))
        } finally {
          setBusy(false)
        }
      }

      return h('form', {
        style: { ...styles.card, display: 'grid', gap: 10 },
        onSubmit: (event) => {
          event.preventDefault()
          void submit(false)
        },
        onKeyDown: (event) => {
          if (event.key === 'Escape') props.onCancel()
        },
      },
        h('h3', { style: { margin: 0, fontSize: 15 } }, existing ? t('edit') : t('add')),
        error === '' ? null : h('div', { style: styles.notice(colors.error), role: 'alert' }, error),
        h('div', { style: { display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 10 } },
          h(Field, { label: t('name'), required: true, value: draft.name, onChange: set('name') }),
          h(Field, { label: t('host'), required: true, value: draft.host, onChange: set('host'), placeholder: '192.168.1.10' }),
          h(Field, { label: t('port'), required: true, value: draft.port, inputMode: 'numeric', onChange: set('port') }),
          h(Field, { label: t('username'), required: true, value: draft.username, onChange: set('username'), placeholder: 'root' }),
          h(Field, { label: t('root'), value: draft.remoteRoot, onChange: set('remoteRoot'), placeholder: '/home/user/project' }),
          h('label', { style: styles.field },
            h('span', null, t('authType')),
            h('select', {
              value: draft.authType,
              onChange: (event) => set('authType')(event.target.value),
              style: styles.input,
            },
              h('option', { value: 'password' }, t('passwordOption')),
              h('option', { value: 'key' }, t('keyOption')))),
          draft.authType === 'password'
            ? h(Field, {
                label: t('password'),
                required: !(existing && existing.hasPassword),
                value: draft.password,
                type: 'password',
                autoComplete: 'new-password',
                onChange: set('password'),
                placeholder: existing && existing.hasPassword ? t('passwordKeepHint') : '',
              })
            : h(React.Fragment, null,
                h('div', { style: styles.field, role: 'group' },
                  h('span', null, `${t('keyPath')} *`),
                  h('div', { style: styles.row },
                    h('input', {
                      value: draft.keyPath,
                      autoComplete: 'off',
                      placeholder: 'C:\\Users\\you\\.ssh\\id_ed25519',
                      onChange: (event) => set('keyPath')(event.target.value),
                      style: { ...styles.input, flex: '1 1 220px', minWidth: 0 },
                    }),
                    h('button', {
                      type: 'button',
                      style: styles.button,
                      disabled: busy || browsingKey,
                      onClick: () => { void pickKeyFile() },
                    }, browsingKey ? t('browsing') : t('browse'))),
                  h('input', {
                    ref: fileInputRef,
                    type: 'file',
                    tabIndex: -1,
                    'aria-hidden': 'true',
                    style: { display: 'none' },
                    onChange: onKeyFileChosen,
                  }),
                  h('span', { style: styles.hint }, t('keyBrowseHint'))),
                h(Field, {
                  label: t('passphrase'),
                  value: draft.passphrase,
                  type: 'password',
                  onChange: set('passphrase'),
                  placeholder: existing && existing.hasPassphrase ? t('passphraseKeepHint') : '',
                })),
          h('label', { style: styles.switchRow },
            h('input', { type: 'checkbox', checked: draft.readOnly, onChange: (event) => set('readOnly')(event.target.checked) }),
            h('span', null, t('readOnlyConn')))),
        h('p', { style: styles.hint }, t('readOnlyHint')),
        h('div', { style: styles.row },
          h('button', { type: 'submit', style: styles.button, disabled: busy }, busy ? t('saving') : t('save')),
          existing
            ? h('button', {
                type: 'button',
                style: styles.primary,
                disabled: busy,
                onClick: () => { void submit(true) },
              }, busy ? t('connecting') : t('saveAndConnect'))
            : null,
          h('button', { type: 'button', style: styles.button, disabled: busy, onClick: props.onCancel }, t('cancel'))))
    }

    function HostKeyDialog(props) {
      const t = props.t
      const [busy, setBusy] = React.useState(false)
      const changed = props.previousFingerprint !== undefined && props.previousFingerprint !== null
      const primaryRef = React.useRef(null)
      React.useEffect(() => {
        if (primaryRef.current !== null) primaryRef.current.focus()
      }, [])
      return h('div', { style: styles.modal },
        h('div', {
          style: styles.modalCard,
          role: 'dialog',
          'aria-modal': 'true',
          'aria-labelledby': 'dsh-ssh-scper-hostkey-title',
          onKeyDown: (event) => {
            if (event.key === 'Escape') props.onCancel()
          },
        },
          h('h3', { id: 'dsh-ssh-scper-hostkey-title', style: { margin: 0, fontSize: 16 } }, t('hostKeyTitle')),
          h('p', { style: { margin: 0, color: changed ? colors.error : colors.textDim } }, changed ? t('hostKeyChanged') : t('hostKeyBody')),
          h('p', { style: { ...styles.hint, color: colors.textDim } }, `${t('hostKeyTarget')}: ${props.target}`),
          h('div', { style: {
            border: `1px solid ${changed ? colors.error : colors.border}`,
            borderRadius: colors.radiusSm,
            padding: 10,
            display: 'grid',
            gap: 4,
            background: colors.bgSoft,
          } },
            h('code', { style: styles.mono }, props.fingerprint.value),
            changed ? h('span', { style: { fontSize: 12, color: colors.textDim } }, `${t('hostKeyPrevious')}: ${props.previousFingerprint}`) : null),
          h('div', { style: styles.row },
            h('button', {
              ref: primaryRef,
              type: 'button',
              style: changed ? styles.dangerSolid : styles.primary,
              disabled: busy,
              onClick: async () => {
                setBusy(true)
                try {
                  await props.onTrust()
                } finally {
                  setBusy(false)
                }
              },
            }, busy
              ? t('busy')
              : (changed
                  ? (props.enableAfter === false ? t('hostKeyChangedPin') : t('hostKeyChangedTrust'))
                  : (props.enableAfter ? t('hostKeyTrust') : t('hostKeyPin')))),
            h('button', { type: 'button', style: styles.button, disabled: busy, onClick: props.onCancel }, t('cancel')))))
    }

    function ImportDialog(props) {
      const t = props.t
      const [busy, setBusy] = React.useState(true)
      const [error, setError] = React.useState('')
      const [preview, setPreview] = React.useState(null)
      const [selected, setSelected] = React.useState([])
      React.useEffect(() => {
        call(API.importPreview, {})
          .then((result) => {
            setPreview(result)
            setSelected((result.profiles || []).map((profile) => profile.id))
          })
          .catch((failure) => {
            const notFound = failure && failure.code === 'SSHSCPER_NOT_FOUND'
            setError(notFound ? t('importEmpty') : errorText(t, failure))
          })
          .finally(() => setBusy(false))
      }, [])
      const toggle = (id) => setSelected((current) => (current.includes(id) ? current.filter((item) => item !== id) : [...current, id]))
      return h('div', { style: styles.modal },
        h('div', {
          style: styles.modalCard,
          role: 'dialog',
          'aria-modal': 'true',
          'aria-labelledby': 'dsh-ssh-scper-import-title',
          onKeyDown: (event) => {
            if (event.key === 'Escape') props.onCancel()
          },
        },
          h('h3', { id: 'dsh-ssh-scper-import-title', style: { margin: 0, fontSize: 16 } }, t('importTitle')),
          h('p', { style: { margin: 0, color: colors.textDim } }, t('importHint')),
          preview !== null && preview.source ? h('p', { style: styles.hint }, `${t('importSource')}: ${preview.source}`) : null,
          error === '' ? null : h('div', { style: styles.notice(colors.error), role: 'alert' }, error),
          busy
            ? h('p', { style: styles.hint }, t('busy'))
            : preview === null || (preview.profiles || []).length === 0
              ? h('p', { style: styles.hint }, t('importEmpty'))
              : h('ul', { style: styles.list },
                  preview.profiles.map((profile) => h('li', { key: profile.id, style: { ...styles.card, padding: 10 } },
                    h('label', { style: styles.switchRow },
                      h('input', {
                        type: 'checkbox',
                        checked: selected.includes(profile.id),
                        onChange: () => toggle(profile.id),
                      }),
                      h('span', { style: styles.textColumn },
                        h('strong', null, profile.name),
                        h('span', { style: { color: colors.textDim } }, `${profile.username}@${profile.host}:${profile.port}`),
                        h('span', { style: { fontSize: 12, color: colors.textFaint } },
                          `${profile.authType === 'key' ? `${t('keyOption')}: ${profile.keyPath}` : t('passwordOption')} · ${profile.fingerprint ? t('pinned') : t('unpinned')}`)))))),
          h('div', { style: styles.row },
            h('button', {
              type: 'button',
              style: styles.primary,
              disabled: busy || selected.length === 0 || preview === null,
              onClick: async () => {
                setBusy(true)
                try {
                  const result = await call(API.importCommit, { token: preview.token, ids: selected })
                  props.onDone(result.imported || 0)
                } catch (failure) {
                  setError(errorText(t, failure))
                } finally {
                  setBusy(false)
                }
              },
            }, t('importDo')),
            h('button', { type: 'button', style: styles.button, onClick: props.onCancel }, t('cancel')))))
    }

    /** Breadcrumb label from a crumb record (defensive across shapes). */
    function crumbLabel(crumb) {
      if (typeof crumb === 'string') return crumb
      return String(crumb?.label ?? crumb?.name ?? crumb?.path ?? '')
    }

    /** Parent directory of a path, or '' when the value names no directory. */
    function parentDirectory(path) {
      const value = String(path ?? '').trim()
      if (value === '') return ''
      const match = /^(.*?)[\\/][^\\/]*$/.exec(value)
      if (match === null) return ''
      return match[1] === '' ? '/' : match[1]
    }

    function LocalDirectoryPane(props) {
      const t = props.t
      const [listing, setListing] = React.useState(null)
      const [loading, setLoading] = React.useState(true)
      const [error, setError] = React.useState('')
      const [manualPath, setManualPath] = React.useState('')
      const [nativeBusy, setNativeBusy] = React.useState(false)

      const load = React.useCallback(async (path) => {
        setLoading(true)
        setError('')
        try {
          const result = await call(API.fsList, path === undefined ? {} : { path })
          setListing(result)
          setManualPath(result?.path ?? path ?? '')
        } catch (failure) {
          setError(errorText(t, failure))
        } finally {
          setLoading(false)
        }
      }, [])

      React.useEffect(() => {
        void load(undefined)
      }, [load])

      /** Open the host's OS folder chooser and adopt the picked directory. */
      const browseInExplorer = async () => {
        if (nativeBusy) return
        setError('')
        if (typeof props.pickDirectory !== 'function') {
          setError(t('localBrowseFailed'))
          return
        }
        setNativeBusy(true)
        try {
          const picked = await props.pickDirectory()
          if (typeof picked === 'string' && picked !== '') props.onPick(picked)
        } catch (failure) {
          setError(`${t('localBrowseFailed')} ${String(failure?.message ?? failure)}`)
        } finally {
          setNativeBusy(false)
        }
      }

      const entries = (listing?.entries ?? []).filter((entry) => entry && entry.path)
      const crumbs = Array.isArray(listing?.crumbs) ? listing.crumbs : []
      const canPick = listing !== null && loading === false
      return h('div', { style: { display: 'grid', gap: 10 } },
        h('div', { style: { ...styles.row, gap: 6 } },
          h('button', {
            type: 'button',
            style: styles.primary,
            disabled: nativeBusy || props.busy,
            onClick: () => { void browseInExplorer() },
          }, nativeBusy ? t('browsing') : t('localBrowseExplorer')),
          h('button', {
            type: 'button',
            style: styles.button,
            disabled: loading,
            onClick: async () => {
              // Prefer the crumb chain; fall back to the parent of the current path.
              if (crumbs.length > 1) await load(crumbs[crumbs.length - 2]?.path)
            },
          }, '↑ ' + t('localUp')),
          h('button', { type: 'button', style: styles.button, disabled: loading, onClick: () => load(listing?.path) }, t('localRefresh'))),
        h('p', { style: styles.hint }, t('localHint')),
        h('form', {
          style: styles.row,
          onSubmit: (event) => {
            event.preventDefault()
            const next = manualPath.trim()
            if (next !== '') void load(next)
          },
        },
          h('input', {
            value: manualPath,
            autoComplete: 'off',
            spellCheck: false,
            placeholder: t('localPathPlaceholder'),
            onChange: (event) => setManualPath(event.target.value),
            style: { ...styles.input, flex: '1 1 260px', minWidth: 0 },
          }),
          h('button', { type: 'submit', style: styles.button, disabled: loading }, t('localPathGo'))),
        h('div', { style: { display: 'flex', flexWrap: 'wrap', gap: 4, fontSize: 12 } },
          crumbs.map((crumb, index) => h('button', {
            key: `${crumbLabel(crumb)}-${index}`,
            type: 'button',
            style: { ...styles.button, padding: '1px 6px', fontSize: 12 },
            onClick: () => load(crumb?.path),
          }, crumbLabel(crumb)))),
        error === '' ? null : h('div', { style: styles.notice(colors.error), role: 'alert' }, error),
        loading
          ? h('p', { style: styles.hint }, t('localLoading'))
          : entries.length === 0
            ? h('p', { style: styles.hint }, t('localEmpty'))
            : h('ul', { style: { ...styles.list, maxHeight: 260, overflow: 'auto', border: `1px solid ${colors.borderSoft}`, borderRadius: colors.radiusSm, padding: 6 } },
                entries.map((entry) => h('li', { key: entry.path },
                  h('button', {
                    type: 'button',
                    style: { ...styles.button, width: '100%', textAlign: 'left', border: 'none', background: 'transparent', padding: '4px 6px' },
                    onClick: () => load(entry.path),
                  }, '📁 ' + String(entry.name ?? entry.path))))),
        h('div', { style: styles.row },
          h('button', {
            type: 'button',
            style: styles.button,
            disabled: !canPick || props.busy,
            onClick: () => props.onPick(listing?.path),
          }, t('localSelect')),
          h('button', { type: 'button', style: styles.button, onClick: props.onCancel, disabled: props.busy }, t('cancel'))))
    }

    function RemoteWorkspaceForm(props) {
      const t = props.t
      const [connections, setConnections] = React.useState(() => props.connections ?? [])
      const [connectionId, setConnectionId] = React.useState(() => {
        const supplied = props.connections ?? []
        const preferred = supplied.find((connection) => connection.fingerprint) ?? supplied[0]
        return preferred === undefined ? '' : preferred.id
      })
      const [remoteRoot, setRemoteRoot] = React.useState('.')
      const [name, setName] = React.useState('')
      const [mode, setMode] = React.useState('existing')
      const [busy, setBusy] = React.useState(false)
      const [testing, setTesting] = React.useState(false)
      const [error, setError] = React.useState('')
      const [notice, setNotice] = React.useState('')
      const [hostKey, setHostKey] = React.useState(null)
      const selected = connections.find((connection) => connection.id === connectionId)
      const canCreate = selected !== undefined && Boolean(selected.fingerprint) && remoteRoot.trim() !== '' && !busy

      /** Refresh the saved connections from the Host and keep the selection when it still exists. */
      const reloadConnections = async () => {
        const result = await call(API.state)
        const list = result?.connections ?? []
        setConnections(list)
        setConnectionId((current) => {
          if (current !== '' && list.some((connection) => connection.id === current)) return current
          const preferred = list.find((connection) => connection.fingerprint) ?? list[0]
          return preferred === undefined ? '' : preferred.id
        })
        return list
      }

      React.useEffect(() => {
        let cancelled = false
        call(API.state)
          .then((result) => {
            if (cancelled) return
            const list = result?.connections ?? []
            setConnections(list)
            setConnectionId((current) => {
              if (current !== '' && list.some((connection) => connection.id === current)) return current
              const preferred = list.find((connection) => connection.fingerprint) ?? list[0]
              return preferred === undefined ? '' : preferred.id
            })
          })
          .catch(() => {})
        return () => { cancelled = true }
      }, [])

      /** Probe reachability and offer the fingerprint dialog for an unconfirmed host key. */
      const probe = async (id, list) => {
        setTesting(true)
        setError('')
        setNotice('')
        try {
          const result = await call(API.test, { id })
          if (result.ok) {
            setNotice(t('remoteTested', { ms: result.latencyMs }))
            const target = (list ?? connections).find((connection) => connection.id === id)
            if (result.fingerprint && (target === undefined || !target.fingerprint)) {
              setHostKey({ id, fingerprint: result.fingerprint, previousFingerprint: null })
            }
            await reloadConnections().catch(() => {})
            return
          }
          if (result.fingerprint) {
            setHostKey({
              id,
              fingerprint: result.fingerprint,
              previousFingerprint: result.previousFingerprint ?? null,
            })
            return
          }
          setError(`${t('remoteTestFailed')} ${String(result.message || result.code || '')}`.trim())
        } catch (failure) {
          setError(errorText(t, failure))
        } finally {
          setTesting(false)
        }
      }

      /** Save a new SSH server from the inline form, then test it immediately. */
      const onNewServerSaved = async (connection) => {
        setMode('existing')
        setNotice(t('remoteServerSaved'))
        setConnectionId(connection.id)
        if (typeof connection.remoteRoot === 'string' && connection.remoteRoot !== '') setRemoteRoot(connection.remoteRoot)
        const list = await reloadConnections().catch(() => connections)
        await probe(connection.id, list)
      }

      const create = async () => {
        if (selected === undefined || !selected.fingerprint) {
          setError(t('remotePinRequired'))
          return
        }
        setBusy(true)
        setError('')
        try {
          const result = await call(API.workspaceCreate, {
            connectionId,
            remoteRoot: remoteRoot.trim(),
            name: name.trim(),
          })
          // The new workspace must be routable before its first Session opens.
          await refreshRouting()
          await props.onCreated(result)
        } catch (failure) {
          setError(errorText(t, failure))
        } finally {
          setBusy(false)
        }
      }

      const hostKeyDialog = () => hostKey === null ? null : h(HostKeyDialog, {
        t,
        target: (() => {
          const connection = connections.find((entry) => entry.id === hostKey.id)
          return connection === undefined ? String(hostKey.id) : `${connection.username}@${connection.host}:${connection.port}`
        })(),
        fingerprint: hostKey.fingerprint,
        previousFingerprint: hostKey.previousFingerprint,
        enableAfter: false,
        onCancel: () => setHostKey(null),
        onTrust: async () => {
          const target = hostKey
          try {
            await call(API.pin, { id: target.id, fingerprint: target.fingerprint })
            setHostKey(null)
            setNotice(t('remotePinnedNotice'))
            await reloadConnections().catch(() => {})
          } catch (failure) {
            setHostKey(null)
            setError(`${t('pinFailed')}${errorText(t, failure)}`)
          }
        },
      })

      if (mode === 'new') {
        return h(React.Fragment, null,
          h('p', { style: styles.hint }, t('remoteNewHint')),
          h(ConnectionForm, {
            t,
            initial: null,
            onCancel: () => setMode('existing'),
            onSaved: onNewServerSaved,
          }),
          hostKeyDialog())
      }

      if (connections.length === 0) {
        return h(React.Fragment, null,
          h('p', { style: styles.hint }, t('remoteConnectionEmpty')),
          h('div', { style: styles.row },
            h('button', { type: 'button', style: styles.primary, onClick: () => setMode('new') }, t('remoteAddServer')),
            h('button', { type: 'button', style: styles.button, onClick: props.onCancel }, t('cancel'))),
          hostKeyDialog())
      }

      return h(React.Fragment, null,
        h('div', { style: { display: 'grid', gap: 10 } },
          h('p', { style: styles.hint }, t('remoteHint')),
          h('div', { style: styles.field, role: 'group' },
            h('span', null, t('remoteConnection')),
            h('div', { style: styles.row },
              h('select', {
                value: connectionId,
                style: { ...styles.input, flex: '1 1 220px', minWidth: 0 },
                onChange: (event) => {
                  setConnectionId(event.target.value)
                  setNotice('')
                  setError('')
                },
              }, connections.map((connection) => h('option', { key: connection.id, value: connection.id },
                `${connection.name} — ${connection.username}@${connection.host}:${connection.port}${connection.fingerprint ? '' : ' ⚠'}`))),
              h('button', {
                type: 'button',
                style: styles.button,
                disabled: testing || busy || connectionId === '',
                onClick: () => { void probe(connectionId, connections) },
              }, testing ? t('remoteTesting') : t('remoteTest')),
              h('button', {
                type: 'button',
                style: styles.button,
                disabled: testing || busy,
                onClick: () => setMode('new'),
              }, t('remoteAddServer')))),
          selected !== undefined && !selected.fingerprint
            ? h('div', { style: styles.notice(colors.warn), role: 'status' }, t('remoteNeedPin'))
            : null,
          h(Field, { label: t('remoteRootLabel'), required: true, value: remoteRoot, onChange: setRemoteRoot, placeholder: '/home/user/project、C:\\\\project 或 .' }),
          h(Field, { label: t('remoteNameLabel'), value: name, onChange: setName }),
          notice === '' ? null : h('div', { style: styles.notice(colors.success), role: 'status' }, notice),
          error === '' ? null : h('div', { style: styles.notice(colors.error), role: 'alert' }, error),
          h('div', { style: styles.row },
            h('button', { type: 'button', style: styles.primary, disabled: !canCreate, onClick: () => { void create() } }, busy ? t('remoteCreating') : t('remoteCreate')),
            h('button', { type: 'button', style: styles.button, disabled: busy, onClick: props.onCancel }, t('cancel')))),
        hostKeyDialog())
    }

    function WorkspaceFlow(props) {
      const t = props.t
      const [tab, setTab] = React.useState('local')
      const [notice, setNotice] = React.useState('')
      const [remoteWorkspaces, setRemoteWorkspaces] = React.useState([])
      const [connections, setConnections] = React.useState([])

      React.useEffect(() => {
        if (!props.open) return
        setTab('local')
        setNotice('')
        call(API.state).then((result) => setConnections(result?.connections ?? [])).catch(() => {})
        call(API.workspaceList).then((result) => setRemoteWorkspaces(result?.workspaces ?? [])).catch(() => {})
      }, [props.open])

      if (!props.open) return null
      return h('div', { style: styles.modal },
        h('div', {
          style: { ...styles.modalCard, width: 'min(680px, 100%)' },
          role: 'dialog',
          'aria-modal': 'true',
          'aria-labelledby': 'dsh-ssh-scper-flow-title',
          onKeyDown: (event) => {
            if (event.key === 'Escape') props.onCancel()
          },
        },
          h('h3', { id: 'dsh-ssh-scper-flow-title', style: { margin: 0, fontSize: 16 } }, t('flowTitle')),
          h('div', { style: { ...styles.row, gap: 6 } },
            h('button', {
              type: 'button',
              style: tab === 'local' ? styles.primary : styles.button,
              onClick: () => setTab('local'),
            }, t('tabLocal')),
            h('button', {
              type: 'button',
              style: tab === 'remote' ? styles.primary : styles.button,
              onClick: () => setTab('remote'),
            }, t('tabRemote')),
            remoteWorkspaces.length === 0 ? null : h('span', { style: { ...styles.hint, marginLeft: 'auto' } },
              `${t('remoteWorkspaces')}: ${remoteWorkspaces.filter((row) => row.present).length}`)),
          notice === '' ? null : h('div', { style: styles.notice(colors.success), role: 'status' }, notice),
          tab === 'local'
            ? h(LocalDirectoryPane, {
                t,
                listDirectory: props.listDirectory,
                pickDirectory: props.pickDirectory,
                busy: props.busy,
                onPick: props.onPicked,
                onCancel: props.onCancel,
              })
            : h(RemoteWorkspaceForm, {
                t,
                connections,
                onCancel: props.onCancel,
                onCreated: async (result) => {
                  setNotice(t('remoteCreated'))
                  props.onPicked(result.path)
                },
              })))
    }

    function ConnectionRow(props) {
      const t = props.t
      const connection = props.connection
      const live = props.live
      const pinned = connection.fingerprint !== null && connection.fingerprint !== undefined
      const fingerprintText = pinned ? connection.fingerprint.value : ''
      const nativeText = live === undefined
        ? null
        : live.platform
          ? `${t('nativeAdapter')}: ${live.platform === 'windows' ? 'Windows' : live.platform === 'posix' ? 'POSIX' : String(live.platform)}`
            + `${live.shell ? ` · ${String(live.shell)}` : ''}${live.bashAvailable ? ' · bash' : ''}${live.pwshAvailable ? ' · PowerShell' : ''}`
            + ` · ${t('searchViaSftp')}`
          : `${t('nativeAdapter')}: ${live.helperError ? String(live.helperError).slice(0, 160) : t('helperFallback')}`
      return h('li', { style: { ...styles.card, display: 'grid', gap: 8 } },
        h('div', { style: styles.between },
          h('div', { style: styles.textColumn },
            h('div', { style: styles.row },
              h('strong', null, connection.name),
              props.isActive ? h(Badge, { tone: colors.success }, t('statusEnabled')) : null,
              pinned ? h(Badge, { tone: colors.textFaint }, t('pinned')) : h(Badge, { tone: colors.warn }, t('unpinned'))),
            h('span', { style: { color: colors.textDim, fontSize: 12 } },
              `${connection.username}@${connection.host}:${connection.port}`),
            h('span', { style: { color: colors.textFaint, fontSize: 12 } },
              `${t('root')}: ${connection.remoteRoot}`),
            pinned ? h('code', { style: { ...styles.mono, color: colors.textFaint } }, fingerprintText) : null,
            nativeText === null ? null : h('span', { style: { color: colors.textFaint, fontSize: 12 } }, nativeText)),
          h('div', { style: styles.row },
            h('button', { type: 'button', style: styles.button, disabled: props.busy, onClick: props.onTest }, props.busyAction === 'test' ? t('testing') : t('test')),
            h('button', {
              type: 'button',
              style: props.isActive ? styles.button : styles.primary,
              disabled: props.busy,
              onClick: props.onToggle,
            }, props.isActive ? t('disconnect') : (props.otherActive ? t('switchChannel') : t('connect'))),
            h('button', { type: 'button', style: styles.button, disabled: props.busy, onClick: props.onEdit }, t('edit')),
            pinned
              ? h('button', { type: 'button', style: styles.button, disabled: props.busy, onClick: props.onClearPin }, t('clearPin'))
              : null,
            h('button', { type: 'button', style: styles.danger, disabled: props.busy, onClick: props.onRemove }, t('remove')))))
    }

    function SshScperPage(props) {
      const t = typeof props.t === 'function' ? props.t : boundT
      const [snapshot, setSnapshot] = React.useState(null)
      const [error, setError] = React.useState('')
      const [notice, setNotice] = React.useState('')
      const [view, setView] = React.useState({ kind: 'list' })
      const [busy, setBusy] = React.useState('')
      const [hostKey, setHostKey] = React.useState(null)
      const [remoteWorkspaces, setRemoteWorkspaces] = React.useState([])
      const [remoteOpen, setRemoteOpen] = React.useState(false)

      const refresh = React.useCallback(async () => {
        try {
          const result = await call(API.state)
          setSnapshot(result)
        } catch (failure) {
          setError(errorText(t, failure))
        }
        try {
          const workspaces = await call(API.workspaceList)
          setRemoteWorkspaces(workspaces?.workspaces ?? [])
        } catch {
          // Workspace listing is optional (headless or unavailable registry).
        }
      }, [t])

      React.useEffect(() => {
        void refreshRouting()
        void refresh()
        const timer = setInterval(() => { void refresh() }, 3000)
        return () => clearInterval(timer)
      }, [refresh])

      const liveFor = (id) => (snapshot && snapshot.live ? snapshot.live.find((entry) => entry.id === id) : undefined)
      const connections = snapshot ? snapshot.connections : []
      const activeId = snapshot ? snapshot.activeId : null
      const enabled = Boolean(snapshot && snapshot.enabled)
      const activeLive = enabled ? liveFor(activeId) : undefined

      const showError = (failure, id) => {
        if (failure && (failure.code === 'HOST_KEY_UNKNOWN' || failure.code === 'HOST_KEY_CHANGED') && failure.fingerprint) {
          setHostKey({
            id: failure.id || id || activeId,
            fingerprint: failure.fingerprint,
            previousFingerprint: failure.previousFingerprint,
            enableAfter: true,
          })
          return
        }
        setError(errorText(t, failure))
      }
      const run = async (label, fn, id) => {
        setBusy(label)
        setError('')
        setNotice('')
        try {
          await fn()
        } catch (failure) {
          showError(failure, id)
        } finally {
          setBusy('')
        }
      }

      const enableChannel = async (id) => {
        await run('connect', async () => {
          try {
            await call(API.connect, { id })
            setNotice(t('connected'))
            await refresh()
          } catch (failure) {
            if (failure.code === 'HOST_KEY_UNKNOWN' || failure.code === 'HOST_KEY_CHANGED') {
              setHostKey({
                id,
                fingerprint: failure.fingerprint,
                previousFingerprint: failure.previousFingerprint,
                enableAfter: true,
              })
              return
            }
            throw failure
          }
        }, id)
      }

      const confirmHostKey = async (target, enableAfter) => {
        await call(API.pin, { id: target.id, fingerprint: target.fingerprint })
        if (enableAfter) {
          await call(API.connect, { id: target.id })
          setNotice(t('connected'))
        } else {
          setNotice(t('pinSaved'))
        }
        await refresh()
      }

      return h('div', { style: styles.page, 'data-dsh-ssh-scper': '' },
        h('style', null, styles.localStyle),
        h('div', null,
          h('h2', { style: styles.title }, t('title')),
          h('p', { style: styles.intro }, t('intro')),
          h('p', { style: styles.hint }, t('platformVault'))),
        error === '' ? null : h('div', { style: styles.notice(colors.error), role: 'alert' }, `${t('errorPrefix')}${error}`),
        notice === '' ? null : h('div', { style: styles.notice(colors.success), role: 'status' }, notice),
        snapshot && snapshot.lastError && !enabled
          ? h('div', { style: styles.notice(colors.warn), role: 'status' }, `${t('lastError')}: ${String(snapshot.lastError).slice(0, 400)}`)
          : null,
        h('div', { style: { ...styles.card, display: 'grid', gap: 10 } },
          h('div', { style: styles.between },
            h('div', { style: styles.row },
              h(Badge, { tone: enabled ? colors.success : colors.textFaint }, enabled ? t('statusEnabled') : t('statusDisabled')),
              enabled && activeLive ? h('span', { style: { color: colors.textDim, fontSize: 12 } },
                `${t('activeRoot')}: ${activeLive.remoteRoot}`) : null),
            h('div', { style: styles.row },
              h('label', { style: styles.switchRow, title: t('readOnlyHint') },
                h('input', {
                  type: 'checkbox',
                  checked: Boolean(snapshot && snapshot.readOnly),
                  disabled: busy !== '',
                  onChange: (event) => {
                    const next = event.target.checked
                    void run('readonly', async () => {
                      await call(API.readOnly, { readOnly: next })
                      await refresh()
                    }, activeId)
                  },
                }),
                h('span', null, t('readOnly'))),
              enabled
                ? h('button', {
                    type: 'button',
                    style: styles.button,
                    disabled: busy !== '',
                    title: t('disableHint'),
                    onClick: () => run('disable', async () => {
                      await call(API.disable, {})
                      setNotice(t('disabled'))
                      await refresh()
                    }),
                  }, t('disable'))
                : null)),
          h('div', { style: styles.row },
            h('label', { style: styles.switchRow, title: t('autoConnectHint') },
              h('input', {
                type: 'checkbox',
                checked: Boolean(snapshot && snapshot.autoConnect),
                disabled: busy !== '',
                onChange: (event) => {
                  const next = event.target.checked
                  void run('autoconnect', async () => {
                    await call(API.autoConnect, { autoConnect: next })
                    await refresh()
                  })
                },
              }),
              h('span', null, t('autoConnect')))),
          h('p', { style: { ...styles.hint, margin: 0 } }, t('enabledForNewSessions'))),
        h('div', { style: styles.between },
          h('h3', { style: { margin: 0, fontSize: 15 } }, t('remoteWorkspaces')),
          h('button', {
            type: 'button',
            style: styles.button,
            onClick: () => setRemoteOpen(true),
          }, t('remoteCreate'))),
        remoteWorkspaces.length === 0
          ? h('p', { style: { ...styles.hint, margin: 0 } }, t('remoteWorkspaceEmpty'))
          : h('ul', { style: styles.list },
              remoteWorkspaces.map((row) => h('li', { key: row.workspaceId, style: { ...styles.card, padding: 10, display: 'grid', gap: 4 } },
                h('div', { style: styles.between },
                  h('div', { style: styles.textColumn },
                    h('div', { style: styles.row },
                      h(RemoteFolderGlyph, { size: 16 }),
                      h('strong', null, row.title || row.workspaceId),
                      h(Badge, { tone: colors.accent }, t('previewRemoteBadge'))),
                    h('span', { style: { color: colors.textDim, fontSize: 12 } },
                      `${row.username || '?'}@${row.host || '?'} · ${t('root')}: ${row.remoteRoot}`),
                    h('span', { style: { color: colors.textFaint, fontSize: 12 } }, row.localPath)),
                  h('div', { style: styles.row },
                    row.present ? null : h(Badge, { tone: colors.warn }, t('remoteWorkspaceStale')),
                    h('button', {
                      type: 'button',
                      style: styles.danger,
                      disabled: busy !== '',
                      onClick: () => {
                        if (!window.confirm(t('remoteWorkspaceRemoveConfirm'))) return
                        void run('workspace-remove', async () => {
                          await call(API.workspaceRemove, { workspaceId: row.workspaceId })
                          await refreshRouting()
                          await refresh()
                        })
                      },
                    }, t('remoteWorkspaceRemove'))))))),
        h('div', { style: styles.between },
          h('h3', { style: { margin: 0, fontSize: 15 } }, t('connections')),
          h('div', { style: styles.row },
            h('button', { type: 'button', style: styles.primary, onClick: () => setView({ kind: 'form', initial: null }) }, t('add')),
            h('button', { type: 'button', style: styles.button, onClick: () => setView({ kind: 'import' }) }, t('importBtn')))),
        view.kind === 'form'
          ? h(ConnectionForm, {
              t,
              initial: view.initial,
              onCancel: () => setView({ kind: 'list' }),
              onSaved: async (connection, connectId) => {
                setNotice(t('saved'))
                setView({ kind: 'list' })
                await refresh()
                if (connectId !== undefined) await enableChannel(connection.id)
              },
            })
          : null,
        connections.length === 0
          ? h('p', { style: styles.intro }, t('empty'))
          : h('ul', { style: styles.list }, connections.map((connection) => h(ConnectionRow, {
              key: connection.id,
              t,
              connection,
              live: liveFor(connection.id),
              isActive: enabled && activeId === connection.id,
              otherActive: enabled && activeId !== connection.id,
              busy: busy !== '',
              busyAction: busy,
              onTest: () => run('test', async () => {
                const result = await call(API.test, { id: connection.id })
                if (result.ok) {
                  setNotice(t('testedOk', { ms: result.latencyMs }))
                  if (!result.fingerprint || connection.fingerprint) return
                  setHostKey({ id: connection.id, fingerprint: result.fingerprint, previousFingerprint: null, enableAfter: false })
                } else if (result.fingerprint) {
                  setHostKey({ id: connection.id, fingerprint: result.fingerprint, previousFingerprint: result.previousFingerprint, enableAfter: false })
                } else {
                  setError(String(result.message || result.code || 'test failed'))
                }
              }, connection.id),
              onToggle: () => {
                if (enabled && activeId === connection.id) {
                  void run('disconnect', async () => {
                    await call(API.disconnect, { id: connection.id })
                    setNotice(t('disconnected'))
                    await refresh()
                  }, connection.id)
                } else {
                  void enableChannel(connection.id)
                }
              },
              onEdit: () => setView({ kind: 'form', initial: connection }),
              onClearPin: () => {
                if (window.confirm(t('clearPinConfirm'))) {
                  void run('clear', async () => {
                    await call(API.clearFingerprint, { id: connection.id })
                    setNotice(connection.id === activeId ? t('disabled') : t('saved'))
                    await refresh()
                  }, connection.id)
                }
              },
              onRemove: () => {
                if (window.confirm(t('removeConfirm'))) {
                  void run('remove', async () => {
                    await call(API.remove, { id: connection.id })
                    setNotice(connection.id === activeId ? t('disabled') : t('saved'))
                    await refresh()
                  }, connection.id)
                }
              },
            }))),
        view.kind === 'import'
          ? h(ImportDialog, {
              t,
              onCancel: () => setView({ kind: 'list' }),
              onDone: async (count) => {
                setView({ kind: 'list' })
                setNotice(t('imported', { n: count }))
                await refresh()
              },
            })
          : null,
        remoteOpen
          ? h('div', { style: styles.modal },
              h('div', {
                style: { ...styles.modalCard, width: 'min(620px, 100%)' },
                role: 'dialog',
                'aria-modal': 'true',
                'aria-labelledby': 'dsh-ssh-scper-remote-workspace-title',
                onKeyDown: (event) => {
                  if (event.key === 'Escape') setRemoteOpen(false)
                },
              },
                h('h3', { id: 'dsh-ssh-scper-remote-workspace-title', style: { margin: 0, fontSize: 16 } }, t('remoteCreate')),
                h(RemoteWorkspaceForm, {
                  t,
                  connections,
                  onCancel: () => setRemoteOpen(false),
                  onCreated: async (result) => {
                    setRemoteOpen(false)
                    setNotice(t('remoteCreated'))
                    await refresh()
                    if (typeof props.openWorkspace === 'function') {
                      try {
                        await props.openWorkspace(result.workspaceId)
                      } catch (failure) {
                        setError(errorText(t, failure))
                      }
                    }
                  },
                })))
          : null,
        hostKey === null
          ? null
          : h(HostKeyDialog, {
              t,
              target: (() => {
                const connection = connections.find((entry) => entry.id === hostKey.id)
                return connection === undefined ? String(hostKey.id) : `${connection.username}@${connection.host}:${connection.port}`
              })(),
              fingerprint: hostKey.fingerprint,
              previousFingerprint: hostKey.previousFingerprint,
              enableAfter: hostKey.enableAfter,
              onCancel: () => setHostKey(null),
              onTrust: async () => {
                const target = hostKey
                setHostKey(null)
                await run('pin', async () => {
                  await confirmHostKey(target, target.enableAfter)
                }, target.id)
              },
            }))
    }

    const PREVIEW_LINE_HEIGHT = 20
    /** Rendered-line budget: a large source file must not build a huge DOM. */
    const PREVIEW_MAX_LINES = 5000

    /** The first `count` complete lines of `text`, and whether that is all of it. */
    function firstLineChunk(text, count, totalLines) {
      if (text === '' || totalLines <= count) return { text, complete: true, shown: totalLines }
      let index = -1
      for (let line = 0; line < count; line += 1) {
        index = text.indexOf('\n', index + 1)
        if (index === -1) return { text, complete: true, shown: totalLines }
      }
      return { text: text.slice(0, index), complete: false, shown: count }
    }

    const previewStyles = {
      root: {
        display: 'flex',
        flexDirection: 'column',
        height: '100%',
        minHeight: 0,
        minWidth: 0,
        background: colors.bgBase,
        color: colors.text,
        fontSize: 13,
        lineHeight: 1.5,
      },
      header: {
        display: 'flex',
        alignItems: 'flex-start',
        justifyContent: 'space-between',
        gap: 10,
        padding: '10px 14px 8px',
        borderBottom: `1px solid ${colors.borderSoft}`,
        flex: '0 0 auto',
        minWidth: 0,
      },
      titleColumn: { display: 'grid', gap: 2, minWidth: 0, flex: '1 1 auto' },
      fileName: { fontWeight: 600, fontSize: 13, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' },
      filePath: {
        fontFamily: styles.mono.fontFamily,
        fontSize: 11.5,
        color: colors.textFaint,
        overflow: 'hidden',
        textOverflow: 'ellipsis',
        whiteSpace: 'nowrap',
      },
      actions: { display: 'flex', alignItems: 'center', gap: 6, flex: '0 0 auto', flexWrap: 'wrap', justifyContent: 'flex-end' },
      smallButton: {
        padding: '3px 8px',
        borderRadius: colors.radiusSm,
        border: `1px solid ${colors.border}`,
        background: colors.bgSoft,
        color: colors.text,
        cursor: 'pointer',
        fontSize: 12,
        fontFamily: 'inherit',
        whiteSpace: 'nowrap',
      },
      centered: {
        flex: '1 1 auto',
        minHeight: 0,
        display: 'grid',
        placeItems: 'center',
        gap: 8,
        padding: 24,
        textAlign: 'center',
        color: colors.textDim,
        overflow: 'auto',
        overflowWrap: 'anywhere',
      },
      errorCard: { display: 'grid', gap: 8, maxWidth: 520, justifyItems: 'center', minWidth: 0 },
      notice: { color: colors.textFaint, fontSize: 12, maxWidth: 560, overflowWrap: 'anywhere' },
      truncated: {
        padding: '6px 14px',
        color: colors.warn,
        fontSize: 12,
        borderBottom: `1px solid ${colors.borderSoft}`,
        flex: '0 0 auto',
      },
      scroller: { flex: '1 1 auto', minHeight: 0, overflow: 'auto', background: colors.bgBase },
      row: { display: 'flex', alignItems: 'flex-start', minWidth: 'min-content', position: 'relative' },
      gutter: {
        position: 'sticky',
        left: 0,
        zIndex: 1,
        margin: 0,
        padding: '10px 8px 12px',
        textAlign: 'right',
        color: colors.textFaint,
        background: colors.bgBase,
        borderRight: `1px solid ${colors.borderSoft}`,
        fontFamily: styles.mono.fontFamily,
        fontSize: 12,
        lineHeight: `${PREVIEW_LINE_HEIGHT}px`,
        userSelect: 'none',
        flex: '0 0 auto',
      },
      code: {
        margin: 0,
        padding: '10px 14px 12px',
        fontFamily: styles.mono.fontFamily,
        fontSize: 12,
        lineHeight: `${PREVIEW_LINE_HEIGHT}px`,
        whiteSpace: 'pre',
        tabSize: 4,
        color: colors.text,
        flex: '0 0 auto',
      },
      codeWrapped: { whiteSpace: 'pre-wrap', overflowWrap: 'anywhere', wordBreak: 'break-word' },
      highlight: {
        position: 'absolute',
        left: 0,
        right: 0,
        height: PREVIEW_LINE_HEIGHT,
        background: 'rgba(255, 199, 0, .18)',
        pointerEvents: 'none',
      },
      image: { maxWidth: '100%', maxHeight: '100%', objectFit: 'contain', background: colors.bgSoft, borderRadius: colors.radiusSm },
      moreRow: { padding: '10px 14px 18px' },
      footer: {
        flex: '0 0 auto',
        display: 'flex',
        alignItems: 'center',
        gap: 8,
        justifyContent: 'space-between',
        padding: '6px 14px',
        borderTop: `1px solid ${colors.borderSoft}`,
        color: colors.textFaint,
        fontSize: 11.5,
        minWidth: 0,
      },
    }

    /**
     * Right-Sidebar body for one remote file.
     *
     * The address is a normal Session file address, so the click that produced
     * it needs no plugin-specific knowledge; only the read changes from the
     * local filesystem to the plugin's SSH channel.
     */
    function RemoteFilePreview(props) {
      const t = props.t
      const { tab } = props.useTabInfo()
      const parsed = React.useMemo(() => parseSessionFileAddress(tab.contentId), [tab.contentId])
      const binding = parsed === undefined ? undefined : bindingForSession(parsed.sessionId)
      const workspaceId = binding === undefined ? '' : String(binding.workspaceId ?? '')
      const path = parsed === undefined ? '' : parsed.path
      const sessionId = parsed === undefined ? String(props.sessionId ?? '') : parsed.sessionId
      const lineParam = tab.navigation.params !== undefined && typeof tab.navigation.params.line === 'number'
        ? Math.floor(tab.navigation.params.line)
        : undefined
      const revision = tab.navigation.revision
      const [state, setState] = React.useState({ status: 'loading' })
      const [wrap, setWrap] = React.useState(false)
      const [copied, setCopied] = React.useState(false)
      const [highlight, setHighlight] = React.useState(null)
      const [routingEpoch, setRoutingEpoch] = React.useState(0)
      const [lineBudget, setLineBudget] = React.useState(PREVIEW_MAX_LINES)
      const requestRef = React.useRef(0)
      const scrollRef = React.useRef(null)
      const copyTimerRef = React.useRef(undefined)

      React.useEffect(() => () => {
        if (copyTimerRef.current !== undefined) clearTimeout(copyTimerRef.current)
      }, [])

      // A tab restored from the saved layout can mount before the routing cache
      // knows the bindings; refresh once and let the derived workspace id retry.
      React.useEffect(() => {
        if (routing.refreshed) return undefined
        let cancelled = false
        void refreshRouting().then(() => {
          if (!cancelled) setRoutingEpoch((value) => value + 1)
        })
        return () => { cancelled = true }
      }, [])

      const load = React.useCallback(async () => {
        if (parsed === undefined) {
          setState({ status: 'error', message: t('previewInvalidAddress'), code: 'INVALID_ADDRESS' })
          return
        }
        const request = requestRef.current + 1
        requestRef.current = request
        setState({ status: 'loading' })
        try {
          const payload = await call(API.previewRead, { sessionId, workspaceId, path })
          if (requestRef.current !== request) return
          setState({ status: 'ready', payload })
        } catch (failure) {
          if (requestRef.current !== request) return
          setState({ status: 'error', message: errorText(t, failure), code: failure && failure.code })
        }
      }, [parsed, path, sessionId, workspaceId, t])

      React.useEffect(() => { void load() }, [load, revision, routingEpoch])

      // A tool row's line reference navigates the open tab; land on that line.
      React.useEffect(() => {
        if (state.status !== 'ready' || state.payload.kind !== 'text' || lineParam === undefined) return undefined
        if (lineParam > lineBudget) {
          setLineBudget(Math.max(PREVIEW_MAX_LINES, Math.ceil((lineParam + 200) / PREVIEW_MAX_LINES) * PREVIEW_MAX_LINES))
          return undefined
        }
        const scroller = scrollRef.current
        if (scroller === null) return undefined
        const top = Math.max(0, (lineParam - 1) * PREVIEW_LINE_HEIGHT - Math.floor(scroller.clientHeight / 3))
        scroller.scrollTop = top
        setHighlight(lineParam)
        const timer = setTimeout(() => setHighlight(null), 1600)
        return () => clearTimeout(timer)
      }, [state, lineParam, revision, lineBudget])

      const copy = React.useCallback(async () => {
        if (state.status !== 'ready' || state.payload.kind !== 'text') return
        try {
          await navigator.clipboard.writeText(state.payload.text)
          setCopied(true)
          if (copyTimerRef.current !== undefined) clearTimeout(copyTimerRef.current)
          copyTimerRef.current = setTimeout(() => setCopied(false), 1500)
        } catch {
          setCopied(false)
        }
      }, [state])

      const payload = state.status === 'ready' ? state.payload : undefined
      React.useEffect(() => { setLineBudget(PREVIEW_MAX_LINES) }, [payload])
      const remotePath = payload === undefined ? path : payload.path
      const connectionLabel = payload === undefined || payload.connection === undefined
        ? t('previewRemoteBadge')
        : `${payload.connection.username}@${payload.connection.host}`

      const header = h('div', { style: previewStyles.header },
        h('div', { style: previewStyles.titleColumn },
          h('div', { style: previewStyles.fileName, title: remotePath }, fileNameOf(tab.contentId)),
          h('div', { style: previewStyles.filePath, title: remotePath }, remotePath === '' ? tab.contentId : remotePath)),
        h('div', { style: previewStyles.actions },
          payload !== undefined && payload.kind === 'text'
            ? h('button', {
                type: 'button',
                style: previewStyles.smallButton,
                onClick: () => setWrap((value) => !value),
              }, wrap ? t('previewWrapOff') : t('previewWrapOn'))
            : null,
          payload !== undefined && payload.kind === 'text'
            ? h('button', { type: 'button', style: previewStyles.smallButton, onClick: () => { void copy() } }, copied ? t('previewCopied') : t('previewCopy'))
            : null,
          h('button', {
            type: 'button',
            style: previewStyles.smallButton,
            disabled: state.status === 'loading',
            onClick: () => { void load() },
          }, t('previewRefresh'))))

      const footer = h('div', { style: previewStyles.footer },
        h('span', { style: { overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } },
          [
            connectionLabel,
            payload === undefined ? null : formatBytes(payload.size),
            payload === undefined || payload.kind !== 'text' ? null : t('previewLines', { n: payload.lines }),
          ].filter((part) => part !== null).join(' · ')),
        h('span', { style: { flex: '0 0 auto' } }, t('previewRemoteBadge')))

      let body
      if (state.status === 'loading') {
        body = h('div', { style: previewStyles.centered, role: 'status', 'aria-busy': 'true' }, t('previewLoading'))
      } else if (state.status === 'error') {
        body = h('div', { style: previewStyles.centered },
          h('div', { style: previewStyles.errorCard },
            h('strong', { style: { color: colors.error } }, t('previewUnavailable')),
            h('div', null, state.message),
            state.code === 'NOT_REMOTE_SESSION' ? h('div', { style: previewStyles.notice }, t('previewNotRemote')) : null,
            h('button', { type: 'button', style: previewStyles.smallButton, onClick: () => { void load() } }, t('previewRetry'))))
      } else if (payload.kind === 'image') {
        body = h('div', { style: previewStyles.centered },
          h('img', {
            src: `data:${payload.mime};base64,${payload.dataBase64}`,
            alt: fileNameOf(tab.contentId),
            style: previewStyles.image,
          }))
      } else if (payload.kind === 'binary') {
        body = h('div', { style: previewStyles.centered },
          payload.reason === 'encoding' ? t('previewEncoding') : t('previewBinary'))
      } else {
        const chunk = firstLineChunk(payload.text, lineBudget, payload.lines)
        const numbers = chunk.shown > 0
          ? Array.from({ length: chunk.shown }, (_, index) => index + 1).join('\n')
          : ''
        body = h(React.Fragment, null,
          payload.truncated
            ? h('div', { style: previewStyles.truncated }, t('previewTruncated', { size: formatBytes(payload.size) }))
            : null,
          h('div', { style: previewStyles.scroller, ref: scrollRef },
            h('div', { style: previewStyles.row },
              wrap ? null : h('pre', { style: previewStyles.gutter, 'aria-hidden': 'true' }, numbers),
              h('pre', { style: wrap ? { ...previewStyles.code, ...previewStyles.codeWrapped } : previewStyles.code },
                chunk.text === '' ? t('previewEmpty') : chunk.text),
              !wrap && highlight !== null
                ? h('div', { style: { ...previewStyles.highlight, top: 10 + (highlight - 1) * PREVIEW_LINE_HEIGHT } })
                : null),
            chunk.complete ? null : h('div', { style: previewStyles.moreRow },
              h('button', {
                type: 'button',
                style: previewStyles.smallButton,
                onClick: () => setLineBudget((value) => value + PREVIEW_MAX_LINES),
              }, t('previewMoreLines')))))
      }

      return h('div', { style: previewStyles.root }, header, body, footer)
    }

    /** Stage-one definition: claim Session file addresses only for remote Sessions. */
    const remotePreviewDefinition = {
      id: PREVIEW_ID,
      kind: PREVIEW_KIND,
      patterns: PREVIEW_PATTERNS,
      priority: 'extension',
      canOpen: (address) => {
        const parsed = parseSessionFileAddress(address)
        return parsed !== undefined && isRemoteSession(parsed.sessionId)
      },
      title: (address) => fileNameOf(address),
    }

    function apply(ctx) {
      clientCtx = ctx
      void refreshRouting()
      ctx.on('connection/reset', () => { void refreshRouting() })
      // The Host half may still be starting when this bundle materializes.
      // Retry until the routing cache is populated, then stop.
      ctx.effect(() => {
        const timer = setInterval(() => {
          if (!routing.refreshed && routing.attempts < 20) void refreshRouting()
        }, 5000)
        return () => clearInterval(timer)
      }, 'dsh-ssh-scper: preview routing retry')
      if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
        ctx.effect(() => {
          const onFocus = () => {
            if (!routing.refreshed) void refreshRouting()
          }
          window.addEventListener('focus', onFocus)
          return () => window.removeEventListener('focus', onFocus)
        }, 'dsh-ssh-scper: preview routing focus')
      }
      ctx.effect(() => ctx.locale.register(NS, { zh, en }), 'dsh-ssh-scper: dictionaries')
      ctx.effect(() => installRemoteWorkspaceIcons(), 'dsh-ssh-scper: remote workspace icons')
      const bound = ctx.locale.bind(NS)
      boundT = bound
      // Replace the workspace-directory flow in the sidebar, the empty-state
      // hero, and the reusable Workspace picker: the first step is now a
      // Local / Remote choice instead of an immediate folder browser.
      const flowInjected = () => ({
        t: bound,
        // The Host's native folder chooser, so the Local tab can open Explorer
        // instead of only walking the in-app list.
        pickDirectory: () => {
          if (ctx.uiWorkspace === undefined || typeof ctx.uiWorkspace.pickDirectory !== 'function') {
            throw new Error('the host directory picker is unavailable in this composition')
          }
          return ctx.uiWorkspace.pickDirectory()
        },
      })
      // A single slot renders its lowest-priority live occupant and throws on a
      // second registration at that same priority. The shipped adaptive
      // directory picker (@deepseek-ai/dsh-host-directory-picker-auto) occupies
      // all three holes at the default priority 0, so the Local/Remote choice
      // claims a lower rank; registering at 0 fails the whole client half
      // instead of merely losing the flow.
      const FLOW_PRIORITY = -1
      const registerFlow = (hole) => ctx.slots.register({
        name: hole,
        priority: FLOW_PRIORITY,
        inject: flowInjected,
      }, WorkspaceFlow)
      ctx.slots.inject('conversation.hero.workspace.directoryFlow', () =>
        ctx.slots.inject('sidebar.workspaces.directoryFlow', () =>
          ctx.slots.inject('workspace.picker.directoryFlow', function* () {
            yield registerFlow('conversation.hero.workspace.directoryFlow')
            yield registerFlow('sidebar.workspaces.directoryFlow')
            yield registerFlow('workspace.picker.directoryFlow')
          })))
      ctx.slots.inject('settings.section', () => ctx.slots.register({
        name: 'settings.section',
        id: 'ssh-scper',
        order: 35,
        label: () => bound('nav'),
        locale: NS,
        inject: () => ({ openWorkspace: (workspaceId) => ctx.uiWorkspace.openWorkspace(workspaceId) }),
      }, SshScperPage))

      // Remote file preview: the right-Sidebar tab type claims Session file
      // addresses for remote Sessions only, so every local preview keeps its
      // shipped behaviour. Registration waits for the sidebar registry and the
      // Session catalog; without either the plugin's other surfaces still load.
      ctx.inject(['sessions', 'sidebarRightTabs'], (scope) => {
        scope.effect(() => scope.sidebarRightTabs.register(remotePreviewDefinition), 'dsh-ssh-scper: remote preview type')
        scope.effect(() => scope.slots.inject('sidebar.right.pane.tab', () => scope.slots.register({
          name: 'sidebar.right.pane.tab',
          key: PREVIEW_ID,
          locale: NS,
        }, RemoteFilePreview)), 'dsh-ssh-scper: remote preview body')
        // New remote Sessions appear in the catalog before the first file click;
        // refresh the Host's remote-session set when its membership changes.
        scope.effect(() => {
          const list = scope.sessions?.list
          if (list === undefined || typeof list.subscribe !== 'function') return undefined
          let timer
          let lastKey = ''
          const sync = () => {
            const byId = list.getSnapshot().byId ?? {}
            const key = Object.keys(byId).sort().join('\u0000')
            if (key === lastKey) return
            lastKey = key
            if (timer !== undefined) clearTimeout(timer)
            timer = setTimeout(() => { void refreshRouting() }, 250)
          }
          const unsubscribe = list.subscribe(sync)
          sync()
          return () => {
            unsubscribe()
            if (timer !== undefined) clearTimeout(timer)
          }
        }, 'dsh-ssh-scper: remote preview routing')
      })
    }

    return { name: 'dsh-ssh-scper', inject: ['slots', 'locale', 'uiWorkspace'], apply }
  },
})
