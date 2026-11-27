#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dsh-ssh-scper remote helper.

Deployed by the DeepSeek Harness plugin "dsh-ssh-scper" into
<workspace>/.dsh-ssh/agent.py on first connection and kept out of Git through
.git/info/exclude. It speaks newline-delimited JSON on stdin/stdout so the
plugin can run recursive file discovery and content search natively on the
remote host instead of paying one SSH round trip per entry.

Only the Python 3 standard library is used. When ripgrep (`rg`) is installed it
is preferred for search; otherwise a conservative pure-Python fallback skips
hidden and vendor directories.

Protocol: one JSON object per line.
  request  {"id": <int>, "op": "ping"|"glob"|"grep", ...}
  response {"id": <int>, "ok": true, ...} or {"id": <int>, "ok": false, "error": {"code","message"}}
"""

import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys

VERSION = 3
MAX_FILE_BYTES = 4 * 1024 * 1024

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    ".dsh-ssh", ".tox", ".mypy_cache", ".pytest_cache", ".next", ".cache",
}

HAS_RG = shutil.which("rg") is not None


def emit(payload):
    sys.stdout.write(json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def error(message, code="FAILED"):
    return {"ok": False, "error": {"code": code, "message": str(message)}}


def glob_to_regex(pattern):
    """Translate a POSIX glob (supporting **, *, ?, {a,b}) into a compiled regex."""
    out = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "*":
            if i + 1 < len(pattern) and pattern[i + 1] == "*":
                i += 2
                if i < len(pattern) and pattern[i] == "/":
                    out.append("(?:.*/)?")
                    i += 1
                else:
                    out.append(".*")
                continue
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch == "{":
            close = pattern.find("}", i)
            if close != -1:
                alternatives = [re.escape(part) for part in pattern[i + 1:close].split(",")]
                out.append("(?:" + "|".join(alternatives) + ")")
                i = close
            else:
                out.append(re.escape(ch))
        else:
            out.append(re.escape(ch))
        i += 1
    try:
        return re.compile("^" + "".join(out) + "$")
    except re.error:
        return re.compile("^" + re.escape(pattern) + "$")


def iter_files(root, hidden=False):
    if os.path.isfile(root):
        yield root
        return
    for current, dirnames, filenames in os.walk(root):
        if not hidden:
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        else:
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if not hidden and name.startswith("."):
                continue
            yield os.path.join(current, name)


def op_ping(_payload):
    return {
        "ok": True,
        "pong": True,
        "version": VERSION,
        "python": sys.version.split()[0],
        "platform": sys.platform,
        "rg": HAS_RG,
        "home": os.path.expanduser("~"),
    }


def op_glob(payload):
    root = payload.get("path") or "."
    pattern = payload.get("pattern") or "*"
    hidden = bool(payload.get("hidden"))
    max_results = int(payload.get("maxResults") or 200)
    root = os.path.abspath(os.path.expanduser(root))
    if not os.path.exists(root):
        return error("path does not exist: " + root, "ENOENT")
    regex = glob_to_regex(pattern)
    files = []
    if HAS_RG:
        command = ["rg", "--files", "--no-config"]
        if hidden:
            command.append("--hidden")
        command.append("--glob=" + pattern)
        command.append("--")
        command.append(root)
        try:
            completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=120)
            for line in completed.stdout.decode("utf-8", "replace").splitlines():
                if not line.strip():
                    continue
                detected = rg_os_path(line, root) if hasattr_os_path() else line
                try:
                    stat = os.stat(detected)
                except OSError:
                    continue
                files.append({"path": detected, "mtime": int(stat.st_mtime * 1000), "size": stat.st_size})
        except Exception:
            files = []
    if not files:
        for full in iter_files(root, hidden):
            relative = os.path.relpath(full, root).replace(os.sep, "/")
            if not regex.match(relative):
                continue
            try:
                stat = os.stat(full)
            except OSError:
                continue
            files.append({"path": full, "mtime": int(stat.st_mtime * 1000), "size": stat.st_size})
    files.sort(key=lambda item: item["mtime"], reverse=True)
    return {"ok": True, "files": files[:max_results], "truncated": len(files) > max_results}


def hasattr_os_path():
    return False


def rg_os_path(line, root):
    return line


def truthy_setting(payload, name, default=False):
    value = payload.get(name, default)
    return bool(value)


def op_grep(payload):
    root = payload.get("path") or "."
    pattern = payload.get("pattern") or ""
    include = payload.get("include")
    case_insensitive = truthy_setting(payload, "caseInsensitive")
    fixed = truthy_setting(payload, "fixed")
    output_mode = payload.get("outputMode") or "content"
    max_matches = int(payload.get("maxMatches") or 200)
    max_files = int(payload.get("maxFiles") or 200)
    context_lines = int(payload.get("contextLines") or 0)
    root = os.path.abspath(os.path.expanduser(root))
    if not os.path.exists(root):
        return error("path does not exist: " + root, "ENOENT")
    if HAS_RG:
        try:
            return grep_with_rg(root, pattern, include, case_insensitive, fixed, output_mode,
                                max_matches, max_files, context_lines)
        except Exception as exc:  # fall through to the Python scanner
            pass
    return grep_python(root, pattern, include, case_insensitive, fixed, output_mode,
                       max_matches, max_files, context_lines)


def grep_with_rg(root, pattern, include, case_insensitive, fixed, output_mode, max_matches, max_files, context_lines):
    command = ["rg", "--json", "--no-config"]
    if case_insensitive:
        command.append("-i")
    if fixed:
        command.append("-F")
    if include:
        command.append("--glob=" + include)
    if context_lines > 0:
        command.append("-C" + str(context_lines))
    command.extend(["-e", pattern, "--", root])
    completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=180)
    matches = []
    context = []
    files = []
    counts = {}
    stderr = completed.stderr.decode("utf-8", "replace").strip()
    for raw in completed.stdout.decode("utf-8", "replace").splitlines():
        if not raw:
            continue
        try:
            event = json.loads(raw)
        except ValueError:
            continue
        kind = event.get("type")
        data = event.get("data") or {}
        if kind == "begin":
            path = (data.get("path") or {}).get("text")
            if path:
                files.append(path)
            continue
        if kind not in ("match", "context"):
            continue
        path = (data.get("path") or {}).get("text")
        line_number = data.get("line_number")
        text = ((data.get("lines") or {}).get("text") or "").rstrip("\r\n")
        item = {"path": path, "line": line_number, "text": text}
        if kind == "match":
            matches.append(item)
        else:
            context.append(item)
        if len(matches) + len(context) >= max_matches * 4 + 50:
            break
    if output_mode == "files_with_matches":
        unique = []
        seen = set()
        for item in matches:
            if item["path"] not in seen:
                seen.add(item["path"])
                unique.append(item["path"])
        return {"ok": True, "files": unique[:max_files], "truncated": len(unique) > max_files}
    if output_mode == "count":
        for item in matches:
            counts[item["path"]] = counts.get(item["path"], 0) + 1
        rows = [{"path": path, "count": count} for path, count in counts.items()]
        rows.sort(key=lambda row: row["count"], reverse=True)
        return {"ok": True, "counts": rows[:max_files], "truncated": len(rows) > max_files}
    return {
        "ok": True,
        "matches": matches[:max_matches],
        "context": context[:max_matches * 2],
        "truncated": len(matches) > max_matches,
        "stderr": stderr[:2000],
    }


def grep_python(root, pattern, include, case_insensitive, fixed, output_mode, max_matches, max_files, context_lines):
    flags = re.IGNORECASE if case_insensitive else 0
    if fixed:
        matcher = re.compile(re.escape(pattern), flags)
    else:
        try:
            matcher = re.compile(pattern, flags)
        except re.error as exc:
            return error("invalid regex: " + str(exc), "INVALID_PATTERN")
    matches = []
    files = []
    counts = {}
    if os.path.isfile(root):
        candidates = [root]
    else:
        candidates = iter_files(root, False)
    for path in candidates:
        if include and not fnmatch.fnmatch(os.path.basename(path), include):
            continue
        try:
            if os.path.getsize(path) > MAX_FILE_BYTES:
                continue
            with open(path, "rb") as handle:
                raw = handle.read()
        except OSError:
            continue
        if b"\x00" in raw[:8192]:
            continue
        text = raw.decode("utf-8", "replace")
        if pattern not in text and not matcher.search(text):
            continue
        counted = 0
        for line_number, line in enumerate(text.splitlines(), 1):
            if matcher.search(line):
                counted += 1
                if output_mode == "content":
                    matches.append({"path": path, "line": line_number, "text": line})
                if len(matches) >= max_matches:
                    break
        if counted > 0:
            files.append(path)
            counts[path] = counted
        if output_mode == "content" and len(matches) >= max_matches:
            break
        if len(files) >= max_files and output_mode != "content":
            break
    if output_mode == "files_with_matches":
        return {"ok": True, "files": files[:max_files], "truncated": len(files) > max_files}
    if output_mode == "count":
        rows = [{"path": path, "count": count} for path, count in counts.items()]
        rows.sort(key=lambda row: row["count"], reverse=True)
        return {"ok": True, "counts": rows[:max_files], "truncated": len(rows) > max_files}
    return {"ok": True, "matches": matches[:max_matches], "truncated": len(matches) > max_matches}


OPERATIONS = {
    "ping": op_ping,
    "glob": op_glob,
    "grep": op_grep,
}


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "serve":
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                request = json.loads(line)
            except ValueError:
                emit({"ok": False, "error": {"code": "BAD_JSON", "message": "malformed request"}})
                continue
            request_id = request.get("id")
            operation = request.get("op")
            handler = OPERATIONS.get(operation)
            if handler is None:
                emit({"id": request_id, "ok": False, "error": {"code": "UNKNOWN_OP", "message": "unknown op: " + str(operation)}})
                continue
            try:
                result = handler(request)
            except Exception as exc:  # noqa: BLE001 - the helper must never crash the channel
                result = error(str(exc), "HELPER_EXCEPTION")
            result["id"] = request_id
            emit(result)
        return
    if len(sys.argv) > 1 and sys.argv[1] == "ping":
        emit(op_ping({}))
        return
    emit(op_ping({}))


if __name__ == "__main__":
    main()
