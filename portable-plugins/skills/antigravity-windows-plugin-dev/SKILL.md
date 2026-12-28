---
name: antigravity-windows-plugin-dev
description: >-
  Use when building, validating, or deploying Antigravity Desktop plugins or
  MCP Apps on Windows (strict validation, in-place reload over locked handles,
  ESM paths, stdio HTTP hygiene, and CSP).
---

# Antigravity Desktop Plugin & MCP App Development (Windows)

## 1. Antigravity Desktop vs. VS Code Extensions
- Antigravity Desktop (`%LOCALAPPDATA%\Programs\antigravity\Antigravity.exe`) does **not** load `.vsix` extensions.
- To render a panel natively inside Antigravity Desktop (Side Pane `+` menu and Left Sidebar), ship an **MCP App** (`ui://...`, MIME `text/html;profile=mcp-app`, bundled single-file HTML using `@modelcontextprotocol/ext-apps`) with `com.google.antigravity/ui.entrypoints` (`aux_pane` and/or `global`).

## 2. Passing `agy plugin validate --strict`
- Keep the MCP server key in `mcp_config.json` short (e.g., `neko` instead of repeating the plugin name): prefixed tool names `mcp_<plugin>_<server>_<tool>` must stay <= 64 characters.
- Include `"version": "1.0.0"` in `plugin.json` (missing `version` emits a warning that fails `--strict`), add `"logo": "assets/logo.svg"` (or `.png`) to avoid the generic-icon note, and avoid unknown top-level fields.
- Validate before deploying:
  ```powershell
  agy plugin validate --strict ./<plugin-dir>
  ```

## 3. Deploying Updates While Antigravity Is Running (Windows)
- Do **not** `Remove-Item -Recurse` the installed plugin folder (`%USERPROFILE%\.gemini\config\plugins\<dir>`); running stdio MCP servers hold an open CWD handle on Windows.
- Overwrite files in place and trigger a live server reload:
  ```powershell
  $pluginSrc = "<path-to-built-plugin-dir>"
  $pluginDst = "$env:USERPROFILE\.gemini\config\plugins\<plugin-name>"
  New-Item -ItemType Directory -Force -Path $pluginDst | Out-Null
  Copy-Item -Recurse -Force "$pluginSrc\*" $pluginDst

  if (-not $env:ANTIGRAVITY_LS_ADDRESS) { throw "ANTIGRAVITY_LS_ADDRESS is not set" }
  $headers = @{}
  if ($env:ANTIGRAVITY_CSRF_TOKEN) { $headers['x-codeium-csrf-token'] = $env:ANTIGRAVITY_CSRF_TOKEN }
  $resp = Invoke-RestMethod -Method Post `
    -Uri "http://$($env:ANTIGRAVITY_LS_ADDRESS)/exa.language_server_pb.LanguageServerService/RefreshMcpServers" `
    -ContentType 'application/json' -Headers $headers `
    -Body '{"serverName":"<plugin-name>_<server-key>"}' -ErrorAction Stop
  $resp | ConvertTo-Json -Depth 3
  ```

## 4. Testing Localhost Hooks & MCP Servers in Node.js
- Never use `spawnSync` to run a hook/CLI child process that calls back into an `http.createServer` running in the same Node process (it blocks the event loop and causes timeouts). Use async `spawn`.

## 5. Stdio MCP Server + Localhost HTTP Bridge Hygiene
- **Prevent orphaned port locks on restart**: An `http.createServer` inside a stdio MCP server keeps Node's event loop alive after the host disconnects. Always close the HTTP server and `process.exit(0)` on `rl.on('close')`, `process.stdin.on('end')`, `SIGTERM`, and `SIGINT`, and call `.unref?.()` on background timers.
- **Guard `127.0.0.1` endpoints against CSRF / DNS rebinding / DoS**:
  - Reject any request with an `Origin` header (`403`) or a `Host` header whose hostname (after stripping optional `:<port>`) is not `127.0.0.1` / `localhost` (`403`).
  - Require `Content-Type: application/json` on `POST` (`415`) and enforce a max body size (e.g. 64 KB → `413`).
- **Key per-conversation timers**: Key `PreToolUse` approval dwell timers by `conversationId` in a `Map` rather than a single global timer so parallel tool calls don't cancel each other.

## 6. Windows ESM Paths & Single-File MCP App Bundling
- Always resolve script paths with `fileURLToPath(import.meta.url)` (from `node:url`), never `new URL(import.meta.url).pathname` (which leaves spaces encoded as `%20` and breaks on Windows user paths with spaces).
- When inlining a bundled JS file into an MCP App `app.html`:
  - Escape `</script` via `.replace(/<\/script/gi, '<\\/script')`.
  - Include `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline';" />`.

## 7. MCP App Sync & Polling
- Return `{ seq, events: [] }` on the initial open tool so reopening the pane never replays historical buffered events.
- Use adaptive polling (e.g. `500ms` active / `1500ms` idle) and pause polling when `document.hidden` (`visibilitychange` resumes it).

## 8. Optional Automated UI Check (`100x shots`)
- To catch overflow, clipped text, broken images, or console errors in a bundled MCP App HTML without enabling the `100x` plugin, run the standalone `100x shots` CLI against the local HTML file or dev URL:
  ```powershell
  100x shots .\dist\app.html --viewports 360x720,480x800,1280x800 --fail-on-broken --json
  ```
- Skip when `100x` is not installed or for headless/non-UI plugins.
