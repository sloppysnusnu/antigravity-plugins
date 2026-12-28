---
name: powershell-5-automation
description: >-
  Use when authoring, reviewing, or debugging .ps1 scripts or non-trivial
  Windows PowerShell 5.1 pipelines (PS 5.1 vs 7+ syntax, UTF-8 BOM/encoding,
  native stderr/$LASTEXITCODE, StrictMode arrays, atomic writes; not simple commands).
---

# Windows PowerShell 5.1 Automation Guardrails

## 1. Forbidden PS 7+ Syntax & Runtime Features
- **No PS 7+ operators or params**: do not use `&&`, `||`, `??`, `??=`, `? :`, `ForEach-Object -Parallel`, `ConvertFrom-Json -AsHashtable`, `Get-Content -AsByteStream` (use `-Encoding Byte`), `-Encoding utf8NoBOM`/`utf8BOM`/`ansi`, 3+ arg `Join-Path`, or `` `e ``/`` `u{...} `` escapes (silently emit literal text in PS 5.1).
- See [references/ps51-compatibility-matrix.md](references/ps51-compatibility-matrix.md) for PS 5.1 replacements and byte-level encoding signatures.

## 2. File Encoding Defaults & Safe UTF-8 I/O
- **Sources & reads**: Keep `.ps1` files pure ASCII or save with a UTF-8 BOM (BOM-less UTF-8 `.ps1` parses as Windows-1252). Always pass `-Encoding UTF8` to `Get-Content` and `-LiteralPath` when paths may contain `[` or `]`.
- **Writes**: Never rely on PS 5.1 defaults (`Out-File`/`>` writes UTF-16LE, `Set-Content` writes ANSI, `Export-Csv` writes ASCII, `-Encoding UTF8` adds a BOM). For BOM-less UTF-8, pass an absolute path to .NET:
  ```powershell
  $abs = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
  [System.IO.File]::WriteAllText($abs, $Text, [System.Text.UTF8Encoding]::new($false))
  ```

## 3. Native Commands, Stderr & `$LASTEXITCODE`
- Non-zero native exits do **not** throw under `$ErrorActionPreference = 'Stop'`; check `$LASTEXITCODE -ne 0`.
- Under `'Stop'`, both `2>&1` and `2>$null` turn benign native stderr into terminating `NativeCommandError` even on exit `0`. With `'Continue'`, `2>&1` flips `$?` to `$false` on exit `0`:
  ```powershell
  $prevEap = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  try { $out = & git status --porcelain 2>&1; $code = $LASTEXITCODE } finally { $ErrorActionPreference = $prevEap }
  if ($code -ne 0) { throw "git failed ($code): $(($out | ForEach-Object { $_.ToString() }) -join ' ')" }
  ```

## 4. Quoting, `--%` & `Start-Process`
- Native executables strip unescaped `"` inside strings; prefer `-File`, temp files, or `\"` escaping.
- `Start-Process -ArgumentList` joins `[string[]]` without quoting spaces; pass one pre-quoted string.
- Stop-parsing `--%` stops PS parsing until the end of the line **or the next pipe (`|`)**; `;` and `>` after `--%` pass literally to the native command.

## 5. Strict Mode, Arrays & Atomic File Operations
- Start scripts with `Set-StrictMode -Version Latest` and `$ErrorActionPreference = 'Stop'`.
- Wrap pipeline results in `@(...)` because `$null.Count` and scalar `.Count` throw under StrictMode 2.0+. Guard `if ($null -ne $x)` first since `@($null).Count` is `1`.
- Resolve absolute paths before `.NET` file calls (they use `[Environment]::CurrentDirectory`, not `$PWD`).
- **Atomic writes**: `Move-Item -Force` overwriting an existing file is **not atomic** on Windows (deletes then moves). Swap an existing target via `[System.IO.File]::Replace($tmp, $dst, [NullString]::Value)` (`$null` coerces to `""` and throws) or move a new target via `[System.IO.File]::Move($tmp, $dst)`.

## 6. Headless CLI, Web/JSON & Static Verification
- Invoke scripts with `-File` (preserves `exit N`; `-Command "& 's.ps1'"` collapses non-zero exits to `1`):
  ```powershell
  powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File .\scripts\check_ps51_script.ps1 -Path .\target.ps1 -Strict
  ```
- Pass `-UseBasicParsing` to `Invoke-WebRequest` (avoids IE DOM prompt/hang); only add TLS 1.2 via `-bor` when `[Net.ServicePointManager]::SecurityProtocol -ne 'SystemDefault'` so .NET 4.8 OS-negotiated TLS 1.3 stays intact.
- Always pass `-Depth 10` (or higher) to `ConvertTo-Json` (default depth `2` turns deeper objects into type names).
