# Windows PowerShell 5.1 Compatibility Reference

Empirical reference verified against Windows PowerShell `5.1.19041.6456`.

## 1. File Encoding Defaults & Byte Signatures

| Operation | PS 5.1 Default | Leading Bytes (sample `café`) | Safe Alternative |
| :--- | :--- | :--- | :--- |
| `Out-File` / `>` / `>>` | UTF-16LE w/ BOM (`Unicode`) | `FF FE 63 00 61 00 66 00 E9 00` | `[System.IO.File]::WriteAllText($abs, $s, [System.Text.UTF8Encoding]::new($false))` |
| `Set-Content` / `Add-Content` | ANSI (`Default`, e.g., CP1252) | `63 61 66 E9 0D 0A` | `.NET WriteAllText` (BOM-less) or `-Encoding UTF8` (with BOM) |
| `Set-Content -Encoding UTF8` | UTF-8 **with BOM** | `EF BB BF 63 61 66 C3 A9` | `.NET WriteAllText(..., UTF8Encoding($false))` when BOM breaks consumers |
| `Export-Csv` | `ASCII` (`é` -> `?`) | `22 4E 61 6D 65 22 ... "caf?"` | `Export-Csv -NoTypeInformation -Encoding UTF8` |
| `Get-Content` (no BOM) | ANSI (`Default`, e.g., CP1252) | `cafÃ©` mojibake on UTF-8 input | `Get-Content -LiteralPath $p -Encoding UTF8` |
| `.ps1` script without BOM | ANSI (`Default`, e.g., CP1252) | `'café'` parsed as `'cafÃ©'` | Keep `.ps1` pure ASCII, or save with UTF-8 BOM (`EF BB BF`) |

Valid PS 5.1 `-Encoding` values differ by cmdlet:
- `Get-Content` / `Set-Content` / `Add-Content` (`FileSystemCmdletProviderEncoding`): `Unknown`, `String`, `Unicode`, `Byte`, `BigEndianUnicode`, `UTF8`, `UTF7`, `UTF32`, `Ascii`, `Default`, `Oem`, `BigEndianUTF32`.
- `Out-File` (`ValidateSet`): same except no `Byte` or `BigEndianUTF32`.
- `Export-Csv` (`ValidateSet`): `Unicode`, `UTF7`, `UTF8`, `ASCII`, `UTF32`, `BigEndianUnicode`, `Default`, `OEM` (no `Unknown`, `String`, `Byte`, `BigEndianUTF32`).
- (`utf8NoBOM`, `utf8BOM`, and `ansi` do not exist in PS 5.1.)

## 2. PS 7+ to PS 5.1 Replacement Table

| PS 7+ Feature | PS 5.1 Failure Mode | PS 5.1 Replacement |
| :--- | :--- | :--- |
| `cmd1 && cmd2` | Parse error (`InvalidEndOfLine`) | `cmd1; if ($LASTEXITCODE -eq 0) { cmd2 }` (native) or `if ($?)` (cmdlet) |
| `cmd1 \|\| cmd2` | Parse error (`InvalidEndOfLine`) | `cmd1; if ($LASTEXITCODE -ne 0) { cmd2 }` |
| `$a ?? $b` | Parse error (`UnexpectedToken`) | `if ($null -ne $a) { $a } else { $b }` |
| `$a ??= $b` | Parse error (`UnexpectedToken`) | `if ($null -eq $a) { $a = $b }` |
| `$cond ? $a : $b` | Parse error (`UnexpectedToken`) | `if ($cond) { $a } else { $b }` |
| `ForEach-Object -Parallel` | Parses OK; fails at runtime | RunspacePool (`[runspacefactory]::CreateRunspacePool`) or `Start-Job` |
| `ConvertFrom-Json -AsHashtable` | Parses OK; fails at runtime | Convert `PSCustomObject` properties recursively or use `JavaScriptSerializer` |
| `Get-Content -AsByteStream` | Parses OK; fails at runtime | `Get-Content -LiteralPath $p -Encoding Byte` or `[System.IO.File]::ReadAllBytes($abs)` |
| `Join-Path a b c` / `-AdditionalChildPath` | Parses OK; fails at runtime | `Join-Path (Join-Path "a" "b") "c"` or `[System.IO.Path]::Combine("a", "b", "c")` |
| `` "`e[31m" `` / `` "`u{2195}" `` | Parses OK; emits literal `e` / `u{...}` | `"$([char]0x1B)[31m"` / `[char]::ConvertFromUtf32(0x2195)` |
| `$PSNativeCommandUseErrorActionPreference` | Silently ignored | Check `$LASTEXITCODE -ne 0` explicitly |

## 3. Native Command Stderr & Exit Code Truth Table (PS 5.1)

| Invocation | `$ErrorActionPreference` | Native Exit | Script Result | `$?` | `$LASTEXITCODE` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `& exe` (writes stderr) | `'Stop'` | `0` | Continues | `$true` | `0` |
| `$o = & exe 2>&1` (writes stderr) | `'Stop'` | `0` | **Terminates** (`NativeCommandError`) | N/A | N/A |
| `& exe 2>$null` (writes stderr) | `'Stop'` | `0` | **Terminates** (`NativeCommandError`) | N/A | N/A |
| `$o = & exe 2>&1` (writes stderr) | `'Continue'` | `0` | Continues (`$o` contains `ErrorRecord`) | **`$false`** | `0` |
| `& exe` (no stderr) | `'Stop'` | `3` | Continues (does **not** throw) | `$false` | `3` |

## 4. AST Checker Rules (`scripts/check_ps51_script.ps1`)

| Rule ID | Severity | What It Catches |
| :--- | :--- | :--- |
| `PS51.SyntaxError` | ERROR | Any PS 5.1 parser error from `Parser::ParseFile` |
| `PS51.PS7Operator` | ERROR | PS 7+ operators (`&&`, `\|\|`, `??`, `??=`, `? :`) flagged with PS 5.1 fix hints |
| `PS51.NonAsciiNoBom` | ERROR | Non-ASCII bytes (`> 0x7F`) in a file lacking a UTF-8 or UTF-16 BOM |
| `PS51.PS7Feature` | ERROR | Runtime-breaking PS 7+ constructs: `-Parallel`, `-AsHashtable`, `-AsByteStream`, `-Encoding utf8NoBOM/utf8BOM/ansi`, 3+ arg `Join-Path`, `` `e `` / `` `u{...} `` escapes |
| `PS51.GetContentNoEncoding` | ERROR | `Get-Content` (or `gc`/`cat`/`type`) without `-Encoding` (unless splatted) |
| `PS51.OutFileNoEncoding` | ERROR | `Out-File` without `-Encoding` (writes UTF-16LE with BOM) |
| `PS51.SetContentNoEncoding` | ERROR | `Set-Content`/`Add-Content` (`sc`/`ac`) without `-Encoding` (writes ANSI) |
| `PS51.ExportCsvNoEncoding` | ERROR | `Export-Csv` (`epcsv`) without `-Encoding` (writes ASCII) |
| `PS51.Utf8WritesBom` | WARN | `Out-File`/`Set-Content`/`Add-Content`/`Export-Csv` with `-Encoding UTF8` (writes UTF-8 BOM) |
| `PS51.FileRedirectionUtf16` | WARN | `>` / `>>` redirection to a non-`$null` file (writes UTF-16LE with BOM) |
| `PS51.PS7PrefVar` | WARN | Assignment to `$PSNativeCommandUseErrorActionPreference` or `$PSNativeCommandArgumentPassing` |
| `PS51.InvokeWebRequestNoBasicParsing` | WARN | `Invoke-WebRequest` (`iwr`/`curl`/`wget`) without `-UseBasicParsing` |
| `PS51.ConvertToJsonNoDepth` | WARN | `ConvertTo-Json` without `-Depth` (default `2` truncates deeper objects) |

Additional PS 5.1 traps (`VERIFIED`):
- `Get-ChildItem -Recurse` skips directory symlinks/junctions in PS 5.1.
- `Measure-Object -Line` under-counts blank lines; use `@(Get-Content -Encoding UTF8 $p).Count` or `Get-Content -Raw -Encoding UTF8 $p | Measure-Object -Line`.
- `powershell.exe -File` flattens `"A","B","C"` into one literal string for `[string[]]` parameters; use `-Command "& 'script.ps1' -Param @('A','B'); if (-not `$?) { exit 1 }; exit `$LASTEXITCODE"`.
- Actively written logs: read with `[System.IO.File]::Open($abs, 'Open', 'Read', 'ReadWrite')`.

Exit codes: `0` = clean, `1` = errors found (warnings with `-Strict`) or invalid CLI parameters, `2` = missing/empty/unreadable `-Path` target.
