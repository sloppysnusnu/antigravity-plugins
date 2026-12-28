<#
.SYNOPSIS
    AST-based Windows PowerShell 5.1 compatibility and footgun checker.
.DESCRIPTION
    Parses PowerShell scripts using System.Management.Automation.Language.Parser
    and checks for PS 5.1 syntax errors, PS 7+ operators and runtime-only
    features, non-ASCII bytes without UTF-8 BOM, and encoding traps on
    Get-Content, Out-File, Set-Content, Add-Content, Export-Csv, and file
    redirections.
.PARAMETER Path
    One or more file or directory paths to inspect. Fails fast with exit code 2
    if any path is empty or does not exist.
.PARAMETER Recurse
    When a Path entry is a directory, recursively scan *.ps1, *.psm1, *.psd1.
.PARAMETER Strict
    Treat warnings as failures (exit code 1).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [string[]]$Path,

    [switch]$Recurse,

    [switch]$Strict
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:ErrorCount = 0
$script:WarnCount = 0

function Write-Diagnostic {
    param(
        [ValidateSet('ERROR', 'WARN')]
        [string]$Severity,
        [string]$RuleId,
        [string]$FilePath,
        [int]$Line,
        [int]$Column,
        [string]$Message
    )
    if ($Severity -eq 'ERROR') {
        $script:ErrorCount++
    } else {
        $script:WarnCount++
    }
    Write-Output ("{0} [{1}] {2}:{3}:{4} {5}" -f $Severity, $RuleId, $FilePath, $Line, $Column, $Message)
}

function Resolve-TargetFiles {
    param(
        [string[]]$InputPaths,
        [bool]$DoRecurse
    )
    if ($null -eq $InputPaths -or $InputPaths.Count -eq 0) {
        [Console]::Error.WriteLine("FATAL: -Path requires at least one file or directory.")
        exit 2
    }

    $results = New-Object System.Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($raw in $InputPaths) {
        if ([string]::IsNullOrWhiteSpace($raw)) {
            [Console]::Error.WriteLine("FATAL: -Path contains an empty or whitespace entry.")
            exit 2
        }
        if (-not (Test-Path -LiteralPath $raw)) {
            [Console]::Error.WriteLine("FATAL: Path not found: $raw")
            exit 2
        }
        $resolved = (Resolve-Path -LiteralPath $raw).ProviderPath
        $item = Get-Item -LiteralPath $resolved -Force
        if ($item.PSIsContainer) {
            $gciParams = @{
                LiteralPath = $resolved
                File        = $true
                Force       = $true
            }
            if ($DoRecurse) {
                $gciParams['Recurse'] = $true
            }
            $found = @(Get-ChildItem @gciParams | Where-Object { $_.Extension -imatch '^\.(ps1|psm1|psd1)$' } | Sort-Object FullName)
            if ($found.Count -eq 0) {
                [Console]::Error.WriteLine("FATAL: No PowerShell files (.ps1/.psm1/.psd1) found in directory: $resolved")
                exit 2
            }
            foreach ($f in $found) {
                if ($seen.Add($f.FullName)) {
                    $results.Add($f.FullName)
                }
            }
        } else {
            if ($seen.Add($resolved)) {
                $results.Add($resolved)
            }
        }
    }
    return $results.ToArray()
}

function Get-NonAsciiLocation {
    param([byte[]]$Bytes)
    $line = 1
    $col = 1
    for ($i = 0; $i -lt $Bytes.Length; $i++) {
        $b = $Bytes[$i]
        if ($b -gt 127) {
            return @{ Line = $line; Column = $col; Byte = $b }
        }
        if ($b -eq 0x0A) {
            $line++
            $col = 1
        } elseif ($b -ne 0x0D) {
            $col++
        }
    }
    return $null
}

function Get-ParameterInfo {
    param([System.Management.Automation.Language.CommandAst]$CmdAst)

    $elements = $CmdAst.CommandElements
    $hasSplat = $false
    $namedParams = @{}
    $positionalCount = 0
    $cmdName = $CmdAst.GetCommandName()

    # Known switch parameters for commands whose positional arg count we inspect
    $joinPathSwitches = @('resolve', 'verbose', 'debug', 'whatif', 'confirm')

    for ($i = 1; $i -lt $elements.Count; $i++) {
        $el = $elements[$i]
        if ($el -is [System.Management.Automation.Language.VariableExpressionAst] -and $el.Splatted) {
            $hasSplat = $true
            continue
        }
        if ($el -is [System.Management.Automation.Language.CommandParameterAst]) {
            $pName = $el.ParameterName
            $argNode = $null
            if ($null -ne $el.Argument) {
                $argNode = $el.Argument
            } elseif (($i + 1) -lt $elements.Count) {
                $nextEl = $elements[$i + 1]
                $isSwitch = $false
                if ($cmdName -ieq 'Join-Path') {
                    foreach ($sw in $joinPathSwitches) {
                        if ($sw.StartsWith($pName.ToLowerInvariant())) {
                            $isSwitch = $true
                            break
                        }
                    }
                }
                if (-not $isSwitch -and -not ($nextEl -is [System.Management.Automation.Language.CommandParameterAst])) {
                    $argNode = $nextEl
                    $i++
                }
            }
            $namedParams[$pName.ToLowerInvariant()] = @{
                Ast = $el
                Arg = $argNode
            }
        } else {
            $positionalCount++
        }
    }

    return @{
        HasSplat        = $hasSplat
        NamedParams     = $namedParams
        PositionalCount = $positionalCount
    }
}

function Find-MatchingParam {
    param(
        [hashtable]$NamedParams,
        [string]$Prefix,
        [string]$FullName = '',
        [int]$MinPrefixLength = 0
    )
    $pfx = $Prefix.ToLowerInvariant()
    $full = $FullName.ToLowerInvariant()
    foreach ($k in $NamedParams.Keys) {
        if ($full -ne '' -and $MinPrefixLength -gt 0) {
            if ($k.Length -ge $MinPrefixLength -and $k.Length -le $full.Length -and $full.StartsWith($k)) {
                return $NamedParams[$k]
            }
        } elseif ($k.StartsWith($pfx)) {
            return $NamedParams[$k]
        }
    }
    return $null
}

function Test-Ps51File {
    param([string]$FilePath)

    # 1. Raw byte check: non-ASCII without UTF-8 (or UTF-16) BOM
    $bytes = [System.IO.File]::ReadAllBytes($FilePath)
    if ($bytes.Length -gt 0) {
        $hasUtf8Bom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
        $hasUtf16Bom = ($bytes.Length -ge 2 -and (
            ($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) -or
            ($bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF)
        ))
        if (-not $hasUtf8Bom -and -not $hasUtf16Bom) {
            $loc = Get-NonAsciiLocation -Bytes $bytes
            if ($null -ne $loc) {
                Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.NonAsciiNoBom' -FilePath $FilePath `
                    -Line $loc.Line -Column $loc.Column `
                    -Message ("Non-ASCII byte 0x{0:X2} without UTF-8 BOM; PS 5.1 reads BOM-less scripts as ANSI/Windows-1252. Use pure ASCII or save with UTF-8 BOM." -f $loc.Byte)
            }
        }
    }

    # 2. Parse with Windows PowerShell 5.1 AST parser
    $tokens = $null
    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($FilePath, [ref]$tokens, [ref]$parseErrors)

    if ($null -ne $parseErrors -and $parseErrors.Count -gt 0) {
        foreach ($pe in $parseErrors) {
            $ext = $pe.Extent
            $line = if ($null -ne $ext) { $ext.StartLineNumber } else { 1 }
            $col = if ($null -ne $ext) { $ext.StartColumnNumber } else { 1 }
            $txt = if ($null -ne $ext) { $ext.Text } else { '' }
            $msg = $pe.Message

            if ($txt -eq '&&' -or $msg -match "token '&&'") {
                Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.PS7Operator' -FilePath $FilePath -Line $line -Column $col `
                    -Message "PS 7+ pipeline chain operator '&&' is invalid in PS 5.1. Use ';' and check `$LASTEXITCODE -eq 0 (native) or `$? (cmdlet)."
            } elseif ($txt -eq '||' -or $msg -match "token '\|\|'") {
                Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.PS7Operator' -FilePath $FilePath -Line $line -Column $col `
                    -Message "PS 7+ pipeline chain operator '||' is invalid in PS 5.1. Use ';' and check `$LASTEXITCODE -ne 0 (native) or -not `$? (cmdlet)."
            } elseif ($txt -eq '??' -or $msg -match "token '\?\?'") {
                Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.PS7Operator' -FilePath $FilePath -Line $line -Column $col `
                    -Message "PS 7+ null-coalescing operator '??' is invalid in PS 5.1. Use 'if (`$null -ne `$x) { `$x } else { `$fallback }'."
            } elseif ($txt -eq '??=' -or $msg -match "token '\?\?='") {
                Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.PS7Operator' -FilePath $FilePath -Line $line -Column $col `
                    -Message "PS 7+ null-coalescing assignment '??=' is invalid in PS 5.1. Use 'if (`$null -eq `$x) { `$x = `$fallback }'."
            } elseif ($txt -eq '?' -or $msg -match "token '\?'") {
                Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.PS7Operator' -FilePath $FilePath -Line $line -Column $col `
                    -Message "PS 7+ ternary operator '? :' (or unexpected '?') is invalid in PS 5.1. Use 'if (...) { ... } else { ... }'."
            } else {
                Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.SyntaxError' -FilePath $FilePath -Line $line -Column $col `
                    -Message ("{0} ({1})" -f $msg, $pe.ErrorId)
            }
        }
    }

    if ($null -eq $ast) {
        return
    }

    # 3. Inspect CommandAst nodes for PS 7+ features and encoding traps
    $cmdAsts = @($ast.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.CommandAst]
    }, $true))

    foreach ($cmd in $cmdAsts) {
        $name = $cmd.GetCommandName()
        if ([string]::IsNullOrEmpty($name)) {
            continue
        }
        $lower = $name.ToLowerInvariant()
        $info = Get-ParameterInfo -CmdAst $cmd
        $line = $cmd.Extent.StartLineNumber
        $col = $cmd.Extent.StartColumnNumber

        # 3a. ForEach-Object -Parallel
        if ($lower -in @('foreach-object', '%', 'foreach')) {
            $p = Find-MatchingParam -NamedParams $info.NamedParams -Prefix 'par'
            if ($null -ne $p) {
                Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.PS7Feature' -FilePath $FilePath `
                    -Line $p.Ast.Extent.StartLineNumber -Column $p.Ast.Extent.StartColumnNumber `
                    -Message "ForEach-Object -Parallel is PS 7+ only; fails at runtime in PS 5.1."
            }
        }

        # 3b. ConvertFrom-Json -AsHashtable
        if ($lower -eq 'convertfrom-json') {
            $p = Find-MatchingParam -NamedParams $info.NamedParams -Prefix 'ash'
            if ($null -ne $p) {
                Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.PS7Feature' -FilePath $FilePath `
                    -Line $p.Ast.Extent.StartLineNumber -Column $p.Ast.Extent.StartColumnNumber `
                    -Message "ConvertFrom-Json -AsHashtable is PS 6+/7+ only; fails at runtime in PS 5.1."
            }
        }

        # 3c. -AsByteStream on content cmdlets
        if ($lower -in @('get-content', 'gc', 'cat', 'type', 'set-content', 'sc', 'add-content', 'ac')) {
            $p = Find-MatchingParam -NamedParams $info.NamedParams -Prefix 'asb'
            if ($null -ne $p) {
                Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.PS7Feature' -FilePath $FilePath `
                    -Line $p.Ast.Extent.StartLineNumber -Column $p.Ast.Extent.StartColumnNumber `
                    -Message "$name -AsByteStream is PS 6+/7+ only; use -Encoding Byte or [System.IO.File]::ReadAllBytes in PS 5.1."
            }
        }

        # 3d. Join-Path -AdditionalChildPath or >2 positional args
        if ($lower -eq 'join-path') {
            $p = Find-MatchingParam -NamedParams $info.NamedParams -Prefix 'add'
            if ($null -ne $p) {
                Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.PS7Feature' -FilePath $FilePath `
                    -Line $p.Ast.Extent.StartLineNumber -Column $p.Ast.Extent.StartColumnNumber `
                    -Message "Join-Path -AdditionalChildPath is PS 6.0+/7+ only; nest Join-Path calls in PS 5.1."
            } elseif ($info.PositionalCount -gt 2) {
                Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.PS7Feature' -FilePath $FilePath `
                    -Line $line -Column $col `
                    -Message "Join-Path with $($info.PositionalCount) positional arguments is PS 6.0+/7+ only; nest Join-Path calls in PS 5.1."
            }
        }

        # 3e. PS 6+/7+ -Encoding values on any command
        $encParam = Find-MatchingParam -NamedParams $info.NamedParams -Prefix 'enc' -FullName 'encoding' -MinPrefixLength 2
        $encVal = $null
        if ($null -ne $encParam -and $null -ne $encParam.Arg) {
            if ($encParam.Arg -is [System.Management.Automation.Language.StringConstantExpressionAst]) {
                $encVal = $encParam.Arg.Value
            }
            if ($null -ne $encVal -and $encVal -imatch '^(utf8nobom|utf8bom|ansi)$') {
                Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.PS7Feature' -FilePath $FilePath `
                    -Line $encParam.Arg.Extent.StartLineNumber -Column $encParam.Arg.Extent.StartColumnNumber `
                    -Message "-Encoding $encVal is PS 6+/7+ only; in PS 5.1 use [System.IO.File]::WriteAllText(..., [System.Text.UTF8Encoding]::new(`$false)) for BOM-less UTF-8."
            }
        }

        # 3f. Encoding traps on Get-Content, Out-File, Set-Content, Add-Content, Export-Csv
        if (-not $info.HasSplat) {
            if ($lower -in @('get-content', 'gc', 'cat', 'type')) {
                if ($null -eq $encParam) {
                    Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.GetContentNoEncoding' -FilePath $FilePath `
                        -Line $line -Column $col `
                        -Message "$name without -Encoding defaults to Windows-1252/ANSI on BOM-less files in PS 5.1. Specify -Encoding UTF8 (or -Encoding Byte)."
                }
            } elseif ($lower -eq 'out-file') {
                if ($null -eq $encParam) {
                    Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.OutFileNoEncoding' -FilePath $FilePath `
                        -Line $line -Column $col `
                        -Message "Out-File without -Encoding writes UTF-16LE with BOM in PS 5.1. Specify -Encoding or use [System.IO.File]::WriteAllText."
                } elseif ($null -ne $encVal -and $encVal -ieq 'utf8') {
                    Write-Diagnostic -Severity 'WARN' -RuleId 'PS51.Utf8WritesBom' -FilePath $FilePath `
                        -Line $encParam.Ast.Extent.StartLineNumber -Column $encParam.Ast.Extent.StartColumnNumber `
                        -Message "Out-File -Encoding UTF8 writes a UTF-8 BOM in PS 5.1; use [System.IO.File]::WriteAllText(..., [System.Text.UTF8Encoding]::new(`$false)) for BOM-less UTF-8."
                }
            } elseif ($lower -in @('set-content', 'sc', 'add-content', 'ac')) {
                if ($null -eq $encParam) {
                    Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.SetContentNoEncoding' -FilePath $FilePath `
                        -Line $line -Column $col `
                        -Message "$name without -Encoding writes ANSI/Windows-1252 in PS 5.1. Specify -Encoding or use [System.IO.File]::WriteAllText."
                } elseif ($null -ne $encVal -and $encVal -ieq 'utf8') {
                    Write-Diagnostic -Severity 'WARN' -RuleId 'PS51.Utf8WritesBom' -FilePath $FilePath `
                        -Line $encParam.Ast.Extent.StartLineNumber -Column $encParam.Ast.Extent.StartColumnNumber `
                        -Message "$name -Encoding UTF8 writes a UTF-8 BOM in PS 5.1; use [System.IO.File]::WriteAllText(..., [System.Text.UTF8Encoding]::new(`$false)) for BOM-less UTF-8."
                }
            } elseif ($lower -in @('export-csv', 'epcsv')) {
                if ($null -eq $encParam) {
                    Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.ExportCsvNoEncoding' -FilePath $FilePath `
                        -Line $line -Column $col `
                        -Message "$name without -Encoding writes ASCII in PS 5.1 (replacing non-ASCII characters with '?'). Specify -Encoding UTF8."
                } elseif ($null -ne $encVal -and $encVal -ieq 'utf8') {
                    Write-Diagnostic -Severity 'WARN' -RuleId 'PS51.Utf8WritesBom' -FilePath $FilePath `
                        -Line $encParam.Ast.Extent.StartLineNumber -Column $encParam.Ast.Extent.StartColumnNumber `
                        -Message "$name -Encoding UTF8 writes a UTF-8 BOM in PS 5.1 (fine for Excel; use .NET WriteAllText if BOM-less CSV is required)."
                }
            }
        }
        # 3f. Invoke-WebRequest without -UseBasicParsing (IE DOM hang / CVE-2025-54100 prompt)
        if ($lower -in @('invoke-webrequest', 'iwr', 'curl', 'wget')) {
            if (-not $info.HasSplat) {
                $ubp = Find-MatchingParam -NamedParams $info.NamedParams -Prefix 'useb' -FullName 'usebasicparsing' -MinPrefixLength 4
                if ($null -eq $ubp) {
                    Write-Diagnostic -Severity 'WARN' -RuleId 'PS51.InvokeWebRequestNoBasicParsing' -FilePath $FilePath `
                        -Line $line -Column $col `
                        -Message "$name without -UseBasicParsing may hang or prompt in headless PS 5.1 (CVE-2025-54100). Pass -UseBasicParsing."
                }
            }
        }

        # 3g. ConvertTo-Json without -Depth (default depth 2 silently truncates nested objects)
        if ($lower -eq 'convertto-json') {
            if (-not $info.HasSplat) {
                $dep = Find-MatchingParam -NamedParams $info.NamedParams -Prefix 'dep' -FullName 'depth' -MinPrefixLength 1
                if ($null -eq $dep) {
                    Write-Diagnostic -Severity 'WARN' -RuleId 'PS51.ConvertToJsonNoDepth' -FilePath $FilePath `
                        -Line $line -Column $col `
                        -Message "ConvertTo-Json without -Depth defaults to 2 in PS 5.1 and silently turns deeper objects into type names. Pass -Depth 10 (or higher)."
                }
            }
        }
    }

    # 4. Inspect double-quoted strings for PS 6+ `e and `u{...} escapes
    $dqStrings = @($ast.FindAll({
        param($n)
        if ($n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or
            $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
            return ($n.StringConstantType -eq [System.Management.Automation.Language.StringConstantType]::DoubleQuoted -or
                    $n.StringConstantType -eq [System.Management.Automation.Language.StringConstantType]::DoubleQuotedHereString)
        }
        return $false
    }, $true))

    $escapeRx = '(?<!`)(?:``)*`(e|u\{[0-9A-Fa-f]+\})'
    foreach ($strAst in $dqStrings) {
        $rawText = $strAst.Extent.Text
        $m = [regex]::Match($rawText, $escapeRx)
        if ($m.Success) {
            Write-Diagnostic -Severity 'ERROR' -RuleId 'PS51.PS7Feature' -FilePath $FilePath `
                -Line $strAst.Extent.StartLineNumber -Column $strAst.Extent.StartColumnNumber `
                -Message ("PS 6+ escape sequence ``{0} is not supported in PS 5.1 (emits literal characters). Use [char]0x1B or [char]::ConvertFromUtf32(...)." -f $m.Groups[1].Value)
        }
    }

    # 5. Inspect file redirections (> and >>) that write UTF-16LE in PS 5.1
    $redirs = @($ast.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.FileRedirectionAst]
    }, $true))

    foreach ($r in $redirs) {
        $locAst = $r.Location
        $isNullTarget = ($locAst -is [System.Management.Automation.Language.VariableExpressionAst] -and
                         $locAst.VariablePath.UserPath -ieq 'null')
        if (-not $isNullTarget) {
            Write-Diagnostic -Severity 'WARN' -RuleId 'PS51.FileRedirectionUtf16' -FilePath $FilePath `
                -Line $r.Extent.StartLineNumber -Column $r.Extent.StartColumnNumber `
                -Message "File redirection ('>' / '>>') writes UTF-16LE with BOM in PS 5.1. Use explicit encoding or [System.IO.File]::WriteAllText."
        }
    }

    # 6. Inspect PS 7.3+ native command preference variable assignments
    $assigns = @($ast.FindAll({
        param($n)
        $n -is [System.Management.Automation.Language.AssignmentStatementAst]
    }, $true))

    foreach ($a in $assigns) {
        if ($a.Left -is [System.Management.Automation.Language.VariableExpressionAst]) {
            $vName = $a.Left.VariablePath.UserPath
            if ($vName -imatch '^(?:global:|script:|local:)?(PSNativeCommandUseErrorActionPreference|PSNativeCommandArgumentPassing)$') {
                Write-Diagnostic -Severity 'WARN' -RuleId 'PS51.PS7PrefVar' -FilePath $FilePath `
                    -Line $a.Extent.StartLineNumber -Column $a.Extent.StartColumnNumber `
                    -Message ("`${0} is PS 7.3+/7.4+ only and has no effect in PS 5.1." -f $Matches[1])
            }
        }
    }
}

$files = @(Resolve-TargetFiles -InputPaths $Path -DoRecurse ([bool]$Recurse))
foreach ($f in $files) {
    Test-Ps51File -FilePath $f
}

Write-Output ("Checked {0} file(s): {1} error(s), {2} warning(s)." -f $files.Count, $script:ErrorCount, $script:WarnCount)
if ($script:ErrorCount -gt 0 -or ($Strict -and $script:WarnCount -gt 0)) {
    exit 1
}
exit 0
