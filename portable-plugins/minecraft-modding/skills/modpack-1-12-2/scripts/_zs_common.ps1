# Shared Windows PowerShell 5.1 helpers for ZenScript (.zs) static validators.
# Dot-sourced by verify_modpack.ps1 and check_dissolver_probs.ps1.

function Get-RelPath([string]$full, [string]$base) {
    $normBase = $base.TrimEnd('\', '/')
    if ($full.Equals($normBase, [System.StringComparison]::OrdinalIgnoreCase)) { return '.' }
    $prefixBs = $normBase + '\'
    $prefixFs = $normBase + '/'
    if ($full.StartsWith($prefixBs, [System.StringComparison]::OrdinalIgnoreCase) -or
        $full.StartsWith($prefixFs, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $full.Substring($normBase.Length + 1)
    }
    return $full
}

function Strip-ZsComments([string]$text, [switch]$KeepPreprocessors) {
    if ([string]::IsNullOrEmpty($text)) { return '' }
    return [regex]::Replace($text, '"(?:\\.|[^"\\])*"|''(?:\\.|[^''\\])*''|//[^\r\n]*|/\*[\s\S]*?\*/|#[^\r\n]*', {
        param($m)
        $v = $m.Value
        $ch = $v[0]
        if ($ch -eq '"' -or $ch -eq "'") { return $v }
        if ($ch -eq '#' -and $KeepPreprocessors) {
            if ($v -match '^#(priority|loader|modloaded|ignoreBracketErrors|norun|ikwid|debug|sideonly|profile|reloadable)\b') {
                return $v
            }
        }
        return ([regex]::Replace($v, '[^\r\n]', ' '))
    })
}

function Mask-ZsStrings([string]$clean) {
    if ([string]::IsNullOrEmpty($clean)) { return '' }
    return [regex]::Replace($clean, '"(?:\\.|[^"\\])*"|''(?:\\.|[^''\\])*''', {
        param($m)
        $v = $m.Value
        if ($v.Length -le 2) { return $v }
        $inner = [regex]::Replace($v.Substring(1, $v.Length - 2), '[^\r\n]', ' ')
        return $v[0] + $inner + $v[$v.Length - 1]
    })
}

function Get-LineStarts([string]$text) {
    $starts = New-Object System.Collections.Generic.List[int]
    [void]$starts.Add(0)
    $pos = -1
    while (($pos = $text.IndexOf("`n", $pos + 1)) -ge 0) {
        [void]$starts.Add($pos + 1)
    }
    return ,$starts.ToArray()
}

function Get-LineNumber([int[]]$lineStarts, [int]$index) {
    if ($index -le 0) { return 1 }
    $idx = [System.Array]::BinarySearch($lineStarts, $index)
    if ($idx -ge 0) { return $idx + 1 }
    return (-bnot $idx)
}

function Split-TopLevelArgs([string]$text) {
    $argsList = New-Object System.Collections.Generic.List[string]
    $depth = 0
    $quote = [char]0
    $escaped = $false
    $start = 0
    for ($i = 0; $i -lt $text.Length; $i++) {
        $c = $text[$i]
        if ($quote -ne [char]0) {
            if ($escaped) {
                $escaped = $false
            } elseif ($c -eq '\') {
                $escaped = $true
            } elseif ($c -eq $quote) {
                $quote = [char]0
            }
            continue
        }
        if ($c -eq '"' -or $c -eq "'") {
            $quote = $c
            continue
        }
        if ($c -eq '(' -or $c -eq '[' -or $c -eq '{') { $depth++ }
        elseif ($c -eq ')' -or $c -eq ']' -or $c -eq '}') {
            if ($depth -gt 0) { $depth-- }
        } elseif ($c -eq ',' -and $depth -eq 0) {
            [void]$argsList.Add($text.Substring($start, $i - $start).Trim())
            $start = $i + 1
        }
    }
    $tail = $text.Substring($start).Trim()
    if ($tail -ne '' -or $argsList.Count -gt 0) { [void]$argsList.Add($tail) }
    return ,$argsList.ToArray()
}

function Find-CallBodies([string]$clean, [string]$masked, [int[]]$lineStarts, [string]$regexPrefix) {
    $results = New-Object System.Collections.Generic.List[object]
    foreach ($m in [regex]::Matches($masked, $regexPrefix)) {
        $openIdx = $m.Index + $m.Length - 1
        if ($openIdx -ge $clean.Length -or $clean[$openIdx] -ne '(') { continue }
        $depth = 0
        $quote = [char]0
        $escaped = $false
        $closeIdx = -1
        for ($i = $openIdx; $i -lt $clean.Length; $i++) {
            $c = $clean[$i]
            if ($quote -ne [char]0) {
                if ($escaped) {
                    $escaped = $false
                } elseif ($c -eq '\') {
                    $escaped = $true
                } elseif ($c -eq $quote) {
                    $quote = [char]0
                }
                continue
            }
            if ($c -eq '"' -or $c -eq "'") {
                $quote = $c
                continue
            }
            if ($c -eq '(') { $depth++ }
            elseif ($c -eq ')') {
                $depth--
                if ($depth -eq 0) { $closeIdx = $i; break }
            }
        }
        if ($closeIdx -gt $openIdx) {
            [void]$results.Add([PSCustomObject]@{
                Line = (Get-LineNumber $lineStarts $m.Index)
                Index = $m.Index
                OpenIndex = $openIdx
                Body = $clean.Substring($openIdx + 1, $closeIdx - $openIdx - 1)
            })
        }
    }
    return ,$results.ToArray()
}

function Try-ParseInt32([string]$s, [ref]$outVal) {
    return [int]::TryParse($s.Trim(), [System.Globalization.NumberStyles]::Integer, [System.Globalization.CultureInfo]::InvariantCulture, $outVal)
}
