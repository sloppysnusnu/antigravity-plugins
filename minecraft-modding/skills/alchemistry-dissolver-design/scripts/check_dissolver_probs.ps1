param(
    [string]$InstanceRoot = ".",
    [switch]$Strict
)

$ErrorActionPreference = 'Stop'
$commonPath = Join-Path $PSScriptRoot '..\..\modpack-1-12-2\scripts\_zs_common.ps1'
if (-not (Test-Path -LiteralPath $commonPath)) {
    throw "Required helper not found: '$commonPath' (expected alongside modpack-1-12-2 skill)"
}
. (Resolve-Path -LiteralPath $commonPath).ProviderPath

$mcScripts = Join-Path $InstanceRoot '.minecraft\scripts'
$directScripts = Join-Path $InstanceRoot 'scripts'
$scriptsRoot = if (Test-Path -LiteralPath $mcScripts) {
    (Resolve-Path -LiteralPath $mcScripts).ProviderPath
} elseif (Test-Path -LiteralPath $directScripts) {
    (Resolve-Path -LiteralPath $directScripts).ProviderPath
} else {
    throw "Could not find .minecraft\scripts or scripts under '$InstanceRoot'"
}

function Get-TopLevelArrayRows([string]$arrText) {
    $t = $arrText.Trim()
    if (-not ($t.StartsWith('[') -and $t.EndsWith(']'))) { return @() }
    $inner = $t.Substring(1, $t.Length - 2).Trim()
    if ($inner -eq '') { return @() }
    return (Split-TopLevelArgs $inner)
}

$checked = 0
$bad = 0
$warnings = 0
$utf8 = [System.Text.Encoding]::UTF8

foreach ($f in @(Get-ChildItem -LiteralPath $scriptsRoot -Filter '*.zs' -Recurse -File)) {
    $p = $f.FullName
    $raw = [System.IO.File]::ReadAllText($p, $utf8)
    if ([string]::IsNullOrEmpty($raw)) { continue }
    $clean = Strip-ZsComments $raw
    $masked = Mask-ZsStrings $clean
    $lineStarts = Get-LineStarts $clean

    $prefixes = New-Object 'System.Collections.Generic.HashSet[string]'
    [void]$prefixes.Add('mods\.alchemistry\.Dissolver')
    foreach ($im in [regex]::Matches($masked, 'import\s+mods\.alchemistry\.Dissolver(?:\s+as\s+(\w+))?\s*;')) {
        $alias = if ($im.Groups[1].Success) { $im.Groups[1].Value } else { 'Dissolver' }
        [void]$prefixes.Add([regex]::Escape($alias))
    }

    $seenCalls = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($pfx in $prefixes) {
        foreach ($call in (Find-CallBodies $clean $masked $lineStarts "(?<![.\w])$pfx\.addRecipe\s*\(")) {
            if (-not $seenCalls.Add($call.OpenIndex)) { continue }
            $checked++
            $lineNum = $call.Line
            $argsList = Split-TopLevelArgs $call.Body
            if ($argsList.Count -ne 4) {
                $bad++
                Write-Output "ERROR: ${p}:L${lineNum} -> expected 4 args, got $($argsList.Count)"
                continue
            }

            $inArg = $argsList[0].Trim()
            if ($inArg -match '(?<!\|)\|(?!\|)') {
                $bad++
                Write-Output "ERROR: ${p}:L${lineNum} -> compound input '$inArg' is silently ignored by Alchemistry 1.0.37 Dissolver.addRecipe"
            }

            $relArg = $argsList[1].Trim()
            $hasLiteralRel = ($relArg -eq 'true' -or $relArg -eq 'false')
            if (-not $hasLiteralRel) {
                $warnings++
                Write-Output "WARN: ${p}:L${lineNum} -> non-literal relativeProbability '$relArg' (skipping probability sum/range check only)"
            }
            $isRelative = ($relArg -eq 'true')

            $rollsArg = $argsList[2].Trim()
            [int]$rollsVal = 0
            if (Try-ParseInt32 $rollsArg ([ref]$rollsVal)) {
                if ($rollsVal -le 0) {
                    $bad++
                    Write-Output "ERROR: ${p}:L${lineNum} -> rolls must be > 0, got $rollsArg"
                }
            } else {
                $warnings++
                Write-Output "WARN: ${p}:L${lineNum} -> non-literal/non-int32 rolls '$rollsArg'"
            }

            $arg4 = $argsList[3].Trim()
            if ($arg4 -match '^\[\s*\]$') {
                $warnings++
                Write-Output "WARN: ${p}:L${lineNum} -> empty output array []"
                continue
            }
            $rows = @(Get-TopLevelArrayRows $arg4 | Where-Object { $_ -ne '' })
            if ($rows.Count -eq 0) {
                $warnings++
                Write-Output "WARN: ${p}:L${lineNum} -> 0 literal output rows in 4th arg (check variable array)"
                continue
            }

            $weights = New-Object System.Collections.Generic.List[double]
            $rowErr = $false
            foreach ($row in $rows) {
                $rt = ([string]$row).Trim()
                if ($rt -match '^\[\s*null\s*,') {
                    $bad++
                    Write-Output "ERROR: ${p}:L${lineNum} -> null weight throws ClassCastException/TypeCastException at runtime: '$rt'"
                    $rowErr = $true
                    continue
                }
                $wm = [regex]::Match($rt, '^\[\s*([+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?)([dDfFlL])?\s*,')
                if ($wm.Success) {
                    $sfx = $wm.Groups[2].Value
                    if ($sfx -match '^[fFlL]$') {
                        $bad++
                        Write-Output "ERROR: ${p}:L${lineNum} -> Alchemistry 1.0.37 requires Double or Integer weight (not '$sfx' suffix): '$rt'"
                        $rowErr = $true
                        continue
                    }
                    [double]$wv = 0.0
                    if ([double]::TryParse($wm.Groups[1].Value, [System.Globalization.NumberStyles]::Float, [System.Globalization.CultureInfo]::InvariantCulture, [ref]$wv)) {
                        [void]$weights.Add($wv)
                    } else {
                        $warnings++; Write-Output "WARN: ${p}:L${lineNum} -> could not parse weight in '$rt'"; $rowErr = $true
                    }
                } else {
                    $warnings++
                    Write-Output "WARN: ${p}:L${lineNum} -> non-literal row '$rt'"
                    $rowErr = $true
                }
            }
            if (-not $hasLiteralRel -or $rowErr -or $weights.Count -eq 0) { continue }

            if ($isRelative) {
                $sum = 0.0
                $nonPos = New-Object System.Collections.Generic.List[double]
                foreach ($w in $weights) {
                    $sum += $w
                    if ($w -le 0.0) { [void]$nonPos.Add($w) }
                }
                if ($nonPos.Count -gt 0) {
                    $bad++
                    Write-Output "ERROR: ${p}:L${lineNum} -> relativeProbability=true has non-positive weight(s): $($nonPos -join ', ')"
                }
                if ([Math]::Abs($sum - 100.0) -gt 0.001) {
                    $bad++
                    Write-Output "ERROR: ${p}:L${lineNum} -> relativeProbability=true sum=$sum (expected 100)"
                }
            } else {
                foreach ($w in $weights) {
                    if ($w -eq 0.0) {
                        $warnings++
                        Write-Output "WARN: ${p}:L${lineNum} -> relativeProbability=false weight=0 still drops 1/101 (~0.99%); use <0 for 0%"
                    } elseif ($w -gt 100.0) {
                        $bad++
                        Write-Output "ERROR: ${p}:L${lineNum} -> relativeProbability=false weight=$w exceeds 100"
                    } elseif ($w -gt 0.0 -and [Math]::Floor($w) -ne $w) {
                        $warnings++
                        Write-Output "WARN: ${p}:L${lineNum} -> relativeProbability=false fractional weight=$w truncates to (floor($w)+1)/101 under nextInt(101)"
                    }
                    # w < 0 is intentionally allowed: guarantees 0% drop under prob >= Random.nextInt(101)
                }
            }
        }
    }
}

Write-Output "Checked $checked Dissolver.addRecipe calls ($bad errors, $warnings warnings)."
if ($bad -gt 0 -or ($Strict -and $warnings -gt 0)) { exit 1 }
exit 0
