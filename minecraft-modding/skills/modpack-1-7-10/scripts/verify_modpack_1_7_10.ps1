param(
    [string]$InstanceRoot = ".",
    [switch]$Strict
)

$ErrorActionPreference = 'Stop'
$utf8 = [System.Text.Encoding]::UTF8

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

function Strip-JsonComments([string]$text) {
    if ([string]::IsNullOrEmpty($text)) { return '' }
    return [regex]::Replace($text, '"(?:\\.|[^"\\])*"|//[^\r\n]*|/\*[\s\S]*?\*/', {
        param($m)
        $v = $m.Value
        if ($v[0] -eq '"') { return $v }
        return ([regex]::Replace($v, '[^\r\n]', ' '))
    })
}

function Strip-ZsComments([string]$text) {
    if ([string]::IsNullOrEmpty($text)) { return '' }
    return [regex]::Replace($text, '"(?:\\.|[^"\\])*"|''(?:\\.|[^''\\])*''|//[^\r\n]*|/\*[\s\S]*?\*/|#[^\r\n]*', {
        param($m)
        $v = $m.Value
        if ($v[0] -eq '"' -or $v[0] -eq "'") { return $v }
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

$mcCand = Join-Path $InstanceRoot '.minecraft'
$mc = if ((Test-Path -LiteralPath (Join-Path $mcCand 'mods')) -or (Test-Path -LiteralPath (Join-Path $mcCand 'config'))) {
    (Resolve-Path -LiteralPath $mcCand).ProviderPath
} elseif ((Test-Path -LiteralPath (Join-Path $InstanceRoot 'mods')) -or (Test-Path -LiteralPath (Join-Path $InstanceRoot 'config'))) {
    (Resolve-Path -LiteralPath $InstanceRoot).ProviderPath
} else {
    throw "Could not find .minecraft\mods|.minecraft\config or mods|config under '$InstanceRoot'"
}

$errors = 0
$warnings = 0
$isStale = $false

# Collect .zs files early so Check 2 can inspect script-execution status
$zsFiles = New-Object System.Collections.Generic.List[System.IO.FileInfo]
$scriptsDir = Join-Path $mc 'scripts'
if (Test-Path -LiteralPath $scriptsDir) {
    foreach ($f in @(Get-ChildItem -LiteralPath $scriptsDir -Filter '*.zs' -Recurse -File)) { [void]$zsFiles.Add($f) }
}
$modpackDir = Join-Path $mc 'modpack'
if (Test-Path -LiteralPath $modpackDir) {
    foreach ($modeDir in @(Get-ChildItem -LiteralPath $modpackDir -Directory)) {
        $modeScripts = Join-Path $modeDir.FullName 'scripts'
        if (Test-Path -LiteralPath $modeScripts) {
            foreach ($f in @(Get-ChildItem -LiteralPath $modeScripts -Filter '*.zs' -Recurse -File)) { [void]$zsFiles.Add($f) }
        }
    }
}

Write-Output "=== 1. Stale Log Check ==="
$mtLog = Join-Path $mc 'minetweaker.log'
$fmlClientLog = Join-Path $mc 'logs\fml-client-latest.log'
$fmlServerLog = Join-Path $mc 'logs\fml-server-latest.log'
$latestLog = Join-Path $mc 'logs\latest.log'

$logCandidates = @($fmlClientLog, $fmlServerLog, $latestLog) |
    Where-Object { Test-Path -LiteralPath $_ } |
    ForEach-Object { Get-Item -LiteralPath $_ } |
    Sort-Object LastWriteTime -Descending

$activeLog = $null
$cutoff = $null
$cutoffSource = ''
if ($logCandidates.Count -gt 0) {
    $activeLog = $logCandidates[0].FullName
    $cutoff = $logCandidates[0].LastWriteTime
    $cutoffSource = Get-RelPath $activeLog $mc
    Write-Output ("Active log: {0} ({1:yyyy-MM-dd HH:mm:ss})" -f $cutoffSource, $cutoff)
} else {
    Write-Output "WARN: No logs\fml-*-latest.log or logs\latest.log found."
    $warnings++
}

if ((Test-Path -LiteralPath $fmlClientLog) -and (Test-Path -LiteralPath $latestLog)) {
    $tFml = (Get-Item -LiteralPath $fmlClientLog).LastWriteTime
    $tLat = (Get-Item -LiteralPath $latestLog).LastWriteTime
    $diffMin = [Math]::Abs(($tLat - $tFml).TotalMinutes)
    if ($diffMin -gt 5) {
        Write-Output ("INFO: Split log timestamps: fml-client-latest.log={0:yyyy-MM-dd HH:mm:ss} vs latest.log={1:yyyy-MM-dd HH:mm:ss} (diff={2:N0} min)." -f $tFml, $tLat, $diffMin)
    }
}

$mtTime = $null
if (Test-Path -LiteralPath $mtLog) {
    $mtTime = (Get-Item -LiteralPath $mtLog).LastWriteTime
    Write-Output ("minetweaker.log: {0:yyyy-MM-dd HH:mm:ss}" -f $mtTime)
    if ($null -eq $cutoff) {
        $cutoff = $mtTime
        $cutoffSource = 'minetweaker.log'
    }
}

if ($null -ne $cutoff) {
    $runtimeIgnore = '\\config\\NEI\\|\\config\\journeymap|\\config\\antiqueatlas\\|\\config\\HardcoreEnderExpansion\.clientsave\.cfg$|\\config\\pregenerator\\'
    $scanDirs = @('mods', 'scripts', 'modpack', 'config') |
        ForEach-Object { Join-Path $mc $_ } |
        Where-Object { Test-Path -LiteralPath $_ }
    $newer = @()
    if ($scanDirs.Count -gt 0) {
        $newer = @(Get-ChildItem -LiteralPath $scanDirs -Recurse -File |
            Where-Object { $_.LastWriteTime -gt $cutoff -and $_.FullName -notmatch $runtimeIgnore } |
            Sort-Object LastWriteTime)
    }
    if ($newer.Count -gt 0) {
        $isStale = $true
        Write-Output ("WARN: [STALE LOG] {0} non-runtime file(s) newer than {1} ({2:yyyy-MM-dd HH:mm:ss}):" -f $newer.Count, $cutoffSource, $cutoff)
        foreach ($n in ($newer | Select-Object -First 30)) {
            Write-Output ("  {0:yyyy-MM-dd HH:mm:ss}  {1}" -f $n.LastWriteTime, (Get-RelPath $n.FullName $mc))
        }
        if ($newer.Count -gt 30) {
            Write-Output ("  ... and {0} more" -f ($newer.Count - 30))
        }
        $warnings++
    } else {
        Write-Output ("OK: Logs are newer than mods/, scripts/, modpack/, and config/ ({0} {1:yyyy-MM-dd HH:mm:ss})." -f $cutoffSource, $cutoff)
    }
}

Write-Output "=== 2. minetweaker.log & Active Log Summary ==="
if (Test-Path -LiteralPath $mtLog) {
    $mtStale = $isStale -or ($activeLog -and ($cutoff - $mtTime).TotalMinutes -gt 5)
    $mtLines = [System.IO.File]::ReadAllLines($mtLog, $utf8)
    $mtErrs = New-Object System.Collections.Generic.List[string]
    $mtWarns = New-Object System.Collections.Generic.List[string]
    $builtIdx = -1
    $nonEmptyAfterBuild = 0
    for ($i = 0; $i -lt $mtLines.Count; $i++) {
        $l = $mtLines[$i]
        if ($l -match '^ERROR:') { [void]$mtErrs.Add("L$($i+1): $l") }
        elseif ($l -match '^WARNING:') { [void]$mtWarns.Add("L$($i+1): $l") }
        if ($builtIdx -lt 0 -and $l -match 'Suc+essfully built item registry') { $builtIdx = $i }
        elseif ($builtIdx -ge 0 -and $l.Trim() -ne '') { $nonEmptyAfterBuild++ }
    }
    Write-Output ("minetweaker.log: {0} ERROR, {1} WARNING{2}" -f $mtErrs.Count, $mtWarns.Count, $(if ($mtStale) { ' [STALE - non-fatal]' } else { '' }))
    if ($mtErrs.Count -gt 0) {
        if ($mtStale) { $warnings++ } else { $errors += $mtErrs.Count }
        $tag = if ($mtStale) { 'STALE-ERR' } else { 'ERR ' }
        $mtErrs | Select-Object -First 20 | ForEach-Object { Write-Output "  $tag $_" }
    }
    if ($mtWarns.Count -gt 0) {
        if (-not $mtStale) { $warnings += $mtWarns.Count }
        $mtWarns | Select-Object -First 20 | ForEach-Object { Write-Output "  WARN $_" }
    }
    if ($zsFiles.Count -gt 0 -and $builtIdx -ge 0 -and $nonEmptyAfterBuild -eq 0) {
        $warnings++
        Write-Output "  WARN: minetweaker.log only reached registry build ('Sucessfully built item registry'); load a world or run /mt reload to execute .zs scripts."
    }
}

if ($activeLog) {
    $pat = '/ERROR\]|\[ERROR\]|IDConflictException|Duplicate .* id|Duplicate id value|biome IDs cannot be higher|NoClassDefFoundError|NoSuchMethodError|The instruction list was not found|is NULL'
    $noisePat = "Couldn't initialize twitch stream|Update check.*failed|Failed to download contributors list|expecting signature"
    $hits = @(Select-String -LiteralPath $activeLog -Pattern $pat -Encoding UTF8)
    $noiseCount = @($hits | Where-Object { $_.Line -match $noisePat }).Count
    $realHits = @($hits | Where-Object { $_.Line -notmatch $noisePat })
    $lbNull = @($realHits | Where-Object { $_.Line -match 'is NULL' }).Count
    $idHits = @($realHits | Where-Object { $_.Line -match 'IDConflictException|Duplicate .* id|Duplicate id value|biome IDs cannot be higher' }).Count
    Write-Output ("Active log ({0}): {1} actionable error/crash lines (filtered {2} benign noise lines; ID conflicts={3}, NULL items={4})" -f (Get-RelPath $activeLog $mc), $realHits.Count, $noiseCount, $idHits, $lbNull)
    if ($realHits.Count -gt 0) {
        Write-Output "  Top 15 error groups:"
        $groups = $realHits | ForEach-Object {
            $ln = $_.Line
            if ($ln -match '\[[^\]]+/ERROR\](?:\s+\[[^\]]+\])?:\s*(.{0,70})') { $Matches[1].Trim() }
            else { $ln.Substring(0, [Math]::Min(70, $ln.Length)).Trim() }
        } | Group-Object | Sort-Object Count -Descending | Select-Object -First 15
        foreach ($g in $groups) {
            Write-Output ("    {0,4}x  {1}" -f $g.Count, $g.Name)
        }
    }
}

Write-Output "=== 3. Active JARs, Optimization Conflicts, Reika Versions & Mod IDs ==="
Add-Type -AssemblyName System.IO.Compression.FileSystem
$jarList = New-Object System.Collections.Generic.List[System.IO.FileInfo]
$disabledCount = 0
$modsDir = Join-Path $mc 'mods'
$modsSubDirs = @($modsDir, (Join-Path $modsDir '1.7.10'))
foreach ($d in $modsSubDirs) {
    if (Test-Path -LiteralPath $d) {
        foreach ($j in @(Get-ChildItem -LiteralPath $d -Filter '*.jar' -File)) { [void]$jarList.Add($j) }
        $disabledCount += @(Get-ChildItem -LiteralPath $d -Filter '*.jar.disabled' -File).Count
    }
}
Write-Output ("Active JARs: {0} (ignored .jar.disabled: {1})" -f $jarList.Count, $disabledCount)

$jarNames = $jarList | ForEach-Object { $_.BaseName.ToLowerInvariant() }
$hasAngelica = @($jarNames | Where-Object { $_ -match 'angelica' }).Count -gt 0
$hasOptiFine = @($jarNames | Where-Object { $_ -match 'optifine' }).Count -gt 0
$hasFastCraft = @($jarNames | Where-Object { $_ -match 'fastcraft' }).Count -gt 0
$hasBetterFps = @($jarNames | Where-Object { $_ -match 'betterfps' }).Count -gt 0
$hasLwjgl3ify = @($jarNames | Where-Object { $_ -match 'lwjgl3ify' }).Count -gt 0
if ($hasAngelica -and ($hasOptiFine -or $hasFastCraft -or $hasBetterFps)) {
    $errors++
    Write-Output "ERROR: Optimization stack conflict: Angelica cannot run with OptiFine, FastCraft, or BetterFPS."
}
if ($hasLwjgl3ify -and $hasOptiFine) {
    $errors++
    Write-Output "ERROR: Optimization stack conflict: LWJGL3ify cannot run with OptiFine."
}

$reikaMajors = New-Object 'System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[string]]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($j in $jarList) {
    if ($j.BaseName -match '^(DragonAPI|RotaryCraft|ReactorCraft|ElectriCraft|ChromatiCraft|CaveControl|GeoStrata|VoidMonster|ExpandedRedstone|MeteorCraft|TerritoryZone)\b.*?V(\d+)[a-z]?') {
        $major = "V$($Matches[2])"
        if (-not $reikaMajors.ContainsKey($major)) { $reikaMajors[$major] = New-Object System.Collections.Generic.List[string] }
        [void]$reikaMajors[$major].Add($j.Name)
    }
}
if ($reikaMajors.Count -gt 1) {
    $errors++
    Write-Output ("ERROR: Mixed Reika major versions detected: " + (($reikaMajors.Keys | Sort-Object) -join ', '))
    foreach ($kv in $reikaMajors.GetEnumerator()) {
        Write-Output ("  {0}: {1}" -f $kv.Key, ($kv.Value -join ', '))
    }
} elseif ($reikaMajors.Count -eq 1) {
    $onlyMajor = @($reikaMajors.Keys)[0]
    Write-Output ("OK: Reika mods aligned on major version {0} ({1} jar(s))." -f $onlyMajor, $reikaMajors[$onlyMajor].Count)
}

$installedExact = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
$installedCI = New-Object 'System.Collections.Generic.Dictionary[string, System.Collections.Generic.HashSet[string]]' ([System.StringComparer]::OrdinalIgnoreCase)
function Add-ModId([string]$id) {
    if ([string]::IsNullOrWhiteSpace($id)) { return }
    [void]$installedExact.Add($id)
    if (-not $installedCI.ContainsKey($id)) {
        $installedCI[$id] = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    }
    [void]$installedCI[$id].Add($id)
}
foreach ($b in @('minecraft', 'Forge', 'FML', 'mcp')) { Add-ModId $b }

$noMcmodCount = 0
foreach ($j in $jarList) {
    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($j.FullName)
        $mcmod = $zip.GetEntry('mcmod.info')
        if ($mcmod) {
            $sr = New-Object System.IO.StreamReader($mcmod.Open(), $utf8)
            try {
                $rawInfo = $sr.ReadToEnd()
                foreach ($m in [regex]::Matches($rawInfo, '"modid"\s*:\s*"([^"]+)"')) {
                    Add-ModId $m.Groups[1].Value
                }
            } finally {
                $sr.Close()
            }
        } else {
            $noMcmodCount++
        }
    } catch {
        $warnings++
        Write-Output ("WARN: Could not read jar {0}: {1}" -f (Get-RelPath $j.FullName $mc), $_.Exception.Message)
    } finally {
        if ($zip) { $zip.Dispose() }
    }
}

$fmlTableLoaded = $false
if (-not $isStale) {
    foreach ($cand in @($fmlClientLog, $fmlServerLog)) {
        if (Test-Path -LiteralPath $cand) {
            $stateHits = @(Select-String -LiteralPath $cand -Pattern '^\s*[ULCHIJADE]{4,}\s+([^\s{]+)\{' -Encoding UTF8)
            if ($stateHits.Count -gt 0) {
                $fmlTableLoaded = $true
                foreach ($sh in $stateHits) {
                    if ($sh.Line -match '^\s*[ULCHIJADE]{4,}\s+([^\s{]+)\{') {
                        Add-ModId $Matches[1]
                    }
                }
                break
            }
        }
    }
}
$hasCompleteModTable = ($noMcmodCount -eq 0) -or $fmlTableLoaded
Write-Output ("Mod ID index: {0} unique IDs ({1} jar(s) omit mcmod.info; fresh FML table={2})." -f $installedExact.Count, $noMcmodCount, $fmlTableLoaded)

Write-Output "=== 4. MineTweaker3 .zs Script Validation ==="
if ($zsFiles.Count -eq 0) {
    Write-Output "INFO: No .zs scripts found under scripts/ or modpack/*/scripts/."
} else {
    $skipPrefixes = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($p in @('ore', 'liquid', 'tile', 'item', 'minecraft', 'Forge', 'FML')) { [void]$skipPrefixes.Add($p) }
    $allMaskedList = New-Object System.Collections.Generic.List[string]
    $zsErrs = 0; $zsWarns = 0
    foreach ($zf in $zsFiles) {
        $rel = Get-RelPath $zf.FullName $mc
        $raw = [System.IO.File]::ReadAllText($zf.FullName, $utf8)
        $clean = Strip-ZsComments $raw
        $masked = Mask-ZsStrings $clean
        [void]$allMaskedList.Add($masked)

        if ($masked -match '\bJEI\.hide\s*\(|mods\.jei\.') {
            $errors++; $zsErrs++
            Write-Output ("ERROR: {0} uses 1.12.2 JEI API (use mods.nei.NEI.hide in 1.7.10)." -f $rel)
        }
        if ($clean -match '\brecipes\.add(?:Shaped|ShapedMirrored|Shapeless)\s*\(\s*(?:"[^"]*"|''[^'']*'')\s*,') {
            $errors++; $zsErrs++
            Write-Output ("ERROR: {0} uses 1.12.2 named recipes.add*(name, ...) syntax (unnamed in 1.7.10)." -f $rel)
        }

        $seenMissing = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
        foreach ($m in [regex]::Matches($masked, '<([A-Za-z0-9_-]+):([^>]+)>')) {
            $id = $m.Groups[1].Value
            if ($skipPrefixes.Contains($id)) { continue }
            if ($installedExact.Contains($id)) { continue }
            if (-not $seenMissing.Add($id)) { continue }
            if ($installedCI.ContainsKey($id)) {
                $warnings++; $zsWarns++
                $canon = ($installedCI[$id] -join ', ')
                Write-Output ("WARN: {0} case mismatch for bracket mod ID '<{1}:...>' (canonical: {2})." -f $rel, $id, $canon)
            } elseif ($hasCompleteModTable) {
                $errors++; $zsErrs++
                Write-Output ("ERROR: {0} references unmatched mod ID '<{1}:...>'." -f $rel, $id)
            } else {
                $warnings++; $zsWarns++
                Write-Output ("WARN: {0} references mod ID '<{1}:...>' not found in mcmod.info ({2} jar(s) lack mcmod.info, no fresh FML table)." -f $rel, $id, $noMcmodCount)
            }
        }
    }

    $allMasked = $allMaskedList -join "`n"
    $removedOres = @([regex]::Matches($allMasked, '<(ore:[^>\s]+)>\.(?:remove|removeAll)\s*\(') |
        ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
    foreach ($ore in $removedOres) {
        $hasAdd = [regex]::IsMatch($allMasked, "<$([regex]::Escape($ore))>\.add(?:All)?\s*\(")
        $zsUses = @([regex]::Matches($allMasked, "<$([regex]::Escape($ore))>(?!\s*\.(?:remove|removeAll)\b)")).Count
        if ($zsUses -gt 0 -and -not $hasAdd) {
            Write-Output ("INFO: <{0}> removed from and consumed {1}x in .zs (verify >=1 remaining member)." -f $ore, $zsUses)
        }
    }
    Write-Output ("Checked {0} .zs script(s) ({1} error(s), {2} warning(s))." -f $zsFiles.Count, $zsErrs, $zsWarns)
}

Write-Output "=== 5. Config XML, JSON & forge.cfg Validation ==="
$cfgBad = 0
$eioDir = Join-Path $mc 'config\enderio'
if (Test-Path -LiteralPath $eioDir) {
    foreach ($xf in @(Get-ChildItem -LiteralPath $eioDir -Filter '*.xml' -File)) {
        try { [xml]([System.IO.File]::ReadAllText($xf.FullName, $utf8)) | Out-Null }
        catch {
            $errors++; $cfgBad++
            Write-Output ("ERROR: Invalid XML {0}: {1}" -f (Get-RelPath $xf.FullName $mc), $_.Exception.Message)
        }
    }
    foreach ($jf in @(Get-ChildItem -LiteralPath $eioDir -Filter '*.json' -File)) {
        try {
            $stripped = Strip-JsonComments ([System.IO.File]::ReadAllText($jf.FullName, $utf8))
            $stripped | ConvertFrom-Json | Out-Null
        } catch {
            $errors++; $cfgBad++
            Write-Output ("ERROR: Invalid JSON {0}: {1}" -f (Get-RelPath $jf.FullName $mc), $_.Exception.Message)
        }
    }
}
$cofhWorldDir = Join-Path $mc 'config\cofh\world'
if (Test-Path -LiteralPath $cofhWorldDir) {
    foreach ($jf in @(Get-ChildItem -LiteralPath $cofhWorldDir -Filter '*.json' -File)) {
        try {
            $stripped = Strip-JsonComments ([System.IO.File]::ReadAllText($jf.FullName, $utf8))
            $stripped | ConvertFrom-Json | Out-Null
        } catch {
            $errors++; $cfgBad++
            Write-Output ("ERROR: Invalid JSON {0}: {1}" -f (Get-RelPath $jf.FullName $mc), $_.Exception.Message)
        }
    }
}
$gamemodesJson = Join-Path $mc 'modpack\gamemodes.json'
if (Test-Path -LiteralPath $gamemodesJson) {
    try {
        [System.IO.File]::ReadAllText($gamemodesJson, $utf8) | ConvertFrom-Json | Out-Null
    } catch {
        $errors++; $cfgBad++
        Write-Output ("ERROR: Invalid JSON modpack\gamemodes.json: {0}" -f $_.Exception.Message)
    }
}
$forgeCfg = Join-Path $mc 'config\forge.cfg'
if (Test-Path -LiteralPath $forgeCfg) {
    $fgLines = [System.IO.File]::ReadAllLines($forgeCfg, $utf8)
    for ($i = 0; $i -lt $fgLines.Count; $i++) {
        $t = $fgLines[$i].Trim()
        if ($t -match '^B:(removeErroringEntities|removeErroringTileEntities)=true$') {
            $warnings++
            Write-Output ("WARN: config\forge.cfg:L{0} has {1} (silently deletes ticking entities/TEs)." -f ($i + 1), $t)
        }
    }
}
Write-Output ("Config validation complete ({0} XML/JSON error(s))." -f $cfgBad)

Write-Output "=== 6. Reika *_PackModifications.cfg Check ==="
$reikaDir = Join-Path $mc 'config\Reika'
$reikaBad = 0
if (Test-Path -LiteralPath $reikaDir) {
    foreach ($pf in @(Get-ChildItem -LiteralPath $reikaDir -Filter '*_PackModifications.cfg' -File)) {
        $lines = [System.IO.File]::ReadAllLines($pf.FullName, $utf8)
        for ($i = 0; $i -lt $lines.Count; $i++) {
            $t = $lines[$i].Trim()
            if ($t -eq '' -or $t.StartsWith('//')) { continue }
            $parts = $t -split ':'
            if ($parts[0].Trim() -eq '' -or $parts.Count -gt 2) {
                $errors++; $reikaBad++
                Write-Output ("ERROR: {0}:L{1} invalid PackModifications entry (expected Description or Description:Reason): {2}" -f (Get-RelPath $pf.FullName $mc), ($i + 1), $t)
            }
        }
    }
    Write-Output ("Checked Reika *_PackModifications.cfg ({0} error(s))." -f $reikaBad)
} else {
    Write-Output "INFO: config\Reika not present."
}

Write-Output "=== 7. LootBags_BagConfig.cfg Duplicate Whitelist Check ==="
$lbCfg = Join-Path $mc 'config\Lootbags_BagConfig.cfg'
if (Test-Path -LiteralPath $lbCfg) {
    $bag = ''; $isSecret = $false; $inWL = $false
    $bagRows = New-Object System.Collections.Generic.List[object]
    $lbDups = 0
    $flushBag = {
        if (-not $bag -or $bagRows.Count -eq 0) { return }
        $seen = New-Object 'System.Collections.Generic.Dictionary[string, int]' ([System.StringComparer]::Ordinal)
        foreach ($row in $bagRows) {
            if ($seen.ContainsKey($row.Key)) {
                if (-not $isSecret) {
                    $script:lbDups++; $script:warnings++
                    Write-Output ("WARN: Duplicate whitelist in {0} (L{1} overwrites L{2}): {3}" -f $bag, $row.Line, $seen[$row.Key], $row.Key)
                }
            } else {
                $seen[$row.Key] = $row.Line
            }
        }
    }
    $lbLines = [System.IO.File]::ReadAllLines($lbCfg, $utf8)
    for ($i = 0; $i -lt $lbLines.Count; $i++) {
        $t = $lbLines[$i].Trim()
        if ($t -match '^\$STARTBAG:([^:]+)') {
            & $flushBag
            $bag = $Matches[1]; $isSecret = $false; $inWL = $false; $bagRows.Clear()
        } elseif ($t -match '^\$ENDBAG') {
            & $flushBag
            $bag = ''; $inWL = $false; $bagRows.Clear()
        } elseif ($t -eq '$ISSECRET:true') {
            $isSecret = $true
        } elseif ($t -eq '$STARTWHITELIST') {
            $inWL = $true
        } elseif ($t -eq '$ENDWHITELIST') {
            $inWL = $false
        } elseif ($inWL -and $t -ne '' -and -not $t.StartsWith('#')) {
            $parts = $t -split ':'
            $key = if ($parts.Count -ge 3) { "$($parts[0]):$($parts[1]):$($parts[2])" } else { $t }
            [void]$bagRows.Add([PSCustomObject]@{ Key = $key; Line = ($i + 1) })
        }
    }
    & $flushBag
    Write-Output ("Checked Lootbags_BagConfig.cfg ({0} overwriting duplicate(s) in active bags)." -f $lbDups)
} else {
    Write-Output "INFO: Lootbags_BagConfig.cfg not present."
}

Write-Output ("=== Summary: {0} error(s), {1} warning(s) ===" -f $errors, $warnings)
if ($errors -gt 0 -or ($Strict -and $warnings -gt 0)) { exit 1 }
exit 0
