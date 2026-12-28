param(
    [string]$InstanceRoot = ".",
    [switch]$Strict
)

$ErrorActionPreference = 'Stop'
$commonPath = Join-Path $PSScriptRoot '_zs_common.ps1'
if (-not (Test-Path -LiteralPath $commonPath)) {
    throw "Required helper not found: '$commonPath'"
}
. $commonPath

$mcCand = Join-Path $InstanceRoot '.minecraft'
$mc = if (Test-Path -LiteralPath (Join-Path $mcCand 'scripts')) {
    (Resolve-Path -LiteralPath $mcCand).ProviderPath
} elseif (Test-Path -LiteralPath (Join-Path $InstanceRoot 'scripts')) {
    (Resolve-Path -LiteralPath $InstanceRoot).ProviderPath
} else {
    throw "Could not find .minecraft\scripts or scripts under '$InstanceRoot'"
}

$errors = 0
$warnings = 0
$isStale = $false
$utf8 = [System.Text.Encoding]::UTF8

function Get-DebugLogLaunchTime([string]$dbgPath) {
    $info = Get-Item -LiteralPath $dbgPath
    $endTime = $info.LastWriteTime
    $sr = New-Object System.IO.StreamReader($dbgPath, $utf8)
    try {
        for ($i = 0; $i -lt 50; $i++) {
            $line = $sr.ReadLine()
            if ($null -eq $line) { break }
            if ($line -match '^\[(\d{2}):(\d{2}):(\d{2})\]') {
                $cand = $endTime.Date.AddHours([int]$Matches[1]).AddMinutes([int]$Matches[2]).AddSeconds([int]$Matches[3])
                if ($cand -gt $endTime.AddMinutes(1)) { $cand = $cand.AddDays(-1) }
                return $cand
            }
        }
    } finally {
        $sr.Close()
    }
    return $endTime
}

Write-Output "=== 1. Stale Log Check ==="
$ctLog = Join-Path $mc 'crafttweaker.log'
$dbgLog = Join-Path $mc 'logs\debug.log'
$cutoff = $null
$cutoffSource = ''
if (Test-Path -LiteralPath $ctLog) {
    $ctTime = (Get-Item -LiteralPath $ctLog).LastWriteTime
    $cutoff = $ctTime
    $cutoffSource = 'crafttweaker.log'
    Write-Output ("crafttweaker.log: {0:yyyy-MM-dd HH:mm:ss}" -f $ctTime)
} else {
    Write-Output "WARN: crafttweaker.log not found."
    $warnings++
}
if (Test-Path -LiteralPath $dbgLog) {
    $dbgEnd = (Get-Item -LiteralPath $dbgLog).LastWriteTime
    $dbgStart = Get-DebugLogLaunchTime $dbgLog
    Write-Output ("debug.log: launch={0:yyyy-MM-dd HH:mm:ss}, shutdown={1:yyyy-MM-dd HH:mm:ss}" -f $dbgStart, $dbgEnd)
    if ($null -eq $cutoff) {
        $cutoff = $dbgStart
        $cutoffSource = 'debug.log launch'
    }
} else {
    Write-Output "WARN: logs\debug.log not found."
    $warnings++
}
if ($null -ne $cutoff) {
    $runtimeIgnore = '\\config\\jei\\(worldSettings\.cfg|bookmarks\.ini)$|\\config\\antiqueatlas\\|\\config\\spark\\|\\config\\ftb(lib|utilities)\.cfg$|\\config\\simplyjetpacks\\'
    $scanDirs = @('mods', 'scripts', 'config', 'patchouli_books') |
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
        foreach ($n in ($newer | Select-Object -First 40)) {
            Write-Output ("  {0:yyyy-MM-dd HH:mm:ss}  {1}" -f $n.LastWriteTime, (Get-RelPath $n.FullName $mc))
        }
        if ($newer.Count -gt 40) {
            Write-Output ("  ... and {0} more" -f ($newer.Count - 40))
        }
        $warnings++
    } else {
        Write-Output ("OK: Logs are newer than mods/, scripts/, config/, and patchouli_books/ ({0} {1:yyyy-MM-dd HH:mm:ss})." -f $cutoffSource, $cutoff)
    }
}

Write-Output "=== 2. crafttweaker.log & debug.log Summary ==="
if (Test-Path -LiteralPath $ctLog) {
    $ctLines = [System.IO.File]::ReadAllLines($ctLog, $utf8)
    $ctErrs = New-Object System.Collections.Generic.List[string]
    $ctWarns = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $ctLines.Count; $i++) {
        $l = $ctLines[$i]
        if ($l -match '^\[[^\]]+\]\[[^\]]+\]\[ERROR\]') { [void]$ctErrs.Add("L$($i+1): $l") }
        elseif ($l -match '^\[[^\]]+\]\[[^\]]+\]\[WARNING\]') { [void]$ctWarns.Add("L$($i+1): $l") }
    }
    Write-Output ("crafttweaker.log: {0} ERROR, {1} WARNING{2}" -f $ctErrs.Count, $ctWarns.Count, $(if ($isStale) { ' [STALE - non-fatal]' } else { '' }))
    if ($ctErrs.Count -gt 0) {
        if ($isStale) { $warnings++ } else { $errors += $ctErrs.Count }
        $tag = if ($isStale) { 'STALE-ERR' } else { 'ERR ' }
        $ctErrs | Select-Object -First 20 | ForEach-Object { Write-Output "  $tag $_" }
    }
    if ($ctWarns.Count -gt 0) {
        if (-not $isStale) { $warnings += $ctWarns.Count }
        $ctWarns | Select-Object -First 20 | ForEach-Object { Write-Output "  WARN $_" }
    }
}
if (Test-Path -LiteralPath $dbgLog) {
    $allDbg = @(Select-String -LiteralPath $dbgLog -Pattern '/ERROR\]|\[ERROR\]|Remapping|Unknown recipe' -CaseSensitive -Encoding UTF8)
    $texSpam = @($allDbg | Where-Object { $_.Line -match 'TextureMap.*FileNotFoundException|Using missing texture, unable to load' }).Count
    $realDbg = @($allDbg | Where-Object { $_.Line -notmatch 'TextureMap.*FileNotFoundException|Using missing texture, unable to load' })
    Write-Output ("debug.log (informational, non-fatal): {0} non-TextureMap error/remap/unknown-recipe lines (filtered {1} TextureMap missing-texture)" -f $realDbg.Count, $texSpam)
    $jeiMissing = @($realDbg | Where-Object { $_.Line -match '\[jei\]:.*Could not find any matching ingredients to remove' }).Count
    $lbNull = @($realDbg | Where-Object { $_.Line -match '\[lootbags\]:.*is NULL' }).Count
    Write-Output ("  Reactive log checks (require fresh launch): [jei] missing ingredients={0}, [lootbags] NULL whitelist/blacklist items={1}" -f $jeiMissing, $lbNull)
    if (-not $isStale) {
        if ($jeiMissing -gt 0) { $warnings++; Write-Output ("  WARN: Fresh log has {0} [jei] missing-ingredient removal(s)." -f $jeiMissing) }
        if ($lbNull -gt 0) { $warnings++; Write-Output ("  WARN: Fresh log has {0} [lootbags] NULL whitelist/blacklist item(s)." -f $lbNull) }
    }
    if ($realDbg.Count -gt 0) {
        Write-Output "  Top 15 debug.log error groups:"
        $groups = $realDbg | ForEach-Object {
            if ($_.Line -match '\[[^\]]+/ERROR\] \[([^\]]+)\]: (.{0,65})') { "[$($Matches[1])] $($Matches[2].Trim())" }
            elseif ($_.Line -match '\[[^\]]+/ERROR\]: (.{0,65})') { "[root] $($Matches[1].Trim())" }
            else { $_.Line.Substring(0, [Math]::Min(65, $_.Line.Length)).Trim() }
        } | Group-Object | Sort-Object Count -Descending | Select-Object -First 15
        foreach ($g in $groups) {
            Write-Output ("    {0,4}x  {1}" -f $g.Count, $g.Name)
        }
    }
}

$zsFiles = @(Get-ChildItem -LiteralPath (Join-Path $mc 'scripts') -Filter '*.zs' -Recurse -File)
$zsData = New-Object System.Collections.Generic.List[object]
foreach ($f in $zsFiles) {
    $raw = [System.IO.File]::ReadAllText($f.FullName, $utf8)
    $clean = Strip-ZsComments $raw
    $masked = Mask-ZsStrings $clean
    [void]$zsData.Add([PSCustomObject]@{
        File = $f
        Rel = Get-RelPath $f.FullName $mc
        Raw = $raw
        Clean = $clean
        Masked = $masked
        LineStarts = (Get-LineStarts $clean)
    })
}

Write-Output "=== 3. Duplicate Recipe Names (including addScheme) ==="
$recipeLocs = New-Object 'System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[string]]' ([System.StringComparer]::OrdinalIgnoreCase)
$recipeCount = 0
foreach ($z in $zsData) {
    foreach ($call in (Find-CallBodies $z.Clean $z.Masked $z.LineStarts '\b(?:recipes|ExtremeCrafting)\.add(?:Hidden)?(?:Shaped|Shapeless)(?:Mirrored)?\s*\(')) {
        if ($call.Body -match '^\s*(?:"([^"]+)"|''([^'']+)'')') {
            $rname = if ($Matches[1]) { $Matches[1] } else { $Matches[2] }
            $recipeCount++
            if (-not $recipeLocs.ContainsKey($rname)) { $recipeLocs[$rname] = New-Object System.Collections.Generic.List[string] }
            [void]$recipeLocs[$rname].Add("$($z.Rel):L$($call.Line)")
        }
    }
    foreach ($call in (Find-CallBodies $z.Clean $z.Masked $z.LineStarts '\baddScheme\s*\(')) {
        if ($call.Body -match '^\s*(?:"([^"]+)"|''([^'']+)'')') {
            $rname = "fp_pa_scheme_" + $(if ($Matches[1]) { $Matches[1] } else { $Matches[2] })
            $recipeCount++
            if (-not $recipeLocs.ContainsKey($rname)) { $recipeLocs[$rname] = New-Object System.Collections.Generic.List[string] }
            [void]$recipeLocs[$rname].Add("$($z.Rel):L$($call.Line)")
        }
    }
}
$dupCount = 0
foreach ($kv in $recipeLocs.GetEnumerator()) {
    if ($kv.Value.Count -gt 1) {
        if ($dupCount -eq 0) { Write-Output "ERROR: Duplicate recipe names found:" }
        $dupCount++; $errors++
        Write-Output ("  {0} ({1}x): {2}" -f $kv.Key, $kv.Value.Count, ($kv.Value -join ', '))
    }
}
if ($dupCount -eq 0) {
    Write-Output ("OK: Unique recipe names verified ({0} recipes checked)." -f $recipeCount)
}

Write-Output "=== 4. Bracket Mod IDs vs Installed Jars ==="
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName System.Web.Extensions
$jsonSer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
$jsonSer.MaxJsonLength = 67108864
$installedIds = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($builtin in @('minecraft', 'forge', 'fml')) { [void]$installedIds.Add($builtin) }

$jarList = New-Object System.Collections.Generic.List[System.IO.FileInfo]
$modsDir = Join-Path $mc 'mods'
if (Test-Path -LiteralPath $modsDir) {
    foreach ($j in @(Get-ChildItem -LiteralPath $modsDir -Filter '*.jar' -File)) { [void]$jarList.Add($j) }
    $mods112 = Join-Path $modsDir '1.12.2'
    if (Test-Path -LiteralPath $mods112) {
        foreach ($j in @(Get-ChildItem -LiteralPath $mods112 -Filter '*.jar' -File)) { [void]$jarList.Add($j) }
    }
} else {
    Write-Output "WARN: mods/ directory not found."
    $warnings++
}

$modAnnMarker = 'Lnet/minecraftforge/fml/common/Mod;'
foreach ($j in $jarList) {
    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($j.FullName)
        $mcmod = $zip.GetEntry('mcmod.info')
        if ($mcmod) {
            $sr = New-Object System.IO.StreamReader($mcmod.Open())
            try {
                $rawInfo = $sr.ReadToEnd()
                foreach ($m in [regex]::Matches($rawInfo, '"modid"\s*:\s*"([^"]+)"')) {
                    [void]$installedIds.Add($m.Groups[1].Value)
                }
            } finally {
                $sr.Close()
            }
        }
        $fmlCache = $zip.GetEntry('META-INF/fml_cache_annotation.json')
        if ($fmlCache) {
            $sr = New-Object System.IO.StreamReader($fmlCache.Open())
            try {
                $rawCache = $sr.ReadToEnd()
                if ($rawCache.Contains($modAnnMarker)) {
                    try {
                        $dict = $jsonSer.DeserializeObject($rawCache)
                        foreach ($clsObj in $dict.Values) {
                            if ($clsObj -isnot [System.Collections.IDictionary]) { continue }
                            $anns = $clsObj['annotations']
                            if ($null -eq $anns) { continue }
                            foreach ($ann in $anns) {
                                if ($ann['name'] -eq $modAnnMarker -and $ann['values'] -is [System.Collections.IDictionary]) {
                                    $midObj = $ann['values']['modid']
                                    if ($midObj -is [System.Collections.IDictionary] -and $midObj['value']) {
                                        [void]$installedIds.Add([string]$midObj['value'])
                                    }
                                }
                            }
                        }
                    } catch {
                        # Fallback strict regex if fml_cache JSON is malformed
                        foreach ($m in [regex]::Matches($rawCache, '"name"\s*:\s*"Lnet/minecraftforge/fml/common/Mod;"[\s\S]{0,600}?"modid"\s*:\s*\{\s*"value"\s*:\s*"([^"]+)"')) {
                            [void]$installedIds.Add($m.Groups[1].Value)
                        }
                    }
                }
            } finally {
                $sr.Close()
            }
        }
    } catch {
        Write-Output ("WARN: Could not read jar {0}: {1}" -f (Get-RelPath $j.FullName $mc), $_.Exception.Message)
        $warnings++
    } finally {
        if ($zip) { $zip.Dispose() }
    }
}
$nonMod = @('ore', 'liquid', 'fluid', 'gas', 'enchantment', 'potion', 'biome', 'entity', 'biometype', 'blockstate', 'creativetab', 'damagesource')
$usedSet = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($z in $zsData) {
    foreach ($m in [regex]::Matches($z.Masked, '<([a-z0-9_-]+):([^>]+)>')) {
        $id = $m.Groups[1].Value
        if ($id -eq 'item') {
            $rest = $m.Groups[2].Value
            if ($rest -match '^([a-z0-9_-]+):') { $id = $Matches[1] } else { continue }
        }
        if ($id -notin $nonMod) { [void]$usedSet.Add($id) }
    }
}
$missingIds = New-Object System.Collections.Generic.List[string]
foreach ($uid in $usedSet) {
    if (-not $installedIds.Contains($uid)) { [void]$missingIds.Add($uid) }
}
$missingIds.Sort()
Write-Output ("Checked {0} bracket mod IDs against {1} active jars (mods/ + mods/1.12.2/; {2} unique mod IDs)." -f $usedSet.Count, $jarList.Count, $installedIds.Count)
if ($missingIds.Count -gt 0) {
    $errors += $missingIds.Count
    Write-Output ("ERROR: Unmatched script mod IDs: " + ($missingIds -join ', '))
} else {
    Write-Output "OK: All script bracket mod IDs matched installed jars."
}

Write-Output "=== 5. Patchouli JSON & Config XML Validation ==="
$patchDir = Join-Path $mc 'patchouli_books'
if (Test-Path -LiteralPath $patchDir) {
    $jsonFiles = @(Get-ChildItem -LiteralPath $patchDir -Filter '*.json' -Recurse -File)
    $jsonBad = 0
    foreach ($jf in $jsonFiles) {
        try { [System.IO.File]::ReadAllText($jf.FullName, $utf8) | ConvertFrom-Json | Out-Null }
        catch {
            $jsonBad++; $errors++
            Write-Output ("ERROR: Invalid JSON {0}: {1}" -f (Get-RelPath $jf.FullName $mc), $_.Exception.Message)
        }
    }
    Write-Output ("Validated {0} Patchouli JSON files ({1} errors)." -f $jsonFiles.Count, $jsonBad)
}
$cfgDir = Join-Path $mc 'config'
$xmlFilesAll = if (Test-Path -LiteralPath $cfgDir) {
    @(Get-ChildItem -LiteralPath $cfgDir -Filter '*.xml' -Recurse -File |
        Where-Object { $_.FullName -notmatch '\\enderio\\recipes\\examples\\' })
} else {
    @()
}
$xmlBad = 0
$parsedXml = @{}
foreach ($xf in $xmlFilesAll) {
    try {
        [xml]$doc = [System.IO.File]::ReadAllText($xf.FullName, $utf8)
        $parsedXml[$xf.FullName] = $doc
    } catch {
        $xmlBad++; $errors++
        Write-Output ("ERROR: Invalid XML {0}: {1}" -f (Get-RelPath $xf.FullName $mc), $_.Exception.Message)
    }
}
Write-Output ("Validated {0} config XML files ({1} errors)." -f $xmlFilesAll.Count, $xmlBad)

Write-Output "=== 6. advRocketry & EnderIO XML Mod-ID Check ==="
$arOreUses = @{}
$eioOreUses = @{}
$xmlIdErrs = 0
$xmlIdOpt = 0
$arDir = Join-Path $mc 'config\advRocketry'
if (Test-Path -LiteralPath $arDir) {
    foreach ($xf in @(Get-ChildItem -LiteralPath $arDir -Filter '*.xml' -File)) {
        if (-not $parsedXml.ContainsKey($xf.FullName)) { continue }
        $doc = $parsedXml[$xf.FullName]
        foreach ($node in $doc.SelectNodes('//*[local-name()="itemStack"]')) {
            $val = $node.InnerText.Trim()
            if (-not $val) { continue }
            $tok = if ($val.Contains(';')) { ($val -split ';')[0].Trim() } else { ($val -split '\s+')[0].Trim() }
            if ($tok -match '^([a-z0-9_-]+):' -and -not $installedIds.Contains($Matches[1])) {
                $xmlIdErrs++; $errors++
                Write-Output ("ERROR: Unknown mod ID in {0} <itemStack>: {1}" -f (Get-RelPath $xf.FullName $mc), $tok)
            }
        }
        foreach ($node in $doc.SelectNodes('//*[@itemStack]')) {
            $val = $node.GetAttribute('itemStack').Trim()
            $tok = if ($val.Contains(';')) { ($val -split ';')[0].Trim() } else { ($val -split '\s+')[0].Trim() }
            if ($tok -match '^([a-z0-9_-]+):' -and -not $installedIds.Contains($Matches[1])) {
                $xmlIdErrs++; $errors++
                Write-Output ("ERROR: Unknown mod ID in {0} @itemStack: {1}" -f (Get-RelPath $xf.FullName $mc), $tok)
            }
        }
        foreach ($node in $doc.SelectNodes('//*[local-name()="oreDict"]')) {
            $val = $node.InnerText.Trim()
            if (-not $val) { continue }
            $tag = if ($val.Contains(';')) { ($val -split ';')[0].Trim() } else { ($val -split '\s+')[0].Trim() }
            if ($tag) { $arOreUses[$tag] = ($arOreUses[$tag] -as [int]) + 1 }
        }
    }
}
$eioDir = Join-Path $mc 'config\enderio\recipes\user'
if (Test-Path -LiteralPath $eioDir) {
    foreach ($xf in @(Get-ChildItem -LiteralPath $eioDir -Filter '*.xml' -File)) {
        if (-not $parsedXml.ContainsKey($xf.FullName)) { continue }
        $doc = $parsedXml[$xf.FullName]
        $thingAttrs = @($doc.SelectNodes('//*[local-name()="input" or local-name()="output" or local-name()="item"]/@name')) +
                      @($doc.SelectNodes('//*[local-name()="alias"]/@item'))
        foreach ($attr in $thingAttrs) {
            $elem = $attr.OwnerElement
            $recipeNode = $elem.SelectSingleNode('ancestor::*[local-name()="recipe"][1]')
            if ($recipeNode) {
                if ($recipeNode.GetAttribute('disabled') -eq 'true' -or $null -ne $recipeNode.SelectSingleNode('*[local-name()="disabled"]')) {
                    continue
                }
            }
            $hasGuard = ($recipeNode -and $null -ne $recipeNode.SelectSingleNode('*[local-name()="dependency" or local-name()="config"]')) -or
                        ($elem.LocalName -eq 'alias' -and $null -ne $elem.SelectSingleNode('*[local-name()="dependency" or local-name()="config"]'))
            $isOptional = $hasGuard -or
                          ($recipeNode -and $recipeNode.GetAttribute('required') -eq 'false') -or
                          ($elem.LocalName -eq 'output' -and $elem.GetAttribute('required') -eq 'false')
            $isMultiChoice = ($elem.LocalName -eq 'alias' -or $elem.LocalName -eq 'input' -or $elem.LocalName -eq 'item')

            $unresolved = New-Object System.Collections.Generic.List[string]
            $resolvedCount = 0
            foreach ($part in ($attr.Value -split ',')) {
                $rawPart = $part.Trim()
                if (-not $rawPart) { continue }
                $isExclusion = $rawPart.StartsWith('-')
                $t = $rawPart -replace '^[+-]+', ''
                if (-not $t -or $t -cmatch '^[A-Z0-9_]+$') {
                    if (-not $isExclusion) { $resolvedCount++ }
                    continue
                }
                if ($t.StartsWith('oredict:')) {
                    $tag = $t.Substring(8).Trim()
                    if ($tag -and -not $isExclusion) {
                        $eioOreUses[$tag] = ($eioOreUses[$tag] -as [int]) + 1
                        $resolvedCount++
                    }
                    continue
                }
                if ($t.StartsWith('item:')) { $t = $t.Substring(5) }
                elseif ($t.StartsWith('block:')) { $t = $t.Substring(6) }
                if (-not $t.Contains(':')) {
                    if (-not $isExclusion) {
                        $eioOreUses[$t] = ($eioOreUses[$t] -as [int]) + 1
                        $resolvedCount++
                    }
                    continue
                }
                $mod = ($t -split ':')[0]
                if ($installedIds.Contains($mod)) {
                    if (-not $isExclusion) { $resolvedCount++ }
                } elseif ($isExclusion) {
                    $xmlIdOpt++
                    Write-Output ("INFO: Excluded unknown mod ID in {0}: {1}" -f (Get-RelPath $xf.FullName $mc), $rawPart)
                } else {
                    [void]$unresolved.Add($rawPart)
                }
            }
            foreach ($u in $unresolved) {
                if ($isOptional -or ($isMultiChoice -and $resolvedCount -gt 0)) {
                    $xmlIdOpt++
                    Write-Output ("INFO: Optional/fallback unknown mod ID in {0}: {1}" -f (Get-RelPath $xf.FullName $mc), $u)
                } else {
                    $xmlIdErrs++; $errors++
                    Write-Output ("ERROR: Unknown mod ID in {0} ThingsString: {1}" -f (Get-RelPath $xf.FullName $mc), $u)
                }
            }
        }
    }
}
Write-Output ("Checked advRocketry & EnderIO user XMLs ({0} errors, {1} optional/excluded info)." -f $xmlIdErrs, $xmlIdOpt)

Write-Output "=== 7. Emptied OreDict Consumer Check ==="
$allMasked = ($zsData | ForEach-Object { $_.Masked }) -join "`n"
$removedOres = @([regex]::Matches($allMasked, '<(ore:[^>\s]+)>\.(?:remove|removeAll)\s*\(') |
    ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
foreach ($ore in $removedOres) {
    $oreName = $ore.Substring(4)
    $hasAdd = [regex]::IsMatch($allMasked, "<$([regex]::Escape($ore))>\.add(?:All)?\s*\(")
    $zsUses = @([regex]::Matches($allMasked, "<$([regex]::Escape($ore))>(?!\s*\.(?:remove|removeAll)\b)")).Count
    $arUses = if ($arOreUses.ContainsKey($oreName)) { $arOreUses[$oreName] } else { 0 }
    $eioUses = if ($eioOreUses.ContainsKey($oreName)) { $eioOreUses[$oreName] } else { 0 }
    if (($zsUses + $arUses + $eioUses) -gt 0 -and -not $hasAdd) {
        Write-Output ("INFO: <{0}> consumed in .zs={1}, advRocketry={2}, EnderIO={3} (verify >=1 remaining member)." -f $ore, $zsUses, $arUses, $eioUses)
    }
}

Write-Output "=== 8. LootBags Whitelist Duplicate Check ==="
$lbCfg = Join-Path $mc 'config\Lootbags_BagConfig.cfg'
if (Test-Path -LiteralPath $lbCfg) {
    $bag = ''; $isSecret = $false; $repeatMode = 'none'; $inWL = $false
    $bagRows = New-Object System.Collections.Generic.List[object]
    $lbWarnDups = 0; $lbFixedDups = 0
    $flushBag = {
        if (-not $bag -or $bagRows.Count -eq 0) { return }
        $seen = New-Object 'System.Collections.Generic.Dictionary[string, int]' ([System.StringComparer]::Ordinal)
        foreach ($row in $bagRows) {
            if ($seen.ContainsKey($row.Key)) {
                $tag = if ($isSecret) { ' [secret]' } else { '' }
                if ($repeatMode -eq 'fixed') {
                    $script:lbFixedDups++
                } elseif ($isSecret) {
                    Write-Output ("INFO: Duplicate whitelist in {0}{1} (mode={2}, L{3} overwrites L{4}): {5}" -f $bag, $tag, $repeatMode, $row.Line, $seen[$row.Key], $row.Key)
                } else {
                    Write-Output ("WARN: Duplicate whitelist in {0} (mode={1}, L{2} overwrites L{3}): {4}" -f $bag, $repeatMode, $row.Line, $seen[$row.Key], $row.Key)
                    $script:lbWarnDups++; $script:warnings++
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
            $bag = $Matches[1]; $isSecret = $false; $repeatMode = 'none'; $inWL = $false
            $bagRows.Clear()
        } elseif ($t -match '^\$ENDBAG') {
            & $flushBag
            $bag = ''; $inWL = $false; $bagRows.Clear()
        } elseif ($t -eq '$ISSECRET:true') {
            $isSecret = $true
        } elseif ($t -match '^\$PREVENTITEMREPEATS:(.+)$') {
            $repeatMode = $Matches[1].Trim().ToLowerInvariant()
        } elseif ($t -eq '$STARTWHITELIST') {
            $inWL = $true
        } elseif ($t -eq '$ENDWHITELIST') {
            $inWL = $false
        } elseif ($inWL -and $t -ne '' -and -not $t.StartsWith('#')) {
            $parts = $t -split ':'
            $key = if ($parts.Count -ge 3) { "$($parts[0]):$($parts[1]):$($parts[2])" } else { $t }
            if ($parts.Count -ge 7) { $key += "|NBT=" + ($parts[6..($parts.Count - 1)] -join ':') }
            [void]$bagRows.Add([PSCustomObject]@{ Key = $key; Line = ($i + 1) })
        }
    }
    & $flushBag
    Write-Output ("Checked Lootbags_BagConfig.cfg ({0} overwriting duplicates in active bags, {1} intentional fixed-mode duplicates)." -f $lbWarnDups, $lbFixedDups)
} else {
    Write-Output "INFO: Lootbags_BagConfig.cfg not present."
}

Write-Output "=== 9. Custom Addon Call Checks (ii-tool-compat / lathe-fluid-addon) ==="
$paChecked = 0; $latheChecked = 0
foreach ($z in $zsData) {
    $paPrefixes = New-Object 'System.Collections.Generic.HashSet[string]'
    [void]$paPrefixes.Add('mods\.iitoolcompat\.PrecisionAssembler')
    foreach ($im in [regex]::Matches($z.Masked, 'import\s+mods\.iitoolcompat\.PrecisionAssembler(?:\s+as\s+(\w+))?\s*;')) {
        $alias = if ($im.Groups[1].Success) { $im.Groups[1].Value } else { 'PrecisionAssembler' }
        [void]$paPrefixes.Add([regex]::Escape($alias))
    }
    $paSeen = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($pfx in $paPrefixes) {
        foreach ($call in (Find-CallBodies $z.Clean $z.Masked $z.LineStarts "(?<![.\w])$pfx\.registerTool\s*\(")) {
            if (-not $paSeen.Add($call.OpenIndex)) { continue }
            $paChecked++
            $a = Split-TopLevelArgs $call.Body
            if ($a.Count -ne 2 -and $a.Count -ne 5) {
                $errors++
                Write-Output ("ERROR: {0}:L{1} registerTool expects 2 or 5 args, got {2}" -f $z.Rel, $call.Line, $a.Count)
            } elseif ($a.Count -eq 5) {
                for ($ci = 2; $ci -le 4; $ci++) {
                    [int]$cv = 0
                    if ($a[$ci] -match '^-?\d+$') {
                        if (-not (Try-ParseInt32 $a[$ci] ([ref]$cv))) {
                            $warnings++
                            Write-Output ("WARN: {0}:L{1} registerTool cost arg[{2}] overflows Int32: {3}" -f $z.Rel, $call.Line, $ci, $a[$ci])
                        } elseif ($cv -lt 0) {
                            $errors++
                            Write-Output ("ERROR: {0}:L{1} registerTool cost arg[{2}] must be >= 0, got {3}" -f $z.Rel, $call.Line, $ci, $a[$ci])
                        }
                    }
                }
            }
        }
    }

    $lathePrefixes = New-Object 'System.Collections.Generic.HashSet[string]'
    [void]$lathePrefixes.Add('mods\.lathefluidaddon\.Lathe')
    foreach ($im in [regex]::Matches($z.Masked, 'import\s+mods\.lathefluidaddon\.Lathe(?:\s+as\s+(\w+))?\s*;')) {
        $alias = if ($im.Groups[1].Success) { $im.Groups[1].Value } else { 'Lathe' }
        [void]$lathePrefixes.Add([regex]::Escape($alias))
    }
    $latheSeen = New-Object 'System.Collections.Generic.HashSet[int]'
    foreach ($pfx in $lathePrefixes) {
        foreach ($call in (Find-CallBodies $z.Clean $z.Masked $z.LineStarts "(?<![.\w])$pfx\.addRecipe\s*\(")) {
            if (-not $latheSeen.Add($call.OpenIndex)) { continue }
            $latheChecked++
            $a = Split-TopLevelArgs $call.Body
            if ($a.Count -lt 2 -or $a.Count -gt 5) {
                $errors++
                Write-Output ("ERROR: {0}:L{1} Lathe.addRecipe expects 2..5 args, got {2}" -f $z.Rel, $call.Line, $a.Count)
                continue
            }
            if ($a.Count -ge 3 -and $a[2] -match '\*\s*(-?\d+)\s*$') {
                [int]$fv = 0
                if (-not (Try-ParseInt32 $Matches[1] ([ref]$fv))) {
                    $warnings++; Write-Output ("WARN: {0}:L{1} Lathe.addRecipe fluidInput overflows Int32: {2}" -f $z.Rel, $call.Line, $a[2])
                } elseif ($fv -le 0) {
                    $errors++; Write-Output ("ERROR: {0}:L{1} Lathe.addRecipe fluidInput amount must be > 0, got {2}" -f $z.Rel, $call.Line, $a[2])
                }
            }
            if ($a.Count -ge 4 -and $a[3] -match '^-?\d+$') {
                [int]$tv = 0
                if (-not (Try-ParseInt32 $a[3] ([ref]$tv))) {
                    $warnings++; Write-Output ("WARN: {0}:L{1} Lathe.addRecipe time overflows Int32: {2}" -f $z.Rel, $call.Line, $a[3])
                } elseif ($tv -le 0) {
                    $errors++; Write-Output ("ERROR: {0}:L{1} Lathe.addRecipe time must be > 0, got {2}" -f $z.Rel, $call.Line, $a[3])
                }
            }
            if ($a.Count -ge 5 -and $a[4] -match '^-?\d+$') {
                [int]$pv = 0
                if (-not (Try-ParseInt32 $a[4] ([ref]$pv))) {
                    $warnings++; Write-Output ("WARN: {0}:L{1} Lathe.addRecipe power overflows Int32: {2}" -f $z.Rel, $call.Line, $a[4])
                } elseif ($pv -lt 0) {
                    $errors++; Write-Output ("ERROR: {0}:L{1} Lathe.addRecipe power must be >= 0, got {2}" -f $z.Rel, $call.Line, $a[4])
                }
            }
        }
    }
}
Write-Output ("Checked {0} registerTool call(s) and {1} Lathe.addRecipe call(s)." -f $paChecked, $latheChecked)

Write-Output ("=== Summary: {0} error(s), {1} warning(s) ===" -f $errors, $warnings)
if ($errors -gt 0 -or ($Strict -and $warnings -gt 0)) { exit 1 }
exit 0
