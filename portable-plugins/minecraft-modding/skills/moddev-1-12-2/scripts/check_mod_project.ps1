param(
    [string]$ProjectRoot = ".",
    [switch]$Strict
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $ProjectRoot)) {
    throw "ProjectRoot not found: '$ProjectRoot'"
}
$root = (Resolve-Path -LiteralPath $ProjectRoot).ProviderPath
$errors = 0
$warnings = 0
$allGradle = ''
$utf8 = [System.Text.Encoding]::UTF8

function Get-RelPath([string]$full) {
    $normRoot = $root.TrimEnd('\', '/')
    if ($full.StartsWith($normRoot + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return $full.Substring($normRoot.Length + 1)
    }
    return $full
}

function Strip-GradleComments([string]$text) {
    if ([string]::IsNullOrEmpty($text)) { return '' }
    return [regex]::Replace($text, '"""[\s\S]*?"""|''''''[\s\S]*?''''''|"(?:\\.|[^"\\])*"|''(?:\\.|[^''\\])*''|//[^\r\n]*|/\*[\s\S]*?\*/', {
        param($m)
        $v = $m.Value
        if ($v[0] -eq '"' -or $v[0] -eq "'") { return $v }
        return ([regex]::Replace($v, '[^\r\n]', ' '))
    })
}

function Strip-PropertiesComments([string]$text) {
    if ([string]::IsNullOrEmpty($text)) { return '' }
    return [regex]::Replace($text, '(?m)^[ \t]*[#!][^\r\n]*', '')
}

function Strip-JavaComments([string]$text) {
    if ([string]::IsNullOrEmpty($text)) { return '' }
    return [regex]::Replace($text, '"(?:\\.|[^"\\])*"|''(?:\\.|[^''\\])*''|//[^\r\n]*|/\*[\s\S]*?\*/', {
        param($m)
        $v = $m.Value
        if ($v[0] -eq '"' -or $v[0] -eq "'") { return $v }
        return ([regex]::Replace($v, '[^\r\n]', ' '))
    })
}

Write-Output "=== 1. Build System & RFG Check ==="
$gradleScripts = New-Object System.Collections.Generic.List[string]
foreach ($gf in @('build.gradle', 'build.gradle.kts', 'settings.gradle', 'settings.gradle.kts')) {
    $gp = Join-Path $root $gf
    if (Test-Path -LiteralPath $gp) { [void]$gradleScripts.Add($gp) }
}
$gradleSub = Join-Path $root 'gradle'
if (Test-Path -LiteralPath $gradleSub) {
    foreach ($sf in @(Get-ChildItem -LiteralPath $gradleSub -Filter '*.gradle' -Recurse -File)) { [void]$gradleScripts.Add($sf.FullName) }
    foreach ($sf in @(Get-ChildItem -LiteralPath $gradleSub -Filter '*.gradle.kts' -Recurse -File)) { [void]$gradleScripts.Add($sf.FullName) }
}

$props = @{}
$propsClean = ''
$propsPath = Join-Path $root 'gradle.properties'
if (Test-Path -LiteralPath $propsPath) {
    $rawProps = [System.IO.File]::ReadAllText($propsPath, $utf8)
    $propsClean = Strip-PropertiesComments $rawProps
    foreach ($pl in ($rawProps -split "`r?`n")) {
        $pt = $pl.Trim()
        if ($pt -eq '' -or $pt[0] -eq '#' -or $pt[0] -eq '!') { continue }
        # Split on first unescaped =, :, or whitespace
        $sepIdx = -1
        $esc = $false
        for ($i = 0; $i -lt $pt.Length; $i++) {
            $c = $pt[$i]
            if ($esc) { $esc = $false; continue }
            if ($c -eq '\') { $esc = $true; continue }
            if ($c -eq '=' -or $c -eq ':' -or [char]::IsWhiteSpace($c)) { $sepIdx = $i; break }
        }
        if ($sepIdx -gt 0) {
            $k = ($pt.Substring(0, $sepIdx) -replace '\\([=:\\ ])', '$1').Trim()
            $v = ($pt.Substring($sepIdx + 1) -replace '^[ \t]*[=:]?[ \t]*', '').Trim()
            $v = $v -replace '\\([=:\\])', '$1'
            if ($k) { $props[$k] = $v }
        }
    }
}

if ($gradleScripts.Count -eq 0 -and -not (Test-Path -LiteralPath $propsPath)) {
    $errors++
    Write-Output "ERROR: No Gradle build files found under '$root'."
} else {
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($gs in $gradleScripts) {
        [void]$parts.Add((Strip-GradleComments ([System.IO.File]::ReadAllText($gs, $utf8))))
    }
    if ($propsClean) { [void]$parts.Add($propsClean) }
    $allGradle = $parts -join "`n"

    $isRfg = $allGradle -match 'com\.gtnewhorizons\.retrofuturagradle|retrofuturagradle'
    $isFg = $allGradle -match 'net\.minecraftforge\.gradle|ForgeGradle'
    if ($isFg) {
        $warnings++
        Write-Output "WARN: Legacy ForgeGradle detected. New 1.12.2 mods should use RetroFuturaGradle + CleanroomMC/ForgeDevEnv."
    }
    if ($isRfg) {
        Write-Output "OK: RetroFuturaGradle plugin reference found."
    } else {
        $warnings++
        Write-Output "WARN: RetroFuturaGradle plugin (com.gtnewhorizons.retrofuturagradle) not detected."
    }
    if ($allGradle -match '(?:id\s*\(?\s*|apply\s+plugin:\s*)[''"]org\.spongepowered\.mixin[''"]|org\.spongepowered:mixingradle|mixingradle') {
        $warnings++
        Write-Output "WARN: Legacy MixinGradle plugin detected; prefer RFG modUtils.enableMixins(...)."
    }

    Write-Output "=== 2. Java Toolchain & Encoding ==="
    $hasJava8 = ($allGradle -match 'JavaLanguageVersion\.of\(\s*8\s*\)') -or
        ($allGradle -match 'targetCompatibility\s*=?\s*[''"]?(1\.8|8)\b[''"]?') -or
        ($allGradle -match 'targetCompatibility\s*=?\s*JavaVersion\.VERSION_1_8\b') -or
        ($allGradle -match 'options\.release(?:\.set)?\s*=?\s*\(?\s*8\s*\)?')
    if ($hasJava8) {
        Write-Output "OK: Java 8 bytecode target detected."
    } else {
        $warnings++
        Write-Output "WARN: No explicit Java 8 bytecode target (JavaLanguageVersion.of(8) / targetCompatibility 1.8) found."
    }
    if ($allGradle -match 'JvmVendorSpec\.') {
        $warnings++
        Write-Output "WARN: Hardcoded JvmVendorSpec detected in Gradle files (omit vendor pin so local JDKs work)."
    }
    if ($allGradle -match 'options\.encoding\s*=\s*[''"]UTF-8[''"]') {
        Write-Output "OK: UTF-8 JavaCompile encoding configured."
    } else {
        $warnings++
        Write-Output "WARN: options.encoding = 'UTF-8' not found in Gradle files."
    }
}

Write-Output "=== 3. Mixin Configs & Refmap ==="
$resDir = Join-Path $root 'src\main\resources'
$mixinJsons = @()
$declaredRefmaps = New-Object System.Collections.Generic.List[string]
$declaredMixinRel = New-Object System.Collections.Generic.List[string]
if (Test-Path -LiteralPath $resDir) {
    $mixinJsons = @(Get-ChildItem -LiteralPath $resDir -Filter '*mixin*.json' -Recurse -File |
        Where-Object { $_.Name -notlike '*.refmap.json' })
}
$expandedGradle = $allGradle
foreach ($pk in ($props.Keys | Sort-Object Length -Descending)) {
    $expandedGradle = $expandedGradle.Replace('${' + $pk + '}', $props[$pk]).Replace('$' + $pk, $props[$pk])
}
foreach ($mj in $mixinJsons) {
    $rel = Get-RelPath $mj.FullName
    $resRel = $mj.FullName.Substring($resDir.Length).TrimStart('\', '/').Replace('\', '/')
    [void]$declaredMixinRel.Add($resRel)
    $raw = [System.IO.File]::ReadAllText($mj.FullName, $utf8)
    try {
        $obj = $raw | ConvertFrom-Json
    } catch {
        $errors++
        Write-Output ("ERROR: Invalid Mixin JSON {0}: {1}" -f $rel, $_.Exception.Message)
        continue
    }
    if (-not $obj.package) {
        $errors++
        Write-Output ("ERROR: Mixin JSON missing 'package': {0}" -f $rel)
    }
    if ($obj.compatibilityLevel -and $obj.compatibilityLevel -ne 'JAVA_8') {
        $warnings++
        Write-Output ("WARN: Mixin JSON compatibilityLevel is '{0}' (expected JAVA_8): {1}" -f $obj.compatibilityLevel, $rel)
    }
    if ($obj.refmap) {
        $rmStr = [string]$obj.refmap
        [void]$declaredRefmaps.Add($rmStr)
        if ($expandedGradle -and ($expandedGradle -notmatch [regex]::Escape($rmStr))) {
            $warnings++
            Write-Output ("WARN: Refmap '{0}' in {1} not referenced in Gradle build files (after expanding gradle.properties)." -f $rmStr, $rel)
        }
    } else {
        $warnings++
        Write-Output ("WARN: Mixin JSON has no 'refmap' field: {0}" -f $rel)
    }
}
Write-Output ("Checked {0} Mixin JSON file(s)." -f $mixinJsons.Count)

Write-Output "=== 4. Resource Metadata (mcmod.info / pack.mcmeta) ==="
$hasMcmodInSrc = $false
$metaFiles = @()
if (Test-Path -LiteralPath $resDir) {
    $metaFiles = @(Get-ChildItem -LiteralPath $resDir -File | Where-Object { $_.Name -in @('mcmod.info', 'pack.mcmeta') })
}
foreach ($mf in $metaFiles) {
    if ($mf.Name -eq 'mcmod.info') { $hasMcmodInSrc = $true }
    $raw = [System.IO.File]::ReadAllText($mf.FullName, $utf8)
    # String-aware callback: replace ALL ${...} inside each quoted string, then quote remaining unquoted ${...}
    $sanitized = [regex]::Replace($raw, '"(?:\\.|[^"\\])*"', {
        param($m)
        return [regex]::Replace($m.Value, '\$\{[^}]+\}', 'placeholder')
    })
    $sanitized = [regex]::Replace($sanitized, '\$\{[^}]+\}', '"placeholder"')
    try {
        $parsed = $sanitized | ConvertFrom-Json
        Write-Output ("OK: Valid JSON (after placeholder substitution): {0}" -f (Get-RelPath $mf.FullName))
        if ($mf.Name -eq 'pack.mcmeta') {
            $pf = if ($parsed.pack) { $parsed.pack.pack_format } else { $null }
            if ($pf -ne 3) {
                $warnings++
                Write-Output ("WARN: pack.mcmeta pack_format is '{0}' (expected 3 for MC 1.12.2)." -f $pf)
            }
        }
    } catch {
        $errors++
        Write-Output ("ERROR: Invalid JSON in {0}: {1}" -f (Get-RelPath $mf.FullName), $_.Exception.Message)
    }
}

Write-Output "=== 5. Java Source Checks (Deprecated Loaders & Client Imports) ==="
$javaDir = Join-Path $root 'src\main\java'
$legacyHits = 0
$clientWarnHits = 0
$clientInfoHits = 0
$rxTopType = New-Object System.Text.RegularExpressions.Regex('\b(?:class|interface|enum)\s+\w+', [System.Text.RegularExpressions.RegexOptions]::Compiled)
if (Test-Path -LiteralPath $javaDir) {
    foreach ($jf in @(Get-ChildItem -LiteralPath $javaDir -Filter '*.java' -Recurse -File)) {
        $rel = Get-RelPath $jf.FullName
        $rawText = [System.IO.File]::ReadAllText($jf.FullName, $utf8)
        $cleanText = Strip-JavaComments $rawText
        if ($cleanText -match '\b(IEarlyMixinLoader|ILateMixinLoader)\b') {
            $legacyHits++; $warnings++
            Write-Output ("WARN: Deprecated {0} in {1} (prefer MixinBooter 11+/12+ manifest MixinConfigs/MixinConnector)." -f $Matches[1], $rel)
        }
        $isClientPkgOrName = ($rel -match '(?i)(^|\\)(client|render|gui)(\\|$)') -or
            ($jf.Name -match '(?i)^(Client|Render|Gui)|((Client|Render|Renderer|TESR|GuiScreen|GuiContainer)\.java)$')
        if ($isClientPkgOrName) { continue }

        # Check top-level class-level @SideOnly(Side.CLIENT) (only before the first class/interface/enum)
        $topMatch = $rxTopType.Match($cleanText)
        $isTopClassSideOnly = $false
        if ($topMatch.Success) {
            $headerBeforeType = $cleanText.Substring(0, $topMatch.Index)
            if ($headerBeforeType -match '@SideOnly\s*\(\s*Side\.CLIENT\s*\)' -or
                $headerBeforeType -match '@(?:Mod\.)?EventBusSubscriber\s*\([^)]*Side\.CLIENT[^)]*\)') {
                $isTopClassSideOnly = $true
            }
        }
        if ($isTopClassSideOnly) { continue }

        $hasClientGuard = ($cleanText -match '@SideOnly\s*\(\s*Side\.CLIENT\s*\)') -or
            ($cleanText -match '@(?:Mod\.)?EventBusSubscriber\s*\([^)]*Side\.CLIENT[^)]*\)')
        $lines = $cleanText -split "`r?`n"
        for ($i = 0; $i -lt $lines.Length; $i++) {
            if ($lines[$i] -match '^\s*import\s+(?:static\s+)?(?:net\.minecraft(?:forge)?\.(?:fml\.)?client\.|org\.lwjgl\.)') {
                if ($hasClientGuard) {
                    $clientInfoHits++
                    Write-Output ("INFO: Client import in file with @SideOnly(CLIENT) or client @EventBusSubscriber guard {0}:L{1} (verify used only inside guarded client class/methods)." -f $rel, ($i + 1))
                } else {
                    $clientWarnHits++; $warnings++
                    Write-Output ("WARN: Client-only import in common file {0}:L{1}: {2}" -f $rel, ($i + 1), $lines[$i].Trim())
                }
            }
        }
    }
}
Write-Output ("Java scan complete ({0} legacy loader warn(s), {1} client-import warn(s), {2} method-@SideOnly info)." -f $legacyHits, $clientWarnHits, $clientInfoHits)

Write-Output "=== 6. Built Production Jar Check ==="
$libsDir = Join-Path $root 'build\libs'
$prodJars = @()
if (Test-Path -LiteralPath $libsDir) {
    $prodJars = @(Get-ChildItem -LiteralPath $libsDir -Filter '*.jar' -File |
        Where-Object { $_.Name -notmatch '-(dev|sources|javadoc|api|deobf|shadow-all)\.jar$' })
}
if ($prodJars.Count -eq 0) {
    Write-Output "INFO: No built production jar found in build\libs\ (run .\gradlew build first)."
} else {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    foreach ($pj in $prodJars) {
        $rel = Get-RelPath $pj.FullName
        $zip = $null
        try {
            $zip = [System.IO.Compression.ZipFile]::OpenRead($pj.FullName)
            # Case-sensitive Ordinal matching Java JAR lookup semantics
            $entryNames = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
            $classCount = 0
            foreach ($e in $zip.Entries) {
                [void]$entryNames.Add($e.FullName)
                if ($e.FullName.EndsWith('.class', [System.StringComparison]::Ordinal)) { $classCount++ }
            }
            if ($classCount -eq 0) {
                $warnings++
                Write-Output ("WARN: {0} contains 0 compiled .class files." -f $rel)
            }

            $manifestEntry = $zip.GetEntry('META-INF/MANIFEST.MF')
            $manifestText = ''
            if ($manifestEntry) {
                $sr = New-Object System.IO.StreamReader($manifestEntry.Open(), $utf8)
                try { $manifestText = $sr.ReadToEnd() } finally { $sr.Close() }
                $manifestText = [regex]::Replace($manifestText, "`r?`n ", "")
            } else {
                $warnings++
                Write-Output ("WARN: {0} missing META-INF/MANIFEST.MF" -f $rel)
            }

            if ($hasMcmodInSrc -and -not $entryNames.Contains('mcmod.info')) {
                $errors++
                Write-Output ("ERROR: {0} missing mcmod.info." -f $rel)
            }

            $mcMatch = [regex]::Match($manifestText, '(?m)^MixinConfigs:\s*(.+)$')
            $connMatch = [regex]::Match($manifestText, '(?m)^MixinConnector:\s*(\S+)')
            $hasConnector = $connMatch.Success
            if ($hasConnector) {
                $connClass = $connMatch.Groups[1].Value.Trim().Replace('.', '/') + '.class'
                if (-not $entryNames.Contains($connClass)) {
                    $errors++
                    Write-Output ("ERROR: {0} MixinConnector class '{1}' not found in jar." -f $rel, $connClass)
                }
            }
            if ($mcMatch.Success) {
                # MixinPlatformAgentDefault.prepare() splits on "," ONLY (not spaces)
                $rawListed = @($mcMatch.Groups[1].Value.TrimEnd("`r") -split ',')
                $listed = New-Object System.Collections.Generic.List[string]
                foreach ($lc in $rawListed) {
                    if ($lc -eq '') { continue }
                    if ($lc -match '\s') {
                        $errors++
                        Write-Output ("ERROR: {0} MixinConfigs entry '{1}' contains whitespace (Mixin splits on ',' only)." -f $rel, $lc)
                    } elseif (-not $entryNames.Contains($lc)) {
                        $errors++
                        Write-Output ("ERROR: {0} MixinConfigs lists '{1}' which is missing from jar (case-sensitive)." -f $rel, $lc)
                    } else {
                        [void]$listed.Add($lc)
                    }
                }
                if (-not $hasConnector) {
                    foreach ($mfRel in ($declaredMixinRel | Sort-Object -Unique)) {
                        if ($mfRel -notin $listed) {
                            $warnings++
                            Write-Output ("WARN: {0} MANIFEST.MF MixinConfigs does not list '{1}'." -f $rel, $mfRel)
                        }
                    }
                }
            }

            if ($mixinJsons.Count -gt 0) {
                if (-not $mcMatch.Success -and -not $hasConnector) {
                    if ($legacyHits -gt 0) {
                        $warnings++
                        Write-Output ("WARN: {0} MANIFEST.MF lacks MixinConfigs/MixinConnector (uses deprecated legacy loader)." -f $rel)
                    } else {
                        $errors++
                        Write-Output ("ERROR: {0} has Mixin JSONs in src/ but MANIFEST.MF lacks MixinConfigs or MixinConnector." -f $rel)
                    }
                }
                foreach ($mfRel in ($declaredMixinRel | Sort-Object -Unique)) {
                    if (-not $entryNames.Contains($mfRel)) {
                        $errors++
                        Write-Output ("ERROR: {0} missing Mixin JSON '{1}' (case-sensitive)." -f $rel, $mfRel)
                    }
                }
                foreach ($rm in ($declaredRefmaps | Sort-Object -Unique)) {
                    $rmEntry = $zip.GetEntry($rm)
                    if ($null -eq $rmEntry) {
                        $errors++
                        Write-Output ("ERROR: {0} missing generated refmap '{1}' (case-sensitive)." -f $rel, $rm)
                    } else {
                        $sr = New-Object System.IO.StreamReader($rmEntry.Open(), $utf8)
                        try { $rmText = $sr.ReadToEnd() } finally { $sr.Close() }
                        try {
                            $rmObj = $rmText | ConvertFrom-Json
                            if ($null -eq $rmObj.mappings) {
                                $warnings++
                                Write-Output ("WARN: {0} refmap '{1}' has no 'mappings' object." -f $rel, $rm)
                            } elseif ($rmText -notmatch 'func_|field_') {
                                Write-Output ("INFO: {0} refmap '{1}' contains no SRG func_/field_ entries (ok if only targeting non-SRG mod methods)." -f $rel, $rm)
                            }
                        } catch {
                            $errors++
                            Write-Output ("ERROR: {0} refmap '{1}' is invalid JSON." -f $rel, $rm)
                        }
                    }
                }
            }
            Write-Output ("Checked built jar: {0} ({1} entries, {2} .class files)." -f $rel, $entryNames.Count, $classCount)
        } catch {
            $errors++
            Write-Output ("ERROR: Could not inspect jar {0}: {1}" -f $rel, $_.Exception.Message)
        } finally {
            if ($zip) { $zip.Dispose() }
        }
    }
}

Write-Output ("=== Summary: {0} error(s), {1} warning(s) ===" -f $errors, $warnings)
if ($errors -gt 0 -or ($Strict -and $warnings -gt 0)) { exit 1 }
exit 0
