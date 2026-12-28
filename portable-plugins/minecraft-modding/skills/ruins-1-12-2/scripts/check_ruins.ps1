param(
    [string]$InstanceRoot = ".",
    [switch]$Strict
)

$ErrorActionPreference = 'Stop'
$mcCand = Join-Path $InstanceRoot '.minecraft'
$mc = if (Test-Path -LiteralPath (Join-Path $mcCand 'config\ruins_config')) {
    (Resolve-Path -LiteralPath $mcCand).ProviderPath
} elseif (Test-Path -LiteralPath (Join-Path $InstanceRoot 'config\ruins_config')) {
    (Resolve-Path -LiteralPath $InstanceRoot).ProviderPath
} else {
    throw "Could not find config\ruins_config under '$InstanceRoot'"
}

if (-not ('RuinsTmlScannerV2' -as [type])) {
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

public static class RuinsTmlScannerV2 {
    private static readonly Regex RxBanned = new Regex(
        @"ChestGenHook|minecraft:preserveBlock|minecraft:MobSpawner:|minecraft:IInventory;|halfslab_rebar_concrete|minecraft:cobblestone_stairs|minecraft:oak_door",
        RegexOptions.Compiled);
    private static readonly Regex RxDims = new Regex(@"^dimensions=(\d+),(\d+),(\d+)$", RegexOptions.Compiled);
    // Matches RuinTemplate.java:615-616
    private static readonly Regex RxRuleRaw = new Regex(@"^(?:[0-9]+\*)?(?:rule[^=^]*)?[=^]", RegexOptions.Compiled);
    private static readonly Regex RxRule = new Regex(@"^(?:([1-9]\d{0,4})\*)?(rule[^=^]*)?([=^])", RegexOptions.Compiled);
    private static readonly Regex RxRuleNum = new Regex(@"^rule(\d+)$", RegexOptions.Compiled);
    private static readonly string[] SplitSeps = new[] { "\r\n", "\n", "\r" };

    private static bool TryParseStrictInt(string s, int start, int len, out int val, out bool overflow) {
        val = 0;
        overflow = false;
        if (len <= 0) return false;
        long acc = 0;
        for (int i = 0; i < len; i++) {
            char c = s[start + i];
            if (c < '0' || c > '9') return false;
            acc = acc * 10 + (c - '0');
            if (acc > int.MaxValue) { overflow = true; return false; }
        }
        val = (int)acc;
        return true;
    }

    public static List<string> ScanFile(string fullPath, string relPath) {
        var issues = new List<string>();
        byte[] bytes = File.ReadAllBytes(fullPath);
        int offset = 0;
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF) {
            issues.Add("BOM: " + relPath);
            offset = 3;
        }
        string text = Encoding.UTF8.GetString(bytes, offset, bytes.Length - offset);
        string[] lines = text.Split(SplitSeps, StringSplitOptions.None);

        var ruleNums = new List<int>();
        bool hasAdvancedRule = false;
        int rulesetCount = 0;
        int lastGroupRepeat = 1;
        bool sawAnyRule = false;
        bool sawAnyLayer = false;
        int dimH = -1, dimR = -1, dimC = -1;
        bool hasDims = false;
        bool inLayer = false;
        int layerCount = 0;
        int rowCount = 0;
        int maxCellVal = -1;
        bool cellSpaceWarned = false;
        int cellBadCount = 0;

        for (int idx = 0; idx < lines.Length; idx++) {
            string rawLine = lines[idx];
            string trimmed = rawLine.Trim();

            if (inLayer) {
                if (rawLine.Length == 0) {
                    issues.Add("BLANK LINE IN LAYER (" + relPath + ":L" + (idx + 1) + "): RuinTemplate.java:659 throws StringIndexOutOfBoundsException");
                    continue;
                }
                if (rawLine[0] == '#') continue;
                if (trimmed == "endlayer") {
                    if (rawLine != "endlayer") {
                        issues.Add("WHITESPACE ON ENDLAYER (" + relPath + ":L" + (idx + 1) + "): RuinTemplate does not trim");
                    }
                    if (hasDims && rowCount != dimR) {
                        issues.Add("ROW MISMATCH (" + relPath + " layer " + layerCount + "): expected " + dimR + ", got " + rowCount);
                    }
                    inLayer = false;
                    continue;
                }
                if (trimmed == "layer") {
                    issues.Add("NESTED LAYER (" + relPath + ":L" + (idx + 1) + "): previous layer not closed");
                    layerCount++;
                    rowCount = 0;
                    continue;
                }
                rowCount++;
                int cols = 0;
                int segStart = 0;
                int lineLen = rawLine.Length;
                while (true) {
                    int comma = rawLine.IndexOf(',', segStart);
                    int segLen = (comma >= 0) ? (comma - segStart) : (lineLen - segStart);
                    cols++;
                    int v;
                    bool ovf;
                    if (!TryParseStrictInt(rawLine, segStart, segLen, out v, out ovf)) {
                        string cell = rawLine.Substring(segStart, segLen);
                        if (ovf) {
                            if (cellBadCount < 3) {
                                issues.Add("INT OVERFLOW CELL (" + relPath + ":L" + (idx + 1) + "): '" + cell + "'");
                                cellBadCount++;
                            }
                        } else {
                            string ct = cell.Trim();
                            int tv;
                            bool tovf;
                            if (TryParseStrictInt(ct, 0, ct.Length, out tv, out tovf)) {
                                if (!cellSpaceWarned) {
                                    issues.Add("CELL WHITESPACE (" + relPath + ":L" + (idx + 1) + "): '" + cell + "' (RuinTemplateLayer calls Integer.parseInt without trim)");
                                    cellSpaceWarned = true;
                                }
                                if (tv > maxCellVal) maxCellVal = tv;
                            } else if (cellBadCount < 3) {
                                issues.Add("INVALID CELL (" + relPath + ":L" + (idx + 1) + "): '" + cell + "'");
                                cellBadCount++;
                            }
                        }
                    } else if (v > maxCellVal) {
                        maxCellVal = v;
                    }
                    if (comma < 0) break;
                    segStart = comma + 1;
                }
                if (hasDims && cols != dimC) {
                    issues.Add("COL MISMATCH (" + relPath + " layer " + layerCount + " row " + rowCount + "): expected " + dimC + ", got " + cols);
                }
                continue;
            }

            if (trimmed.Length == 0 || rawLine[0] == '#') continue;
            if (trimmed[0] == '#' && rawLine[0] != '#') {
                issues.Add("INDENTED COMMENT (" + relPath + ":L" + (idx + 1) + "): RuinTemplate does not trim");
                continue;
            }
            if (trimmed == "layer") {
                if (rawLine != "layer") {
                    issues.Add("WHITESPACE ON LAYER (" + relPath + ":L" + (idx + 1) + "): RuinTemplate does not trim");
                }
                inLayer = true;
                sawAnyLayer = true;
                layerCount++;
                rowCount = 0;
                continue;
            }
            foreach (Match bm in RxBanned.Matches(rawLine)) {
                issues.Add("BANNED TOKEN (" + relPath + ":L" + (idx + 1) + "): " + bm.Value);
            }
            if (trimmed.StartsWith("dimensions=", StringComparison.Ordinal)) {
                if (rawLine != trimmed) {
                    issues.Add("WHITESPACE ON DIMENSIONS (" + relPath + ":L" + (idx + 1) + "): RuinTemplate does not trim");
                }
                Match dm = RxDims.Match(trimmed);
                if (dm.Success &&
                    int.TryParse(dm.Groups[1].Value, out dimH) &&
                    int.TryParse(dm.Groups[2].Value, out dimR) &&
                    int.TryParse(dm.Groups[3].Value, out dimC)) {
                    hasDims = true;
                } else {
                    issues.Add("MALFORMED DIMENSIONS (" + relPath + ":L" + (idx + 1) + "): " + trimmed);
                }
                continue;
            }
            if (RxRuleRaw.IsMatch(rawLine)) {
                if (sawAnyLayer) {
                    issues.Add("RULE AFTER LAYER (" + relPath + ":L" + (idx + 1) + "): RuinTemplate.java:669 forbids rules after layer");
                }
                Match rm = RxRule.Match(rawLine);
                if (!rm.Success) {
                    issues.Add("MALFORMED RULE (" + relPath + ":L" + (idx + 1) + "): " + rawLine);
                    continue;
                }
                bool hasRepeat = rm.Groups[1].Success;
                int repeat = hasRepeat ? int.Parse(rm.Groups[1].Value) : 1;
                bool hasName = rm.Groups[2].Success;
                string op = rm.Groups[3].Value;

                if (op == "^" && !sawAnyRule) {
                    issues.Add("LEADING VARIANT RULE (" + relPath + ":L" + (idx + 1) + "): '^' before any '=' rule");
                }
                if (op == "^" && hasRepeat) {
                    issues.Add("REPEAT ON VARIANT RULE (" + relPath + ":L" + (idx + 1) + "): repeat count not allowed on '^'");
                }
                if (op == "=" && !hasName && hasRepeat) {
                    issues.Add("REPEAT ON NAMELESS RULE (" + relPath + ":L" + (idx + 1) + "): repeat count not allowed on nameless '='");
                }
                if (op == "=" && !hasName && sawAnyRule) {
                    issues.Add("LATE NAMELESS RULE (" + relPath + ":L" + (idx + 1) + "): nameless '=' only valid as first rule");
                }

                if (!sawAnyRule) {
                    sawAnyRule = true;
                    if (hasName) rulesetCount++; // auto default rule #0 (0,100,?air)
                }
                if (op == "=") {
                    lastGroupRepeat = repeat;
                    rulesetCount += repeat;
                } else if (op == "^" && hasName) {
                    // Named variant-group rule adds a new VariantRule (RuinTemplate.java:696-705)
                    rulesetCount += lastGroupRepeat;
                }

                if (repeat > 1 || !hasName || op == "^") {
                    hasAdvancedRule = true;
                } else {
                    Match nm = RxRuleNum.Match(rm.Groups[2].Value);
                    int rn;
                    if (nm.Success && int.TryParse(nm.Groups[1].Value, out rn)) {
                        ruleNums.Add(rn);
                    } else if (nm.Success) {
                        issues.Add("RULE INDEX OVERFLOW (" + relPath + ":L" + (idx + 1) + "): " + rm.Groups[2].Value);
                    } else {
                        hasAdvancedRule = true;
                    }
                }
            }
        }

        if (inLayer) issues.Add("UNCLOSED LAYER (" + relPath + "): missing endlayer before EOF");
        if (layerCount > 0 && !hasDims) issues.Add("MISSING DIMENSIONS (" + relPath + "): has " + layerCount + " layer(s) but no valid dimensions= header");
        if (hasDims && layerCount != dimH) issues.Add("HEIGHT MISMATCH (" + relPath + "): expected " + dimH + " layers, got " + layerCount);
        if (!hasAdvancedRule && ruleNums.Count > 0) {
            bool seqOk = true;
            for (int i = 0; i < ruleNums.Count; i++) {
                if (ruleNums[i] != i + 1) { seqOk = false; break; }
            }
            if (!seqOk) {
                issues.Add("RULE INDEX ERROR (" + relPath + "): expected 1.." + ruleNums.Count + ", got " + string.Join(",", ruleNums));
            }
        }
        if (rulesetCount > 0 && maxCellVal >= rulesetCount) {
            issues.Add("RULE OUT OF BOUNDS (" + relPath + "): max layer cell index " + maxCellVal + " >= ruleset size " + rulesetCount + " (valid 0.." + (rulesetCount - 1) + ")");
        }
        return issues;
    }
}
'@
}

$ruinsDir = Join-Path $mc 'config\ruins_config'
$tmlFiles = @(Get-ChildItem -LiteralPath $ruinsDir -Filter '*.tml' -Recurse -File | Where-Object {
    $_.FullName -notmatch '\\config\\ruins_config\\(optional|obsolete)\\'
})
$issues = 0
$warnings = 0
$newestTml = [datetime]::MinValue
$utf8 = [System.Text.Encoding]::UTF8

foreach ($f in $tmlFiles) {
    if ($f.LastWriteTime -gt $newestTml) { $newestTml = $f.LastWriteTime }
    $rel = $f.FullName.Substring($ruinsDir.Length).TrimStart('\', '/')
    $fileIssues = [RuinsTmlScannerV2]::ScanFile($f.FullName, $rel)
    foreach ($msg in $fileIssues) {
        Write-Output $msg
        $issues++
    }
}

$ruinsTxt = Join-Path $mc 'config\ruins.txt'
$allowedDims = @('-1', '0', '1') # FileHandler.java:33 default
$newestConfig = $newestTml
if (Test-Path -LiteralPath $ruinsTxt) {
    $rtItem = Get-Item -LiteralPath $ruinsTxt
    if ($rtItem.LastWriteTime -gt $newestConfig) { $newestConfig = $rtItem.LastWriteTime }
    $rtRaw = [System.IO.File]::ReadAllText($ruinsTxt, $utf8)
    $dimMatches = @([regex]::Matches($rtRaw, '(?m)^allowedDimensions=(.*)$'))
    if ($dimMatches.Count -gt 0) {
        $lastVal = ($dimMatches | Select-Object -Last 1).Groups[1].Value.TrimEnd("`r")
        if ($lastVal.Trim() -eq '') {
            Write-Output "ERROR: ruins.txt allowedDimensions= is empty (crashes FileHandler)."
            $issues++
        } else {
            $rawTokens = $lastVal -split ','
            $parsedDims = New-Object System.Collections.Generic.List[string]
            foreach ($tok in $rawTokens) {
                if ($tok -ne $tok.Trim()) {
                    Write-Output "ERROR: ruins.txt allowedDimensions contains whitespace around '$tok' (FileHandler does not trim)."
                    $issues++
                }
                $tt = $tok.Trim()
                if ($tt -eq '') {
                    Write-Output "ERROR: ruins.txt allowedDimensions contains empty entry (e.g. ',,' or trailing comma)."
                    $issues++
                } elseif ($tt -notmatch '^-?\d+$') {
                    Write-Output "ERROR: ruins.txt allowedDimensions entry '$tt' is not a valid integer."
                    $issues++
                } else {
                    [void]$parsedDims.Add($tt)
                }
            }
            $allowedDims = $parsedDims.ToArray()
        }
    }
    $specialDirs = @('generic', 'templateparser', 'optional', 'obsolete')
    $biomeDirs = @(Get-ChildItem -LiteralPath $ruinsDir -Directory | Where-Object {
        $_.Name -notin $specialDirs -and @(Get-ChildItem -LiteralPath $_.FullName -Filter '*.tml' -File -ErrorAction SilentlyContinue).Count -gt 0
    })
    foreach ($bd in $biomeDirs) {
        $pat = "(?m)^specific_$([regex]::Escape($bd.Name))=[ \t]*[^\r\n\s][^\r\n]*\r?$"
        if ($rtRaw -cnotmatch $pat) {
            Write-Output "MISSING BIOME ENTRY: ruins.txt lacks case-sensitive specific_$($bd.Name)=<value>"
            $issues++
        }
    }
} else {
    Write-Output "WARN: config\ruins.txt not found."
    $warnings++
}

$freshLogHits = 0
$staleLogHits = 0
$skippedDimLogs = 0
$staleLogs = 0
$seenAllowedDims = New-Object 'System.Collections.Generic.HashSet[string]'
$logsDir = Join-Path $mc 'logs'
$logFiles = if (Test-Path -LiteralPath $logsDir) {
    @(Get-ChildItem -LiteralPath $logsDir -Filter 'ruins_log_dim_*.txt' -File -ErrorAction SilentlyContinue)
} else { @() }
foreach ($lf in $logFiles) {
    $dimId = if ($lf.BaseName -match 'ruins_log_dim_(-?\d+)') { $Matches[1] } else { '' }
    if ($dimId -and ($dimId -notin $allowedDims)) {
        $skippedDimLogs++
        continue
    }
    if ($dimId) { [void]$seenAllowedDims.Add($dimId) }
    $isThisLogStale = ($newestConfig -gt [datetime]::MinValue -and $lf.LastWriteTime -lt $newestConfig)
    if ($isThisLogStale) { $staleLogs++ }
    $hits = @(Select-String -LiteralPath $lf.FullName -Pattern 'problem loading|error when loading|Exception' -Encoding UTF8)
    if ($isThisLogStale) { $staleLogHits += $hits.Count } else { $freshLogHits += $hits.Count }
    $tag = if ($isThisLogStale) { '[STALE] ' } else { '' }
    foreach ($h in $hits) {
        Write-Output "${tag}$($h.Filename):$($h.LineNumber): $($h.Line.Trim())"
    }
}
if ($staleLogs -gt 0) {
    Write-Output ("WARN: [STALE LOG] {0} active ruins_log_dim_*.txt file(s) are older than newest ruins.txt/.tml ({1:yyyy-MM-dd HH:mm:ss})." -f $staleLogs, $newestConfig)
    $warnings++
}
$missingDimLogs = @($allowedDims | Where-Object { -not $seenAllowedDims.Contains($_) })
if ($missingDimLogs.Count -gt 0) {
    Write-Output ("INFO: {0} of {1} allowedDimensions have no ruins_log_dim_*.txt yet (unvisited dims): {2}" -f $missingDimLogs.Count, $allowedDims.Count, ($missingDimLogs -join ', '))
}

Write-Output "Checked $($tmlFiles.Count) .tml files ($issues template/config issues, $freshLogHits fresh dim log errors, $staleLogHits stale dim log errors, $skippedDimLogs excluded dim logs skipped, $warnings warnings)."
if ($issues -gt 0 -or $freshLogHits -gt 0 -or ($Strict -and ($staleLogHits -gt 0 -or $warnings -gt 0))) { exit 1 }
exit 0
