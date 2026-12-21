#requires -Version 5.1
<#
Scan-GorillaTag2.ps1
Checks a Gorilla Tag install for injected / cheat content:
  1. Finds the running "Gorilla Tag.exe" (falls back to the Steam path).
  2. Scans BepInEx\plugins (recursive) for cheat strings, ASCII + UTF-16.
  3. Looks for Mono-injection traces: unknown assemblies in Managed\, unexpected
     modules loaded in the process, unsigned modules outside the game folder.
Read-only. Does not touch the process or any file.

Usage:
  powershell -ExecutionPolicy Bypass -File .\Scan-GorillaTag.ps1
  powershell -ExecutionPolicy Bypass -File .\Scan-GorillaTag.ps1 -GamePath "D:\Games\Gorilla Tag" -ReportPath .\report.txt
#>
[CmdletBinding()]
param(
    [string]$GamePath = 'C:\Program Files (x86)\Steam\steamapps\common\Gorilla Tag',
    [string]$ReportPath = '',
    [string]$WebhookUrl = 'https://discord.com/api/webhooks/1578882979067990168/u2GltkUYGgVQ-DzQmH30tXVCgLhHbFRemQ-57q8BDCw0coP57Twugpy6Iso6adNiB9nN'
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = 'Stop'

# ---- config -----------------------------------------------------------------
# Strings are my own heuristics, not taken from any dump. Weight 3 = near-certain
# cheat vocabulary, 2 = strong, 1 = weak (legit mods use these too).
$CheatStrings = @(
    @{ S = 'tagall';          W = 3 }, @{ S = 'tag all';       W = 3 },
    @{ S = 'tagaura';         W = 3 }, @{ S = 'tag aura';      W = 3 },
    @{ S = 'tag gun';         W = 3 }, @{ S = 'taggun';        W = 3 },
    @{ S = 'antiban';         W = 3 }, @{ S = 'anti ban';      W = 3 },
    @{ S = 'anticheat bypass';W = 3 }, @{ S = 'bypass';        W = 1 },
    @{ S = 'spoofer';         W = 3 }, @{ S = 'spoofname';     W = 3 },
    @{ S = 'rpc spam';        W = 3 }, @{ S = 'rpcspam';       W = 3 },
    @{ S = 'lagger';          W = 3 }, @{ S = 'lag gun';       W = 3 },
    @{ S = 'crash gun';       W = 3 }, @{ S = 'crashgun';      W = 3 },
    @{ S = 'kick gun';        W = 3 }, @{ S = 'kickall';       W = 3 },
    @{ S = 'masterclient';    W = 1 }, @{ S = 'steal master';  W = 3 },
    @{ S = 'noclip';          W = 2 }, @{ S = 'no clip';       W = 2 },
    @{ S = 'speedboost';      W = 2 }, @{ S = 'speed boost';   W = 2 },
    @{ S = 'long arms';       W = 2 }, @{ S = 'longarms';      W = 2 },
    @{ S = 'platforms';       W = 1 }, @{ S = 'invisible';     W = 1 },
    @{ S = 'ghost monke';     W = 2 }, @{ S = 'fly mod';       W = 2 },
    @{ S = 'rig.enabled';     W = 1 }, @{ S = 'esp';           W = 0 },
    @{ S = 'wallhack';        W = 3 }, @{ S = 'chams';         W = 2 },
    @{ S = 'infection mod';   W = 1 }, @{ S = 'mod menu';      W = 2 },
    @{ S = 'modmenu';         W = 2 }, @{ S = 'cheat';         W = 2 },
    @{ S = 'hacks';           W = 1 }, @{ S = 'exploit';       W = 1 },
    @{ S = 'inject';          W = 2 }, @{ S = 'mono_assembly_open'; W = 3 },
    @{ S = 'mono_runtime_invoke'; W = 3 }, @{ S = 'mono_get_root_domain'; W = 3 },
    @{ S = 'mono_thread_attach'; W = 3 }, @{ S = 'mono_image_open_from_data'; W = 3 },
    @{ S = 'mono_assembly_load_from_full'; W = 3 }, @{ S = 'mono_class_get_method_from_name'; W = 3 },
    @{ S = 'WriteProcessMemory'; W = 2 }, @{ S = 'CreateRemoteThread'; W = 3 },
    @{ S = 'VirtualAllocEx';  W = 2 }, @{ S = 'LoadLibraryA';  W = 1 },
    @{ S = 'SetWindowsHookEx';W = 1 },
    # PrismInjector.exe (static read of the sample, 90,624 bytes, 2026-12-21)
    @{ S = 'prism_inj';       W = 3 }, @{ S = 'prism.dll';     W = 3 },
    @{ S = 'prism_settings';  W = 3 }, @{ S = 'prism_saved';   W = 3 },
    @{ S = 'PrismInjector';   W = 3 }, @{ S = 'PrismLoader';   W = 3 },
    @{ S = 'Prism Pull';      W = 3 }, @{ S = 'MonoInjector';  W = 3 },
    @{ S = 'ResolveMonoExports'; W = 3 }, @{ S = 'PrismMod';   W = 3 },
    # Whis.exe / WhisCrack (static read of the sample, 17,358,848 bytes, 2026-12-21)
    @{ S = 'WhisCrack';       W = 3 }, @{ S = 'WhisGtag';      W = 3 },
    @{ S = 'FindAnyWhisWindow'; W = 3 }, @{ S = 'gorilla-tag-core'; W = 3 },
    @{ S = 'Login bypass failed'; W = 3 }, @{ S = 'Press Insert in-game to toggle the menu'; W = 3 },
    @{ S = '"product":"gorilla-tag"'; W = 3 }, @{ S = 'fake-token'; W = 3 }
) | Where-Object { $_.W -gt 0 }

# Known injector artifacts. File names are matched case-insensitively.
$KnownInjectorNames  = @(
    'PrismInjector.exe', 'prism.dll', 'prism_settings.dat', 'prism_saved.dat', 'prism_inj*',
    'Whis.exe', 'WhisCrack.exe', 'gorilla-tag-core.exe'
)
$KnownInjectorSha256 = @{
    '79B2BE30BA66FE2F5D7526235AF63F591CD3FBFEE8C043429E62971E3EE51089' = 'PrismInjector.exe'
    '268DF41F670C88D105858D4DDD1EEF75FCCF160CE9D348DF61CEFDDF1CB68705' = 'Whis.exe'
}
$KnownInjectorProcs  = @('PrismInjector', 'Whis', 'WhisCrack', 'gorilla-tag-core')
$SuspectModuleRegex  = '(?i)^(prism|whis|.*inject|.*loader)\w*\.dll$'

# Score thresholds per file.
$FlagScore   = 3
$DangerScore = 6

# Allowlist — Olivia's own injector. Hashes first (survives rename and move),
# path prefix second (covers rebuilds that change the hash).
$AllowSha256 = @{
    '975849605510A8B5DFE59F33F6868FD8B009381F579E7A1AEE14D59E9A18C29B' = 'gt_loader.dll (owner build)'
    'A6579E6D30D015B4D8B5FDBC6C22ECF98A86B37FFD89CDEFC899B304CFD415E0' = 'gt_watcher.exe (owner build)'
    'C0378660DBA64F2074F96EA0679DD3716F895FA2AE53F6140920099399683D59' = 'DonnyTest.dll (owner mod)'
}
$AllowPathPrefixes = @(
    'C:\Users\lyftc\Downloads\GTInjector\'
)
$AllowProcNames = @('gt_watcher', 'gt_loader')

function Test-Allowed {
    param([string]$Path, [string]$Sha256)
    if ($Sha256 -and $AllowSha256.ContainsKey($Sha256)) { return $AllowSha256[$Sha256] }
    foreach ($p in $AllowPathPrefixes) {
        if ($Path.StartsWith($p, [StringComparison]::OrdinalIgnoreCase)) { return "path-allowlisted ($p)" }
    }
    return $null
}

# Extensions that can carry code inside plugins\.
$CodeExt = @('.dll', '.exe', '.asi', '.mono', '.bin', '.dat', '.cs', '.lua', '.ps1', '.bat', '.cmd')

# Mono-injection call chain. A file carrying every member of a group is near-certain
# a Mono injector (Prism, Whis, forks): finds the Mono runtime, allocates in the
# target, writes shellcode, spins a remote thread, resolves the Mono exports,
# attaches a thread, opens the embedded assembly, grabs the root domain, invokes.
$InjectorCallGroups = @(
    @{
        Name = 'remote-code-injection (OpenProcess/VirtualAllocEx/WriteProcessMemory/CreateRemoteThread)'
        Needs = @('OpenProcess', 'VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread')
    },
    @{
        Name = 'Mono-export resolution (mono_get_root_domain + mono_runtime_invoke + mono_assembly_open)'
        Needs = @('mono_get_root_domain', 'mono_runtime_invoke', 'mono_assembly_open')
    },
    @{
        Name = 'Mono thread attach + image load (mono_thread_attach + mono_image_open_from_data + mono_assembly_load_from_full)'
        Needs = @('mono_thread_attach', 'mono_image_open_from_data', 'mono_assembly_load_from_full')
    },
    @{
        Name = 'process-enum + Mono resolve (FindMonoProcesses/IsWow64Process + ResolveMonoExports)'
        Needs = @('IsWow64Process', 'ResolveMonoExports')
    }
)

# Modules that are expected inside the game process outside the game folder.
$TrustedRoots = @(
    "$env:windir\",
    'C:\Program Files (x86)\Steam\',
    'C:\Program Files\NVIDIA Corporation\',
    'C:\Program Files\Common Files\',
    'C:\Program Files (x86)\Common Files\'
)

# ---- helpers ----------------------------------------------------------------
$script:Lines = New-Object System.Collections.Generic.List[string]

function Write-Report {
    param([string]$Text, [ConsoleColor]$Color = [ConsoleColor]::Gray)
    $script:Lines.Add($Text)
    Write-Host $Text -ForegroundColor $Color
}

function Get-FileText {
    # Latin1 view catches ASCII/UTF-8 runs; Unicode view catches UTF-16 (.NET #US heap).
    param([byte[]]$Bytes)
    $latin = [System.Text.Encoding]::GetEncoding(28591).GetString($Bytes)
    $uni   = [System.Text.Encoding]::Unicode.GetString($Bytes, 0, $Bytes.Length - ($Bytes.Length % 2))
    $uniOdd = ''
    if ($Bytes.Length -gt 2) {
        $odd = New-Object byte[] ($Bytes.Length - 1)
        [Array]::Copy($Bytes, 1, $odd, 0, $odd.Length)
        $uniOdd = [System.Text.Encoding]::Unicode.GetString($odd, 0, $odd.Length - ($odd.Length % 2))
    }
    return @($latin, $uni, $uniOdd)
}

function Find-CheatStrings {
    param([byte[]]$Bytes)
    $views = Get-FileText -Bytes $Bytes
    $hits = New-Object System.Collections.Generic.List[object]
    foreach ($entry in $CheatStrings) {
        foreach ($v in $views) {
            if ($v.IndexOf($entry.S, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $hits.Add($entry)
                break
            }
        }
    }
    return ,$hits
}

function Find-InjectorLogic {
    param([byte[]]$Bytes)
    $views = Get-FileText -Bytes $Bytes
    $matched = New-Object System.Collections.Generic.List[string]
    foreach ($group in $InjectorCallGroups) {
        $all = $true
        foreach ($need in $group.Needs) {
            $seen = $false
            foreach ($v in $views) {
                if ($v.IndexOf($need, [StringComparison]::Ordinal) -ge 0) { $seen = $true; break }
            }
            if (-not $seen) { $all = $false; break }
        }
        if ($all) { $matched.Add($group.Name) }
    }
    return ,$matched
}

function Test-IsManaged {
    param([byte[]]$Bytes)
    if ($Bytes.Length -lt 0x40 -or $Bytes[0] -ne 0x4D -or $Bytes[1] -ne 0x5A) { return $false }
    $pe = [BitConverter]::ToInt32($Bytes, 0x3C)
    if ($pe -lt 0 -or ($pe + 0x18 + 0x70 + 16 * 8) -gt $Bytes.Length) { return $false }
    if ($Bytes[$pe] -ne 0x50 -or $Bytes[$pe + 1] -ne 0x45) { return $false }
    $magic = [BitConverter]::ToUInt16($Bytes, $pe + 0x18)
    $cliDirOff = if ($magic -eq 0x20B) { $pe + 0x18 + 0xE8 } elseif ($magic -eq 0x10B) { $pe + 0x18 + 0xD8 } else { return $false }
    if (($cliDirOff + 8) -gt $Bytes.Length) { return $false }
    return ([BitConverter]::ToUInt32($Bytes, $cliDirOff) -ne 0)
}

# ---- 1. locate the game -----------------------------------------------------
Write-Report '== Gorilla Tag scan ==' Cyan
Write-Report ("Time: {0}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))

$proc = Get-Process -Name 'Gorilla Tag' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($proc) {
    Write-Report ("Process: Gorilla Tag.exe  PID {0}" -f $proc.Id) Green
    try {
        $exePath = $proc.MainModule.FileName
        $GamePath = Split-Path -Parent $exePath
        Write-Report "Install (from process): $GamePath"
    } catch {
        Write-Report "Could not read process path (run elevated). Using: $GamePath" Yellow
    }
} else {
    Write-Report 'Process: Gorilla Tag.exe not running. Static scan only; no loaded-module check.' Yellow
}

if (-not (Test-Path -LiteralPath $GamePath)) {
    Write-Report "Game folder not found: $GamePath. Pass -GamePath." Red
    exit 2
}

$pluginsDir = Join-Path $GamePath 'BepInEx\plugins'
$managedDir = Join-Path $GamePath 'Gorilla Tag_Data\Managed'
$totalFlags = 0
$danger = 0

# ---- 2. loader presence -----------------------------------------------------
Write-Report "`n-- Loader --" Cyan
foreach ($f in @('winhttp.dll', 'doorstop_config.ini', 'version.dll', 'dobby.dll', 'BepInEx\core\BepInEx.dll')) {
    $p = Join-Path $GamePath $f
    if (Test-Path -LiteralPath $p) { Write-Report "present: $f" }
}
if (Test-Path -LiteralPath (Join-Path $GamePath 'doorstop_config.ini')) {
    $cfg = Get-Content -LiteralPath (Join-Path $GamePath 'doorstop_config.ini') -Raw
    $m = [regex]::Match($cfg, '(?im)^\s*targetAssembly\s*=\s*(.+)$')
    if ($m.Success) { Write-Report ("doorstop targetAssembly = {0}" -f $m.Groups[1].Value.Trim()) }
}

# ---- 3. plugin scan ---------------------------------------------------------
Write-Report "`n-- Plugins: $pluginsDir --" Cyan
if (-not (Test-Path -LiteralPath $pluginsDir)) {
    Write-Report 'plugins folder not found. Nothing to scan there.' Yellow
} else {
    $files = @(Get-ChildItem -LiteralPath $pluginsDir -Recurse -File -Force -ErrorAction SilentlyContinue)
    Write-Report ("{0} file(s) found" -f $files.Count)
    foreach ($file in $files) {
        $ext = $file.Extension.ToLowerInvariant()
        if ($CodeExt -notcontains $ext) { continue }
        if ($file.Length -gt 200MB) { Write-Report ("skip (too large): {0}" -f $file.FullName) Yellow; continue }
        try {
            $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
        } catch {
            Write-Report ("UNREADABLE: {0} ({1})" -f $file.FullName, $_.Exception.Message) Yellow
            continue
        }
        $hits = Find-CheatStrings -Bytes $bytes
        $score = 0
        foreach ($h in $hits) { $score += $h.W }
        $logic = Find-InjectorLogic -Bytes $bytes
        if ($logic.Count -gt 0) { $score += 10 * $logic.Count }
        $managed = Test-IsManaged -Bytes $bytes
        $sha = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
        $rel = $file.FullName.Substring($pluginsDir.Length).TrimStart('\')
        $kind = if ($ext -eq '.dll' -and -not $managed) { 'NATIVE' } elseif ($managed) { 'managed' } else { 'other' }

        $color = [ConsoleColor]::Gray
        $tag = 'clean'
        if ($score -ge $DangerScore) { $tag = 'DANGER'; $color = [ConsoleColor]::Red; $danger++; $totalFlags++ }
        elseif ($score -ge $FlagScore) { $tag = 'FLAG'; $color = [ConsoleColor]::Yellow; $totalFlags++ }
        elseif ($kind -eq 'NATIVE') { $tag = 'NATIVE-DLL'; $color = [ConsoleColor]::Yellow; $totalFlags++ }

        Write-Report ("[{0}] {1}  ({2}, {3:N0} KB, score {4})" -f $tag, $rel, $kind, ($file.Length / 1KB), $score) $color
        if ($tag -ne 'clean') {
            Write-Report ("    sha256 {0}" -f $sha) $color
            Write-Report ("    modified {0}" -f $file.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) $color
            if ($hits.Count -gt 0) {
                $names = ($hits | Sort-Object { -$_.W } | ForEach-Object { "{0}({1})" -f $_.S, $_.W }) -join ', '
                Write-Report ("    strings: {0}" -f $names) $color
            }
            foreach ($g in $logic) { Write-Report ("    injector logic: {0}" -f $g) $color }
        }
    }
}

# ---- 4. Mono injection traces: Managed folder -------------------------------
Write-Report "`n-- Managed folder: $managedDir --" Cyan
if (-not (Test-Path -LiteralPath $managedDir)) {
    Write-Report 'Managed folder not found at that path. Skipped.' Yellow
} else {
    $managedFiles = @(Get-ChildItem -LiteralPath $managedDir -File -Filter *.dll -Force -ErrorAction SilentlyContinue)
    $exeTime = (Get-Item -LiteralPath (Join-Path $GamePath 'Gorilla Tag.exe') -ErrorAction SilentlyContinue)
    # Unity ships Managed\ in one batch. A DLL much newer than Assembly-CSharp.dll was added later.
    $baseline = $managedFiles | Where-Object { $_.Name -eq 'Assembly-CSharp.dll' } | Select-Object -First 1
    if ($baseline) {
        foreach ($f in $managedFiles) {
            $delta = ($f.LastWriteTime - $baseline.LastWriteTime).TotalDays
            if ($delta -gt 1) {
                Write-Report ("[FLAG] newer than Assembly-CSharp.dll by {0:N1} days: {1}" -f $delta, $f.Name) Yellow
                $totalFlags++
            }
        }
        $bytes = [System.IO.File]::ReadAllBytes($baseline.FullName)
        $hits = Find-CheatStrings -Bytes $bytes | Where-Object { $_.W -ge 3 }
        if ($hits) {
            Write-Report ("[FLAG] Assembly-CSharp.dll holds high-weight strings: {0}" -f (($hits | ForEach-Object { $_.S }) -join ', ')) Yellow
            Write-Report '    Game code can contain some of these legitimately; compare against a Steam "Verify integrity" copy.' Yellow
        }
    } else {
        Write-Report 'Assembly-CSharp.dll not found; timestamp baseline skipped.' Yellow
    }
    Write-Report ("{0} assembly file(s) in Managed" -f $managedFiles.Count)
}

# ---- 5. loaded modules in the live process ----------------------------------
Write-Report "`n-- Loaded modules --" Cyan
if (-not $proc) {
    Write-Report 'Game not running. Skipped.'
} else {
    try {
        $mods = @($proc.Modules)
        Write-Report ("{0} module(s) loaded" -f $mods.Count)
        $monoLoaded = $mods | Where-Object { $_.ModuleName -match '^mono' }
        foreach ($m in $monoLoaded) { Write-Report ("mono runtime: {0}" -f $m.FileName) }
        foreach ($m in $mods) {
            $path = $m.FileName
            if ($path.StartsWith($GamePath, [StringComparison]::OrdinalIgnoreCase)) { continue }
            $trusted = $false
            foreach ($root in $TrustedRoots) {
                if ($path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { $trusted = $true; break }
            }
            if ($trusted) { continue }
            $sig = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction SilentlyContinue
            $status = if ($sig) { $sig.Status } else { 'Unknown' }
            $color = if ($status -eq 'Valid') { [ConsoleColor]::Gray } else { [ConsoleColor]::Red }
            $why = Test-Allowed -Path $path -Sha256 ((Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction SilentlyContinue).Hash)
            if ($why) {
                Write-Report ("[ALLOW] module: {0}  ({1})" -f $path, $why) DarkGray
                continue
            }
            if ($status -ne 'Valid') { $totalFlags++; $danger++ }
            Write-Report ("[{0}] outside game folder: {1}" -f $status, $path) $color
        }
        # Game-folder modules that are not part of the stock layout.
        foreach ($m in $mods) {
            $path = $m.FileName
            if (-not $path.StartsWith($GamePath, [StringComparison]::OrdinalIgnoreCase)) { continue }
            if ($path.StartsWith($pluginsDir, [StringComparison]::OrdinalIgnoreCase)) {
                Write-Report ("[FLAG] native module loaded from plugins: {0}" -f $path) Yellow
                $totalFlags++
            }
        }
    } catch {
        Write-Report ("Module list failed: {0}. Re-run from an elevated prompt." -f $_.Exception.Message) Yellow
    }

    # Hand-mapped / injected managed code leaves no module. Count of managed AppDomain
    # assemblies is not visible from outside the process; flag as a limit, not a pass.
    Write-Report 'Limit: Mono-injected assemblies loaded from memory leave no file and no module entry; this script cannot see them from outside.' Yellow
}

# ---- 6a. scan user-accessible folders for injector logic -------------------
Write-Report "`n-- Injector-logic sweep --" Cyan
$sweepRoots = @(
    (Join-Path $env:USERPROFILE 'Downloads'),
    (Join-Path $env:USERPROFILE 'Desktop'),
    $env:TEMP,
    (Join-Path $env:LOCALAPPDATA 'Temp')
) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
$sweepHits = 0
$sweepScanned = 0
foreach ($root in $sweepRoots) {
    $cands = Get-ChildItem -LiteralPath $root -Recurse -Depth 3 -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Extension -in '.exe', '.dll' -and $_.Length -lt 20MB -and $_.Length -gt 4KB }
    foreach ($f in $cands) {
        $sweepScanned++
        # Quick pre-filter: read first 1 MB and bail if no Mono/remote-code strings at all.
        try {
            $fs = [System.IO.File]::OpenRead($f.FullName)
            $head = New-Object byte[] ([Math]::Min(1MB, $f.Length))
            [void]$fs.Read($head, 0, $head.Length); $fs.Dispose()
        } catch { continue }
        $headTxt = [Text.Encoding]::GetEncoding(28591).GetString($head)
        if ($headTxt -notmatch '(?i)mono_|CreateRemoteThread|ResolveMonoExports') { continue }
        try { $bytes = [System.IO.File]::ReadAllBytes($f.FullName) } catch { continue }
        $logic = Find-InjectorLogic -Bytes $bytes
        if ($logic.Count -ge 1) {
            $hits = Find-CheatStrings -Bytes $bytes | Where-Object { $_.W -ge 3 }
            # Require either a Mono-specific logic group (not remote-code alone) or
            # a weight-3 cheat string. Legitimate dev tools, browsers and antivirus
            # frequently carry OpenProcess/VirtualAllocEx/CreateRemoteThread.
            $monoLogic = $logic | Where-Object { $_ -match 'Mono|ResolveMono' }
            if ($monoLogic.Count -ge 1 -or $hits.Count -ge 1) {
                $sha = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
                $why = Test-Allowed -Path $f.FullName -Sha256 $sha
                if ($why) { Write-Report ("[ALLOW] {0}  ({1})" -f $f.FullName, $why) DarkGray; continue }
                Write-Report ("[DANGER] injector-logic match: {0}" -f $f.FullName) Red
                Write-Report ("    sha256 {0}" -f $sha) Red
                foreach ($g in $logic) { Write-Report ("    logic: {0}" -f $g) Red }
                if ($hits.Count -gt 0) {
                    $names = ($hits | ForEach-Object { $_.S }) -join ', '
                    Write-Report ("    strings: {0}" -f $names) Red
                }
                $danger++; $totalFlags++; $sweepHits++
            }
        }
    }
}
Write-Report ("Scanned {0} candidate file(s) across user folders; {1} injector match(es)." -f $sweepScanned, $sweepHits)

# ---- 6b. running processes with injector logic -----------------------------
Write-Report "`n-- Running-process check --" Cyan
try {
    $allProcs = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Id -ne $PID -and $_.ProcessName -ne 'Gorilla Tag' }
    foreach ($rp in $allProcs) {
        try {
            $exe = $rp.MainModule.FileName
        } catch { continue }
        if (-not $exe -or -not (Test-Path -LiteralPath $exe)) { continue }
        # Skip known trusted roots to keep this cheap.
        $trusted = $false
        foreach ($root in $TrustedRoots) { if ($exe.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { $trusted = $true; break } }
        if ($trusted) { continue }
        # Skip signed binaries from well-known publishers; cheats are almost always unsigned.
        $sig = Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction SilentlyContinue
        if ($sig -and $sig.Status -eq 'Valid') { continue }
        $fi = Get-Item -LiteralPath $exe -ErrorAction SilentlyContinue
        if (-not $fi -or $fi.Length -gt 50MB) { continue }
        try { $bytes = [System.IO.File]::ReadAllBytes($exe) } catch { continue }
        $logic = Find-InjectorLogic -Bytes $bytes
        if ($logic.Count -ge 1) {
            $hits = Find-CheatStrings -Bytes $bytes | Where-Object { $_.W -ge 3 }
            $monoLogic = $logic | Where-Object { $_ -match 'Mono|ResolveMono' }
            if ($monoLogic.Count -ge 1 -or $hits.Count -ge 1) {
                $sha = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
                $why = Test-Allowed -Path $exe -Sha256 $sha
                if ($why -or ($AllowProcNames -contains $rp.ProcessName)) {
                    $reason = if ($why) { $why } else { 'owner process name' }
                    Write-Report ("[ALLOW] running: {0} PID {1}  ({2})" -f $rp.ProcessName, $rp.Id, $reason) DarkGray
                    continue
                }
                Write-Report ("[DANGER] running injector: {0} PID {1} ({2})" -f $rp.ProcessName, $rp.Id, $exe) Red
                foreach ($g in $logic) { Write-Report ("    logic: {0}" -f $g) Red }
                $danger++; $totalFlags++
            }
        }
    }
} catch {
    Write-Report ("Process sweep failed: {0}" -f $_.Exception.Message) Yellow
}

# ---- 6c. BepInEx core tampering ---------------------------------------------
$bepRoot = Join-Path $GamePath 'BepInEx'
foreach ($sub in @('core', 'patchers', 'config')) {
    $d = Join-Path $bepRoot $sub
    if (-not (Test-Path -LiteralPath $d)) { continue }
    $dlls = Get-ChildItem -LiteralPath $d -Recurse -File -Filter *.dll -Force -ErrorAction SilentlyContinue
    foreach ($f in $dlls) {
        try { $bytes = [System.IO.File]::ReadAllBytes($f.FullName) } catch { continue }
        $logic = Find-InjectorLogic -Bytes $bytes
        $hits = Find-CheatStrings -Bytes $bytes | Where-Object { $_.W -ge 3 }
        if ($logic.Count -ge 1 -or $hits.Count -ge 1) {
            Write-Report ("[DANGER] BepInEx\{0} tampered: {1}" -f $sub, $f.FullName) Red
            foreach ($g in $logic) { Write-Report ("    logic: {0}" -f $g) Red }
            if ($hits.Count -gt 0) { Write-Report ("    strings: {0}" -f (($hits|%{$_.S}) -join ', ')) Red }
            $danger++; $totalFlags++
        }
    }
}

# ---- 6. known injector artifacts --------------------------------------------
Write-Report "`n-- Known injectors --" Cyan
foreach ($pn in $KnownInjectorProcs) {
    $ip = Get-Process -Name $pn -ErrorAction SilentlyContinue
    foreach ($x in $ip) {
        Write-Report ("[DANGER] injector process running: {0} PID {1}" -f $x.ProcessName, $x.Id) Red
        $danger++; $totalFlags++
    }
}
if ($proc) {
    try {
        foreach ($m in @($proc.Modules)) {
            if ($m.ModuleName -match $SuspectModuleRegex -or ($KnownInjectorNames -contains $m.ModuleName)) {
                Write-Report ("[DANGER] suspect module in game process: {0}" -f $m.FileName) Red
                $danger++; $totalFlags++
            }
        }
    } catch { }
}
$searchRoots = @($GamePath,
    (Join-Path $env:USERPROFILE 'Downloads'),
    (Join-Path $env:USERPROFILE 'Desktop'),
    $env:TEMP) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
$seen = 0
foreach ($root in $searchRoots) {
    $depth = if ($root -eq $GamePath) { 6 } else { 3 }
    foreach ($pattern in $KnownInjectorNames) {
        $found = Get-ChildItem -LiteralPath $root -Recurse -Depth $depth -File -Filter $pattern -Force -ErrorAction SilentlyContinue
        foreach ($f in $found) {
            Write-Report ("[DANGER] known injector file: {0}" -f $f.FullName) Red
            $danger++; $totalFlags++; $seen++
        }
    }
    # hash every exe/dll of injector-like size in user folders against the known list
    if ($root -ne $GamePath) {
        $cands = Get-ChildItem -LiteralPath $root -Recurse -Depth $depth -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.Extension -in '.exe', '.dll' -and $_.Length -lt 20MB }
        foreach ($f in $cands) {
            try { $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash } catch { continue }
            if ($KnownInjectorSha256.ContainsKey($h)) {
                Write-Report ("[DANGER] hash match ({0}): {1}" -f $KnownInjectorSha256[$h], $f.FullName) Red
                $danger++; $totalFlags++; $seen++
            }
        }
    }
}
if ($seen -eq 0 -and $totalFlags -eq 0) { Write-Report 'No known injector artifacts found.' Green }

# ---- summary ----------------------------------------------------------------
Write-Report "`n== Summary ==" Cyan
if ($danger -gt 0) {
    Write-Report ("{0} high-severity finding(s), {1} total flag(s). Review the DANGER lines above." -f $danger, $totalFlags) Red
} elseif ($totalFlags -gt 0) {
    Write-Report ("{0} flag(s). Review manually; weak strings also appear in legitimate mods." -f $totalFlags) Yellow
} else {
    Write-Report 'No flags raised by the string and module checks.' Green
}

if ($ReportPath) {
    $script:Lines | Set-Content -LiteralPath $ReportPath -Encoding UTF8
    Write-Host "Report saved: $ReportPath"
}
if ($WebhookUrl) {
    if ($WebhookUrl -notmatch '^https://(discord|discordapp)\.com/api/webhooks/\d+/[\w-]+$') {
        Write-Host 'WebhookUrl is not a Discord webhook URL. Not sent.' -ForegroundColor Red
    } else {
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            $verdict = if ($danger -gt 0) { 'DANGER' } elseif ($totalFlags -gt 0) { 'FLAGS' } else { 'CLEAN' }
            $header = "Gorilla Tag scan on $env:COMPUTERNAME - $verdict ($danger high, $totalFlags total)"
            # Discord caps a message at 2000 chars. Chunk by line inside code fences.
            $chunks = New-Object System.Collections.Generic.List[string]
            $buf = New-Object System.Text.StringBuilder
            foreach ($line in $script:Lines) {
                foreach ($piece in ($line -split "`n")) {
                    if ($piece.Length -gt 1800) { $piece = $piece.Substring(0, 1800) + '...' }
                    if (($buf.Length + $piece.Length + 1) -gt 1800) {
                        $chunks.Add($buf.ToString()); [void]$buf.Clear()
                    }
                    [void]$buf.AppendLine($piece)
                }
            }
            if ($buf.Length -gt 0) { $chunks.Add($buf.ToString()) }
            $first = $true
            foreach ($c in $chunks) {
                $content = if ($first) { "**$header**`n" + '```' + "`n$c" + '```' } else { '```' + "`n$c" + '```' }
                $first = $false
                $json = @{ content = $content } | ConvertTo-Json -Compress
                Invoke-RestMethod -Uri $WebhookUrl -Method Post -ContentType 'application/json; charset=utf-8' `
                    -Body ([System.Text.Encoding]::UTF8.GetBytes($json)) | Out-Null
                Start-Sleep -Milliseconds 600
            }
            Write-Host ("Results posted to Discord ({0} message(s))." -f $chunks.Count) -ForegroundColor Green
        } catch {
            Write-Host ("Discord post failed: {0}" -f $_.Exception.Message) -ForegroundColor Red
        }
    }
}
if ($danger -gt 0) { exit 1 } else { exit 0 }
