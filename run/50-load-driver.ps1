# load-driver.ps1 -- map mdump_*.sys (retargeted to wgprojectm.exe) via KDU or kdmapper
# ASCII only: PowerShell 5.1 mis-decodes UTF-8 without BOM.
#
# usage:
#   run\50-load-driver.cmd                          # auto: KDU if present, else kdmapper
#   run\50-load-driver.cmd -Tool kdu -Provider 19   # force KDU + provider 19 (PROCEXP152)
#   run\50-load-driver.cmd -DriverName mdump_wg.sys
#   powershell -File run\50-load-driver.ps1 -DryRun
#
# steps:
#   1 require admin
#   2 resolve loader (KDU: bin\kdu\kdu.exe + drv64.dll | kdmapper: kdmapper_Release.exe)
#   3 move stale kmaplog.txt aside (can be 50+ MB from earlier sessions)
#   4 map the driver
#   5 count "=== entry ===" in the new log: 1 = single instance OK, >1 = reboot needed

param(
    [switch]$DryRun,
    [switch]$Force,
    [string]$DriverName = '',
    [ValidateSet('auto', 'kdu', 'kdmapper')][string]$Tool = 'auto',
    [int]$Provider = -1,
    [switch]$KeepLog
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot          # ...\hpjy

$binDir  = 'E:\Users\MYX\Desktop\test-game\inject-kit\bin'
$kduDir  = Join-Path $root 'bin\kdu'
$kduExe  = Join-Path $kduDir 'kdu.exe'
$kduDb   = Join-Path $kduDir 'drv64.dll'
$kmapExe = 'E:\Users\MYX\Desktop\test-game\kdmapper\x64\Release\kdmapper_Release.exe'
$log     = 'C:\ProgramData\kmaplog.txt'
$prev    = 'C:\ProgramData\kmaplog.prev.txt'

function Say($msg, $color = 'Gray') { Write-Host $msg -ForegroundColor $color }

if ($DriverName -eq '') {
    $DriverName = if (Test-Path (Join-Path $binDir 'mdump_hot.sys')) { 'mdump_hot.sys' } else { 'mdump_wg.sys' }
}
$driver = Join-Path $binDir $DriverName

if ($Tool -eq 'auto') {
    $Tool = if ((Test-Path $kduExe) -and (Test-Path $kduDb)) { 'kdu' } else { 'kdmapper' }
}

# --- anti double-load guard: kdmapper/KDU -map cannot unload, every load leaks an image ---
if (-not $Force -and -not $DryRun) {
    try {
        $boot = (Get-CimInstance Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime
    } catch {
        $boot = (Get-Date).AddMilliseconds(-[Environment]::TickCount)
    }
    if (Test-Path $log) {
        $li = Get-Item $log
        if ($li.LastWriteTime -ge $boot) {
            $n = 0
            $sr0 = [IO.File]::OpenText($log)
            try { while ($null -ne ($l0 = $sr0.ReadLine())) { if ($l0 -like '*=== entry ===*') { $n++ } } }
            finally { $sr0.Close() }
            if ($n -ge 1) {
                Say ("[GUARD] this boot already has {0} mapped instance(s) (kmaplog newer than boot)" -f $n) Yellow
                Say '        another -map will leak one more kernel image and fight over sc_req.txt.' Yellow
                Say '        verify current state:  python tools\instances.py' Yellow
                Say '        force anyway:          -Force' Yellow
                exit 4
            }
        }
    }
}
Say "=== load $DriverName via $Tool ===" Cyan

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    if ($DryRun) {
        Say '[dry] not elevated -- would relaunch as administrator' Yellow
    } else {
        Say '需要管理员权限，正在提权...' Yellow
        $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"",
                     '-Tool', $Tool, '-DriverName', $DriverName)
        if ($Provider -ge 0) { $argList += @('-Provider', $Provider) }
        Start-Process powershell -Verb RunAs -ArgumentList $argList
        exit
    }
} else {
    Say 'admin: OK'
}

foreach ($p in @($driver)) {
    if (-not (Test-Path $p)) { Say "[FAIL] missing driver: $p" Red; exit 1 }
    $f = Get-Item $p
    Say ("  driver  {0,-16} {1,9:N0} bytes  {2}" -f $f.Name, $f.Length, $f.LastWriteTime)
}

if ($Tool -eq 'kdu') {
    foreach ($p in @($kduExe, $kduDb)) {
        if (-not (Test-Path $p)) { Say "[FAIL] missing KDU file: $p  (run tools\kdu_setup.ps1)" Red; exit 1 }
    }
    Say ("  loader  {0,-16} {1,9:N0} bytes" -f 'kdu.exe', (Get-Item $kduExe).Length)
    Say ("  db      {0,-16} {1,9:N0} bytes" -f 'drv64.dll', (Get-Item $kduDb).Length)
    $cmdLine = if ($Provider -ge 0) { "`"$kduExe`" -prv $Provider -map `"$driver`"" } else { "`"$kduExe`" -map `"$driver`"" }
    $cwd = $kduDir
} else {
    if (-not (Test-Path $kmapExe)) { Say "[FAIL] missing kdmapper: $kmapExe" Red; exit 1 }
    Say ("  loader  {0,-16} {1,9:N0} bytes" -f 'kdmapper_Release.exe', (Get-Item $kmapExe).Length)
    $cmdLine = "`"$kmapExe`" `"$driver`""
    $cwd = Split-Path -Parent $kmapExe
}

if ((Test-Path $log) -and -not $KeepLog) {
    $size = (Get-Item $log).Length
    Say ("stale log: {0:N1} MB -> kmaplog.prev.txt" -f ($size / 1MB)) Yellow
    if (-not $DryRun) { Move-Item $log $prev -Force -ErrorAction SilentlyContinue }
}

if ($DryRun) {
    Say '[dry] would run:' Cyan
    Say "  (cwd $cwd)"
    Say "  $cmdLine"
    exit 0
}

Say 'mapping...' Cyan
Push-Location $cwd
try {
    cmd /c $cmdLine
    $rc = $LASTEXITCODE
} finally { Pop-Location }
Say "loader exit code: $rc"

Start-Sleep -Seconds 3

$entries = 0
if (Test-Path $log) {
    $sr = [IO.File]::OpenText($log)
    try { while ($null -ne ($line = $sr.ReadLine())) { if ($line -like '*=== entry ===*') { $entries++ } } }
    finally { $sr.Close() }
}

if ($entries -eq 1) {
    Say '[OK] mapped once -- single instance' Green
} elseif ($entries -eq 0) {
    Say '[FAIL] no entry line: mapping failed' Red
    if ($Tool -eq 'kdu') {
        Say '       KDU hints:' Yellow
        Say '         kdu.exe -diag                 (system diagnostics)' Yellow
        Say '         kdu.exe -list                 (provider ids/status)' Yellow
        Say '         re-run with -Provider N       (try 19 = PROCEXP152, 0 = Intel NAL)' Yellow
    } else {
        Say '       kdmapper hints: admin? game not running? old instance still resident?' Yellow
    }
    Say '       resident check: python tools\drv_state.py' Yellow
    exit 2
} else {
    Say "[WARN] $entries instances -- two drivers in kernel, IPC will fight. Reboot, then reload." Red
    exit 3
}

Say ''
Say 'next:' Cyan
Say '  1) start WeGame -> 和平精英 -> training ground'
Say '  2) python tools\preflight.py'
Say '  3) python tools\memcheck.py'
