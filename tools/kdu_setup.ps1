# kdu_setup.ps1 -- get KDU (Kernel Driver Utility) v1.5.0 ready for use as the driver loader
# ASCII only (PowerShell 5.1 mis-decodes UTF-8 without BOM).
#
# KDU upstream DOES NOT ship prebuilt binaries for v1.4.9 / v1.5.0 - only source.
# So this script: download source zip -> verify sha256 -> build kdu.exe + drv64.dll -> deploy.
#
# usage:
#   tools\kdu_setup.ps1              # download/build if missing, then show status
#   tools\kdu_setup.ps1 -Force       # rebuild even if kdu.exe exists
#   tools\kdu_setup.ps1 -ListOnly    # just run "kdu -list"
#
# layout after run:
#   hpjy\bin\kdu\kdu.exe        (main)
#   hpjy\bin\kdu\drv64.dll      (providers database, MUST sit next to kdu.exe)
#   hpjy\bin\kdu\KDU-1.5.0\     (source tree, scratch)

param(
    [switch]$Force,
    [switch]$ListOnly,
    [string]$Tag = 'v1.5.0'
)

$ErrorActionPreference = 'Stop'
$root   = Split-Path -Parent (Split-Path -Parent $PSCommandPath)   # hpjy
$kduDir = Join-Path $root 'bin\kdu'
$srcDir = Join-Path $kduDir "KDU-$($Tag.TrimStart('v'))"
$zip    = Join-Path $kduDir "KDU-$Tag.zip"
$msb    = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\MSBuild\Current\Bin\MSBuild.exe'

# sha256 of the v1.5.0 source archive as downloaded 2026-12-11 (codeload zip is not byte-stable
# across GitHub re-packs, so a mismatch is a WARNING, not a hard fail)
$knownSha = '6953F67B83191C9F168832DB407D9F0CAD622B07302D7F93A382320411BAA3F8'

function Say($m, $c = 'Gray') { Write-Host $m -ForegroundColor $c }

New-Item -ItemType Directory -Force $kduDir | Out-Null

if ($ListOnly) {
    & (Join-Path $kduDir 'kdu.exe') -list
    exit $LASTEXITCODE
}

$exe = Join-Path $kduDir 'kdu.exe'
$db  = Join-Path $kduDir 'drv64.dll'

if ((Test-Path $exe) -and (Test-Path $db) -and -not $Force) {
    Say "[skip] kdu.exe + drv64.dll already present" Green
    & $exe -list | Select-Object -First 8
    exit 0
}

# ---------------------------------------------------------------- 1) download
if (-not (Test-Path $zip)) {
    $url = "https://codeload.github.com/hfiref0x/KDU/zip/refs/tags/$Tag"
    Say "[1/4] downloading $url" Cyan
    Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing -TimeoutSec 180
} else {
    Say "[1/4] archive already present" Green
}
$sha = (Get-FileHash $zip -Algorithm SHA256).Hash
if ($sha -ne $knownSha) {
    Say "[warn] sha256 differs from recorded: $sha" Yellow
    Say "       (GitHub repacks source zips; inspect before use)" Yellow
} else {
    Say "      sha256 OK: $sha" Green
}

# ---------------------------------------------------------------- 2) extract
if (-not (Test-Path $srcDir)) {
    Say "[2/4] extracting" Cyan
    & tar.exe -xf $zip -C $kduDir
} else {
    Say "[2/4] source tree present" Green
}

# ---------------------------------------------------------------- 3) build
# KDU.vcxproj  -> kdu.exe    (Hamakaze)
# Tanikaze.vcxproj -> drv64.dll (provider database)
# Projects target toolset v145 (VS2026). Force v143 (VS2022) - builds fine.
$sd = (Join-Path $srcDir 'Source') + '\'
$common = @('/p:Configuration=Release', '/p:Platform=x64', '/p:PlatformToolset=v143', "/p:SolutionDir=$sd", '/v:m', '/nologo')

Say "[3/4] building kdu.exe" Cyan
& $msb (Join-Path $srcDir 'Source\Hamakaze\KDU.vcxproj') @common | Select-Object -Last 4
if ($LASTEXITCODE -ne 0) { Say '[fail] kdu.exe build failed (need VS2022 BuildTools + Windows SDK)' Red; exit 1 }

Say "      building drv64.dll" Cyan
& $msb (Join-Path $srcDir 'Source\Tanikaze\Tanikaze.vcxproj') @common | Select-Object -Last 4
if ($LASTEXITCODE -ne 0) { Say '[fail] drv64.dll build failed' Red; exit 1 }

# ---------------------------------------------------------------- 4) deploy
Say "[4/4] deploying" Cyan
Copy-Item (Join-Path $srcDir 'Source\Hamakaze\output\x64\Release\kdu.exe')   $exe -Force
Copy-Item (Join-Path $srcDir 'Source\Tanikaze\output\x64\Release\drv64.dll') $db  -Force
Get-ChildItem $exe, $db | Unblock-File

Get-ChildItem $exe, $db | ForEach-Object {
    Say ("      {0,-12} {1,10:N0} bytes  {2}" -f $_.Name, $_.Length, $_.LastWriteTime) Green
}

Say ''
Say 'status:' Cyan
& $exe -list | Select-Object -First 8
