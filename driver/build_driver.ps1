# Builds the optional read-only kernel diagnostic driver (IsItTrueDrv.sys)
# Requires Visual Studio 2022 + Windows Driver Kit (WDK 10.0.26100.0 or matching version)
$ErrorActionPreference = "Stop"

$vsPath = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -property installationPath
if (-not $vsPath) { throw "Visual Studio not found." }

$vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
$wdkVer = "10.0.26100.0"
$kitInc = "C:\Program Files (x86)\Windows Kits\10\Include\$wdkVer"
$kitLib = "C:\Program Files (x86)\Windows Kits\10\Lib\$wdkVer\km\x64"

if (-not (Test-Path "$kitInc\km\ntddk.h")) {
    throw "WDK kernel headers not found at $kitInc\km"
}

New-Item -ItemType Directory -Force -Path "$PSScriptRoot\out" | Out-Null

$cmd = @"
call "$vcvars" >nul
cl.exe /nologo /c /W4 /WX- /Zi /Od /D_WIN64 /D_AMD64_ /DAMD64 /D_KERNEL_MODE /GS- /kernel /I"$kitInc\km" /I"$kitInc\shared" /I"$PSScriptRoot\..\shared" /Fo"$PSScriptRoot\out\IsItTrueDrv.obj" "$PSScriptRoot\IsItTrueDrv.c"
if errorlevel 1 exit /b 1
link.exe /nologo /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /INTEGRITYCHECK /OUT:"$PSScriptRoot\out\IsItTrueDrv.sys" "$PSScriptRoot\out\IsItTrueDrv.obj" "$kitLib\ntoskrnl.lib" "$kitLib\hal.lib"
"@

cmd.exe /c $cmd
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "Built driver: $PSScriptRoot\out\IsItTrueDrv.sys"
