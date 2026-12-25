# language: PowerShell 5.1+, file: shield/build.ps1
# Builds ocean_shield.sys with zig cc + WDK 26100 headers, finalizes the PE, and test-signs it.
# Required environment / parameters:
#   -Toolchain  dir containing zig\, wdk26100\, sdk_hdr\ (default: $env:SHROUD_TOOLCHAIN)
#   -Pfx        test-signing .pfx (default: $env:SHROUD_PFX); omit -SkipSign to skip signing
#   -PfxPass    .pfx password (default: $env:SHROUD_PFX_PASS)
#   -Python     Python with pefile installed (default: python)
param(
    [string]$Project = $PSScriptRoot,
    [string]$Out = (Join-Path (Split-Path $PSScriptRoot -Parent) 'build'),
    [string]$Toolchain = $env:SHROUD_TOOLCHAIN,
    [string]$Pfx = $env:SHROUD_PFX,
    [string]$PfxPass = $env:SHROUD_PFX_PASS,
    [string]$Python = 'python',
    [switch]$SkipSign
)
$ErrorActionPreference = 'Stop'
if (-not $Toolchain) { throw 'Pass -Toolchain <dir> (or set SHROUD_TOOLCHAIN) pointing at zig/, wdk26100/, sdk_hdr/.' }
$zig = Join-Path $Toolchain 'zig\zig-x86_64-windows-0.17.1\zig.exe'
$wdk = Join-Path $Toolchain 'wdk26100\c\Include\10.0.26100.0'
$sdk = Join-Path $Toolchain 'sdk_hdr\c\Include\10.0.26100.0'
$km = Join-Path $Toolchain 'wdk26100\c\Lib\10.0.26100.0\km\x64'
New-Item -ItemType Directory -Force -Path $Out | Out-Null
Set-Location $Project

$common = @(
    '-target', 'x86_64-windows-msvc', '-nostdlib', '-c', '-std=c17', '-O2',
    '-fno-sanitize=all', '-fno-stack-protector', '-mno-red-zone',
    '-Wall', '-Wextra', '-Wno-unused-parameter',
    '-D_AMD64_=1', '-DM_AMD64=100', '-DM_X64=100', '-DAMD64', '-D_WIN64',
    '-DNTDDI_VERSION=0x0A000008', '-D_WIN32_WINNT=0x0A00',
    '-fms-extensions', '-fms-compatibility',
    '-isystem', "$wdk\km", '-isystem', "$wdk\km\crt", '-isystem', "$wdk\shared",
    '-isystem', "$sdk\shared", '-isystem', "$sdk\ucrt"
)
$libs = @(
    "$km\ntoskrnl.lib", "$km\hal.lib", "$km\wdmsec.lib", "$km\BufferOverflowK.lib"
)
$linkCommon = @('-target', 'x86_64-windows-msvc', '-nostdlib', '-nostartfiles', '-g0',
    '-Wl,/subsystem:native', '-Wl,--entry=DriverEntry')

$obj = Join-Path $Out 'ocean_shield.obj'
& $zig cc @common '-DSHROUD_ALLOW_IOCTL=1' '-DSHROUD_PROTECT_HANDLES=1' -o $obj ocean_shield.c 2>&1 | Select-Object -First 30
if ($LASTEXITCODE -ne 0) { throw 'compile failed' }

$sys = Join-Path $Out 'ocean_shield.sys'
& $zig cc @linkCommon -o $sys $obj @libs 2>&1 | Select-Object -First 20
if ($LASTEXITCODE -ne 0) { throw 'link failed' }

& $Python (Join-Path $Project 'pe_finalize.py') $sys
if ($LASTEXITCODE -ne 0) { throw 'pe_finalize failed' }

if (-not $SkipSign) {
    if (-not $Pfx) { throw 'Pass -Pfx <cert.pfx> (or set SHROUD_PFX), or use -SkipSign.' }
    $signtool = Join-Path $Toolchain 'sdk_hdr\c\bin\10.0.26100.0\x64\signtool.exe'
    & $signtool sign /fd sha256 /f $Pfx /p $PfxPass $sys 2>&1 | Out-Null
    Write-Host "sign=$LASTEXITCODE"
    if ($LASTEXITCODE -ne 0) { throw 'signtool failed' }
}
Get-ChildItem $Out | Select-Object Name, Length | Format-Table -AutoSize
