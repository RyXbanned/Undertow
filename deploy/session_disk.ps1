# language: PowerShell 5.1+, file: deploy/session_disk.ps1, target: Windows 10/11 (admin)
# Throwaway VHDX for an MFT-clean Ocean session: create + attach + format a dynamic VHD (default
# 512 MB, drive X:) so OCEAN-<PIN>.EXE, .oceancache and any client copies never touch the host
# volume's $MFT. Dismount detaches and deletes the VHDX file.
# Usage:
#   powershell -ExecutionPolicy Bypass -File session_disk.ps1 -Action Mount [-Path C:\Temp\ocean_session.vhdx] [-Letter X] [-SizeMB 512]
#   powershell -ExecutionPolicy Bypass -File session_disk.ps1 -Action Dismount [-Path C:\Temp\ocean_session.vhdx]
param(
    [Parameter(Mandatory = $true)][ValidateSet('Mount', 'Dismount')][string]$Action,
    [string]$Path = (Join-Path $env:TEMP 'ocean_session.vhdx'),
    [string]$Letter = 'X',
    [int]$SizeMB = 512
)
$ErrorActionPreference = 'Stop'
$script = Join-Path $env:TEMP ("ocean_diskpart_{0}.txt" -f $PID)
function Invoke-Diskpart([string[]]$lines) {
    Set-Content -Path $script -Value $lines -Encoding ASCII
    $out = & diskpart.exe /s $script 2>&1 | Out-String
    Remove-Item $script -Force -ErrorAction SilentlyContinue
    return $out
}
$letterClean = $Letter.TrimEnd(':').ToUpper()

if ($Action -eq 'Mount') {
    if ($letterClean -notmatch '^[D-Z]$') { throw 'Letter must be D-Z (avoid the system drive).' }
    if (Test-Path $Path) { throw "VHDX already exists: $Path (run -Action Dismount first or pick another -Path)" }
    New-Item -ItemType Directory -Force -Path (Split-Path $Path -Parent) | Out-Null
    $out = Invoke-Diskpart @(
        "create vdisk file=`"$Path`" maximum=$SizeMB type=expandable",
        "select vdisk file=`"$Path`"",
        "attach vdisk",
        "create partition primary",
        "format fs=ntfs quick label=OCEANSESSION",
        "assign letter=$letterClean"
    )
    if ($out -notmatch 'DiskPart successfully') {
        Write-Host $out
        throw 'diskpart failed to create/mount the session disk'
    }
    Write-Host ("session disk ready: {0}:\  ({1} MB dynamic, {2})" -f $letterClean, $SizeMB, $Path)
    Write-Host ("run the Ocean client from {0}:\ (extract/download there), then -Action Dismount" -f $letterClean)
}
else {
    $lines = @()
    if (Test-Path $Path) {
        $lines += "select vdisk file=`"$Path`""
        $lines += "detach vdisk"
    }
    if ($lines.Count -gt 0) {
        $out = Invoke-Diskpart $lines
        Write-Host $out
    }
    if (Test-Path $Path) {
        Remove-Item -Path $Path -Force
        Write-Host ("session disk removed: {0}" -f $Path)
    }
    else {
        Write-Host 'nothing to dismount (file absent)'
    }
    Write-Host 'host MFT retains only the VHDX file name; all Ocean names lived inside the deleted container.'
}
