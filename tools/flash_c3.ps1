#Requires -Version 7
<#
.SYNOPSIS
  Build the c3 firmware and flash it over USB WITHOUT touching the filesystem
  (blocklist, allowlist, custom list, banned devices and DNS settings are kept).

.DESCRIPTION
  `pio run -t upload` hangs on this PC: esptool's progress bar prints U+2591, which a console
  on code page 950 (Big5) cannot encode, so esptool dies mid-upload. This script runs esptool
  itself with UTF-8 output. Same four images PlatformIO writes.

.EXAMPLE
  pwsh -File tools/flash_c3.ps1              # build + flash on COM3
  pwsh -File tools/flash_c3.ps1 -Port COM5 -NoBuild
#>
param([string]$Port = 'COM3', [switch]$NoBuild)
$ErrorActionPreference = 'Stop'
$env:PYTHONIOENCODING = 'utf-8'; $env:PYTHONUTF8 = '1'
$root = Split-Path -Parent $PSScriptRoot
$pio = Join-Path $HOME '.platformio\penv\Scripts\pio.exe'
$esptool = Join-Path $HOME '.platformio\penv\Scripts\esptool.exe'
$bootApp0 = Join-Path $HOME '.platformio\packages\framework-arduinoespressif32\tools\partitions\boot_app0.bin'
$b = Join-Path $root '.pio\build\c3'

if (-not $NoBuild) {
  Push-Location $root
  try { & $pio run -e c3; if ($LASTEXITCODE) { throw "build failed ($LASTEXITCODE)" } } finally { Pop-Location }
}
& $esptool --chip esp32c3 --port $Port --baud 460800 --before default-reset --after hard-reset write-flash -z `
  0x0 "$b\bootloader.bin" 0x8000 "$b\partitions.bin" 0xe000 $bootApp0 0x10000 "$b\firmware.bin"
if ($LASTEXITCODE) { throw "flash failed ($LASTEXITCODE)" }
Write-Host 'flashed; the board reboots and is back on WiFi within a few seconds'
