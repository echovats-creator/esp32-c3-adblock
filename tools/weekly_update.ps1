#Requires -Version 7
<#
.SYNOPSIS
  Rebuild the default blocklist and upload it to the C3 ad-blocker over WiFi.

.DESCRIPTION
  1. Builds a fresh list with tools/build_blocklist.py (StevenBlack + Hagezi Pro + extras).
  2. Refuses to upload if the build failed, the file is malformed, or it shrank by more than
     20 % against the current data/blocklist.bin (a broken source should not gut the list).
  3. POSTs it to http://<Device>/upload with the dashboard login read from src/secrets.h.
     The device keeps its custom / allow / banned lists, and with the single-app partition
     table it keeps blocking with the old list until the new one has been validated.
  4. Checks /stats.json reports the new entry count, then replaces data/blocklist.bin.
  Every run is appended to tools/weekly_update.log (the password is never logged).

.EXAMPLE
  pwsh -File tools/weekly_update.ps1                 # build + upload now
  pwsh -File tools/weekly_update.ps1 -NoUpload       # only build data/blocklist.bin
  pwsh -File tools/weekly_update.ps1 -Register       # create the weekly scheduled task
  pwsh -File tools/weekly_update.ps1 -Unregister     # remove it again
#>
param(
  [string]$Device = '192.168.68.107',
  [switch]$NoUpload,
  [switch]$Register,
  [switch]$Unregister
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false   # the builder reports progress on stderr
$TaskName = 'C3AdBlock_WeeklyBlocklist'
$root = Split-Path -Parent $PSScriptRoot
$logFile = Join-Path $PSScriptRoot 'weekly_update.log'
$live = Join-Path $root 'data/blocklist.bin'
$fresh = Join-Path $root 'data/blocklist.new.bin'

function Write-Log([string]$Message) {
  $line = '{0} {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
  Add-Content -LiteralPath $logFile -Value $line -Encoding utf8
  Write-Host $line
}

if ($Unregister) {
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
  Write-Log "removed scheduled task $TaskName"
  return
}
if ($Register) {
  $pwsh = (Get-Command pwsh).Source
  $action = New-ScheduledTaskAction -Execute $pwsh -WorkingDirectory $root `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Device $Device"
  $trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Tuesday -At '04:30'
  $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RunOnlyIfNetworkAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
  Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Force `
    -Description 'Rebuild the C3 ad-blocker blocklist and upload it to the device (tools/weekly_update.ps1)' | Out-Null
  Write-Log "registered scheduled task $TaskName (Tuesdays 04:30, runs late if the PC was off; device $Device)"
  return
}

Write-Log "---- update start (device $Device)"
$python = (Get-Command python -ErrorAction SilentlyContinue)?.Source
if (-not $python) { $python = (Get-Command py -ErrorAction SilentlyContinue)?.Source }
if (-not $python) { Write-Log 'python not found - nothing changed'; exit 1 }

Remove-Item -LiteralPath $fresh -ErrorAction SilentlyContinue
& $python (Join-Path $PSScriptRoot 'build_blocklist.py') $fresh 2>&1 | ForEach-Object { Write-Log "  $_" }
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $fresh)) {
  Write-Log "build FAILED (exit $LASTEXITCODE) - device left unchanged"; exit 1
}
$size = (Get-Item -LiteralPath $fresh).Length
$oldSize = if (Test-Path -LiteralPath $live) { (Get-Item -LiteralPath $live).Length } else { 0 }
if ($size % 5 -ne 0 -or $size -lt 250000 -or $size -gt 2400000) {
  Write-Log "new list has a suspicious size ($size bytes) - not uploading"; exit 1
}
if ($oldSize -gt 0 -and $size -lt 0.8 * $oldSize) {
  Write-Log "new list shrank from $oldSize to $size bytes (>20 %) - not uploading, check the sources"; exit 1
}
$entries = $size / 5
Write-Log "built $entries entries ($size bytes)"

if ($NoUpload) {
  Move-Item -LiteralPath $fresh -Destination $live -Force
  Write-Log "saved to data/blocklist.bin (no upload)"; exit 0
}

$secrets = Get-Content -LiteralPath (Join-Path $root 'src/secrets.h') -Raw
$user = [regex]::Match($secrets, 'WEB_USER\s*=\s*"([^"]*)"').Groups[1].Value
$pass = [regex]::Match($secrets, 'WEB_PASS\s*=\s*"([^"]*)"').Groups[1].Value
if (-not $user -or -not $pass) { Write-Log 'WEB_USER / WEB_PASS not found in src/secrets.h'; exit 1 }
$cred = [pscredential]::new($user, (ConvertTo-SecureString $pass -AsPlainText -Force))

try {
  $resp = Invoke-WebRequest -Uri "http://$Device/upload" -Method Post -Form @{ f = Get-Item -LiteralPath $fresh } `
    -Headers @{ 'X-Requested-With' = 'c3-adblock' } -Authentication Basic -Credential $cred `
    -AllowUnencryptedAuthentication -TimeoutSec 300 -SkipHttpErrorCheck
} catch {
  Write-Log "upload failed: $($_.Exception.Message) - device keeps its current list"; exit 1
}
if ($resp.StatusCode -ne 200) {
  Write-Log "device rejected the upload (HTTP $($resp.StatusCode)): $($resp.Content)"; exit 1
}
$stats = Invoke-RestMethod -Uri "http://$Device/stats.json" -TimeoutSec 15
if ([int64]$stats.domains -ne $entries) {
  Write-Log "device reports $($stats.domains) domains, expected $entries"; exit 1
}
Move-Item -LiteralPath $fresh -Destination $live -Force
Write-Log "uploaded OK: device now blocks $($stats.domains) domains"
