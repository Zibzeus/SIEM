<#
.SYNOPSIS
  Virtus EDR Self-Updater (Windows) — Pulls latest RTR responders & Sysmon XML if reachable.
#>
param(
  [string]$ServerIP = "10.100.31.111"
)
$ErrorActionPreference = "SilentlyContinue"

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class VirtusUpdTrustAll : ICertificatePolicy {
    public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest w, int p) { return true; }
}
"@
[System.Net.ServicePointManager]::CertificatePolicy = New-Object VirtusUpdTrustAll

$ArBin = "C:\Program Files (x86)\ossec-agent\active-response\bin"
if (-not (Test-Path $ArBin)) { exit 0 }

$ManifestUrl = "https://$ServerIP/virtus-assets/virtus-rtr-manifest.json"
$LocalManifest = "$ArBin\virtus-rtr-manifest.json"

try {
  $remoteRaw = (Invoke-WebRequest -Uri $ManifestUrl -UseBasicParsing -TimeoutSec 8).Content
  $remoteObj = $remoteRaw | ConvertFrom-Json
} catch {
  exit 0
}

$needUpdate = $true
if (Test-Path $LocalManifest) {
  try {
    $localObj = Get-Content -Raw -Path $LocalManifest | ConvertFrom-Json
    if ($localObj.rtr_version -eq $remoteObj.rtr_version -and $localObj.sha256_ps1 -eq $remoteObj.sha256_ps1 -and (Test-Path "$ArBin\virtus-rtr-core.ps1") -and (Test-Path "$ArBin\virtus-rtr.cmd")) {
      $needUpdate = $false
    }
  } catch {}
}

if ($needUpdate) {
  Invoke-WebRequest -Uri "https://$ServerIP/virtus-assets/virtus-rtr.cmd" -OutFile "$ArBin\virtus-rtr.cmd" -UseBasicParsing -TimeoutSec 10
  Invoke-WebRequest -Uri "https://$ServerIP/virtus-assets/virtus-rtr-core.ps1" -OutFile "$ArBin\virtus-rtr-core.ps1" -UseBasicParsing -TimeoutSec 10
  Invoke-WebRequest -Uri "https://$ServerIP/virtus-assets/virtus-rtr.ps1" -OutFile "$ArBin\virtus-rtr.ps1" -UseBasicParsing -TimeoutSec 10
  Invoke-WebRequest -Uri "https://$ServerIP/virtus-assets/virtus-sysmon.xml" -OutFile "$ArBin\virtus-sysmon.xml" -UseBasicParsing -TimeoutSec 10
  $remoteRaw | Set-Content -Path $LocalManifest -Encoding UTF8
  Write-Host "[OK] Virtus Sensor self-updated to RTR v$($remoteObj.rtr_version) on $env:COMPUTERNAME"
} else {
  Write-Host "[OK] Virtus Sensor already at latest RTR v$($remoteObj.rtr_version) on $env:COMPUTERNAME"
}

# Ensure hourly auto-update Scheduled Task exists so legacy endpoints stay synced when server is reachable
if (-not (Get-ScheduledTask -TaskName "VirtusEdrAutoUpdate" -ErrorAction SilentlyContinue)) {
  $updLocal = "$ArBin\virtus-self-update.ps1"
  Invoke-WebRequest -Uri "https://$ServerIP/virtus-assets/virtus-self-update.ps1" -OutFile $updLocal -UseBasicParsing -TimeoutSec 10
  $act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$updLocal`" -ServerIP $ServerIP"
  $trg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 1)
  Register-ScheduledTask -TaskName "VirtusEdrAutoUpdate" -Action $act -Trigger $trg -User "SYSTEM" -RunLevel Highest -Force | Out-Null
}
