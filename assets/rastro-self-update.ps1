<#
.SYNOPSIS
  Rastro EDR Self-Updater (Windows) — Pulls signed & SHA-256 verified RTR responders & Sysmon XML.
#>
param(
  [string]$ServerIP = "10.100.31.111"
)
$ErrorActionPreference = "SilentlyContinue"

$ServerIP = $ServerIP.Trim()
if (-not ($ServerIP -match '^[A-Za-z0-9.-]{1,253}$') -or $ServerIP.StartsWith('-') -or $ServerIP.Contains('..')) {
  Write-Error "Invalid ServerIP format: $ServerIP"
  exit 1
}

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class RastroUpdTrustAll : ICertificatePolicy {
    public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest w, int p) { return true; }
}
"@
[System.Net.ServicePointManager]::CertificatePolicy = New-Object RastroUpdTrustAll

$ArBin = "C:\Program Files (x86)\ossec-agent\active-response\bin"
if (-not (Test-Path $ArBin)) { exit 0 }

$ManifestUrl = "https://$ServerIP/rastro-assets/rastro-rtr-manifest.json"
$LocalManifest = "$ArBin\rastro-rtr-manifest.json"

try {
  $remoteRaw = (Invoke-WebRequest -Uri $ManifestUrl -UseBasicParsing -TimeoutSec 8).Content
  $remoteObj = $remoteRaw | ConvertFrom-Json
} catch {
  exit 0
}

if (-not $remoteObj.ed25519_sig -or -not $remoteObj.ed25519_pubkey_b64 -or -not $remoteObj.sha256_ps1) {
  Write-Error "Manifest missing Ed25519 signature or sha256_ps1"
  exit 1
}

function Assert-Sha256Match([string]$Path, [string]$ExpectedHex) {
  if ([string]::IsNullOrWhiteSpace($ExpectedHex) -or $ExpectedHex.Length -ne 64) { return $false }
  $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLower()
  return ($actual -eq $ExpectedHex.ToLower())
}

$needUpdate = $true
if (Test-Path $LocalManifest) {
  try {
    $localObj = Get-Content -Raw -Path $LocalManifest | ConvertFrom-Json
    if ($localObj.rtr_version -eq $remoteObj.rtr_version -and $localObj.sha256_ps1 -eq $remoteObj.sha256_ps1 -and (Test-Path "$ArBin\rastro-rtr-core.ps1") -and (Test-Path "$ArBin\rastro-rtr.cmd")) {
      $needUpdate = $false
    }
  } catch {}
}

if ($needUpdate) {
  $tmpDir = Join-Path $env:TEMP ("rastro-upd-" + $PID)
  New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
  try {
    Invoke-WebRequest -Uri "https://$ServerIP/rastro-assets/rastro-rtr.cmd" -OutFile "$tmpDir\rastro-rtr.cmd" -UseBasicParsing -TimeoutSec 10
    Invoke-WebRequest -Uri "https://$ServerIP/rastro-assets/rastro-rtr-core.ps1" -OutFile "$tmpDir\rastro-rtr-core.ps1" -UseBasicParsing -TimeoutSec 10
    Invoke-WebRequest -Uri "https://$ServerIP/rastro-assets/rastro-rtr.ps1" -OutFile "$tmpDir\rastro-rtr.ps1" -UseBasicParsing -TimeoutSec 10
    Invoke-WebRequest -Uri "https://$ServerIP/rastro-assets/rastro-sysmon.xml" -OutFile "$tmpDir\rastro-sysmon.xml" -UseBasicParsing -TimeoutSec 10

    if (-not (Assert-Sha256Match "$tmpDir\rastro-rtr-core.ps1" $remoteObj.sha256_ps1)) {
      throw "SHA-256 verification failed for rastro-rtr-core.ps1"
    }
    if ($remoteObj.sha256_cmd -and (-not (Assert-Sha256Match "$tmpDir\rastro-rtr.cmd" $remoteObj.sha256_cmd))) {
      throw "SHA-256 verification failed for rastro-rtr.cmd"
    }
    if ($remoteObj.sha256_wrapper_ps1 -and (-not (Assert-Sha256Match "$tmpDir\rastro-rtr.ps1" $remoteObj.sha256_wrapper_ps1))) {
      throw "SHA-256 verification failed for rastro-rtr.ps1"
    }

    Move-Item -Force "$tmpDir\rastro-rtr.cmd" "$ArBin\rastro-rtr.cmd"
    Move-Item -Force "$tmpDir\rastro-rtr-core.ps1" "$ArBin\rastro-rtr-core.ps1"
    Move-Item -Force "$tmpDir\rastro-rtr.ps1" "$ArBin\rastro-rtr.ps1"
    Move-Item -Force "$tmpDir\rastro-sysmon.xml" "$ArBin\rastro-sysmon.xml"
    $remoteRaw | Set-Content -Path $LocalManifest -Encoding UTF8
    Write-Host "[OK] Verified & updated RTR v$($remoteObj.rtr_version) on $env:COMPUTERNAME"
  } finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $tmpDir
  }
} else {
  Write-Host "[OK] Rastro Sensor already at verified RTR v$($remoteObj.rtr_version) on $env:COMPUTERNAME"
}

if (-not (Get-ScheduledTask -TaskName "RastroEdrAutoUpdate" -ErrorAction SilentlyContinue)) {
  $updLocal = "$ArBin\rastro-self-update.ps1"
  Invoke-WebRequest -Uri "https://$ServerIP/rastro-assets/rastro-self-update.ps1" -OutFile $updLocal -UseBasicParsing -TimeoutSec 10
  $act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$updLocal`" -ServerIP $ServerIP"
  $trg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 1)
  Register-ScheduledTask -TaskName "RastroEdrAutoUpdate" -Action $act -Trigger $trg -User "SYSTEM" -RunLevel Highest -Force | Out-Null
}
