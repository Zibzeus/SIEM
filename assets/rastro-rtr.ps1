# Rastro EDR Real Time Response (RTR) Core Engine v2.0.0 (Windows PowerShell)
param([string]$CoreSource = "local")

$ErrorActionPreference = "SilentlyContinue"
$RtrVersion = "2.0.0"

$rawInput = [Console]::In.ReadLine()
if ([string]::IsNullOrWhiteSpace($rawInput)) { exit 0 }

try {
  $msg = $rawInput | ConvertFrom-Json
} catch { exit 0 }

if ($msg.command -and $msg.command -ne "add") { exit 0 }

$rtr = $msg.parameters.alert.data.rtr
if (-not $rtr -and $msg.parameters.extra_args -and $msg.parameters.extra_args.Count -gt 0) {
  try { $rtr = $msg.parameters.extra_args[0] | ConvertFrom-Json } catch {}
}
if (-not $rtr -or -not $rtr.job_id -or -not $rtr.callback_url) { exit 0 }

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class RastroRtrTrustAll : ICertificatePolicy {
    public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest w, int p) { return true; }
}
"@
[System.Net.ServicePointManager]::CertificatePolicy = New-Object RastroRtrTrustAll

$jobId = [string]$rtr.job_id
$sensorId = [string]$rtr.sensor_id
$cbUrl = [string]$rtr.callback_url
$token = [string]$rtr.token
$action = if ($rtr.action) { ([string]$rtr.action).ToLower() } else { "exec" }
$cwd = if ($rtr.cwd -and (Test-Path -LiteralPath $rtr.cwd)) { [string]$rtr.cwd } else { "C:\" }

function Send-RtrCallback($exitCode, $stdout, $stderr, $newCwd, $durMs) {
  if ($stdout.Length -gt 32000) { $stdout = $stdout.Substring(0, 32000) }
  if ($stderr.Length -gt 8000) { $stderr = $stderr.Substring(0, 8000) }
  $body = @{
    job_id = $jobId
    sensor_id = $sensorId
    exit_code = $exitCode
    stdout = $stdout
    stderr = $stderr
    cwd = $newCwd
    rtr_version = $RtrVersion
    core_source = $CoreSource
    duration_ms = [int]$durMs
  } | ConvertTo-Json -Compress
  try {
    Invoke-RestMethod -Uri $cbUrl -Method Post -Headers @{ "X-Rastro-RTR-Token" = $token } -ContentType "application/json" -Body $body -TimeoutSec 10 | Out-Null
  } catch {}
}

if ($action -eq "ping") {
  Send-RtrCallback 0 "PONG hostname=$env:COMPUTERNAME rtr_version=$RtrVersion source=$CoreSource" "" $cwd 1
  exit 0
}

$sw = [System.Diagnostics.Stopwatch]::StartNew()
if ($action -eq "self_update") {
  $srv = if ($rtr.server_ip) { [string]$rtr.server_ip } else { "10.100.31.111" }
  $tmpUpd = "$env:TEMP\rastro-self-update.ps1"
  try {
    Invoke-WebRequest -Uri "https://$srv/rastro-assets/rastro-self-update.ps1" -OutFile $tmpUpd -UseBasicParsing
    $outStr = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $tmpUpd -ServerIP $srv 2>&1 | Out-String
    $sw.Stop()
    Send-RtrCallback 0 $outStr "" $cwd $sw.ElapsedMilliseconds
  } catch {
    $sw.Stop()
    Send-RtrCallback 1 "" $_.Exception.Message $cwd $sw.ElapsedMilliseconds
  }
  exit 0
}

if (-not $rtr.cmd_b64) { exit 0 }
$cmd = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String([string]$rtr.cmd_b64))
$stdout = ""
$stderr = ""
$exitCode = 0
$newCwd = $cwd

try {
  Push-Location -LiteralPath $cwd
  $outObj = Invoke-Expression $cmd 2>&1 | Out-String -Width 240
  $stdout = [string]$outObj
  if ($LASTEXITCODE -ne $null -and $LASTEXITCODE -ne 0) { $exitCode = [int]$LASTEXITCODE }
  $newCwd = (Get-Location).Path
} catch {
  $stderr = $_.Exception.Message
  $exitCode = 1
} finally {
  Pop-Location
}
$sw.Stop()
Send-RtrCallback $exitCode $stdout $stderr $newCwd $sw.ElapsedMilliseconds
