# Virtus EDR Real Time Response (RTR) Windows Active Response Handler
$ErrorActionPreference = "SilentlyContinue"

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
if (-not $rtr -or -not $rtr.job_id -or -not $rtr.cmd_b64 -or -not $rtr.callback_url) { exit 0 }

$jobId = [string]$rtr.job_id
$cbUrl = [string]$rtr.callback_url
$token = [string]$rtr.token
$cwd = if ($rtr.cwd -and (Test-Path -LiteralPath $rtr.cwd)) { [string]$rtr.cwd } else { "C:\" }
$cmd = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String([string]$rtr.cmd_b64))

$sw = [System.Diagnostics.Stopwatch]::StartNew()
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

if ($stdout.Length -gt 32000) { $stdout = $stdout.Substring(0, 32000) }
if ($stderr.Length -gt 8000) { $stderr = $stderr.Substring(0, 8000) }

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class VirtusRtrTrustAll : ICertificatePolicy {
    public bool CheckValidationResult(ServicePoint s, X509Certificate c, WebRequest w, int p) { return true; }
}
"@
[System.Net.ServicePointManager]::CertificatePolicy = New-Object VirtusRtrTrustAll

$body = @{
  job_id = $jobId
  exit_code = $exitCode
  stdout = $stdout
  stderr = $stderr
  cwd = $newCwd
  duration_ms = [int]$sw.ElapsedMilliseconds
} | ConvertTo-Json -Compress

try {
  Invoke-RestMethod -Uri $cbUrl -Method Post -Headers @{ "X-Virtus-RTR-Token" = $token } -ContentType "application/json" -Body $body -TimeoutSec 10 | Out-Null
} catch {}
