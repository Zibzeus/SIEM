# Rastro EDR Real Time Response (RTR) Thin Wrapper (Windows PowerShell)
# Delegates execution to the verified core responder in shared/ or local active-response/bin/.
param([string]$CoreSource = "")

$ErrorActionPreference = "SilentlyContinue"
$SharedCore = "C:\Program Files (x86)\ossec-agent\shared\rastro-rtr-core.ps1"
$LocalCore = Join-Path $PSScriptRoot "rastro-rtr-core.ps1"

$TargetCore = $null
if (Test-Path -LiteralPath $SharedCore) {
  $TargetCore = $SharedCore
  if (-not $CoreSource) { $CoreSource = "shared" }
} elseif (Test-Path -LiteralPath $LocalCore) {
  $TargetCore = $LocalCore
  if (-not $CoreSource) { $CoreSource = "local" }
}

if (-not $TargetCore) { exit 0 }

$rawInput = [Console]::In.ReadLine()
if ([string]::IsNullOrWhiteSpace($rawInput)) { exit 0 }
$rawInput | & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $TargetCore -CoreSource $CoreSource
exit $LASTEXITCODE
