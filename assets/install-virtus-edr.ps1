<#
.SYNOPSIS
  Virtus EDR Sensor Installer for Windows (Agent + Sysmon + 4688/PowerShell Command Capture)
#>
param(
  [string]$ServerIP = "10.100.31.111",
  [string]$SensorName = $env:COMPUTERNAME,
  [string]$Group = "default",
  [switch]$SkipSysmon
)

$ErrorActionPreference = "Stop"
Write-Host "=== Virtus EDR Windows Sensor Deployment ===" -ForegroundColor Cyan
Write-Host "Target SIEM: $ServerIP | Sensor Name: $SensorName | Group: $Group"

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Add-Type @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public class TrustAllCertsPolicy : ICertificatePolicy {
    public bool CheckValidationResult(ServicePoint srvPoint, X509Certificate certificate, WebRequest request, int certificateProblem) { return true; }
}
"@
[System.Net.ServicePointManager]::CertificatePolicy = New-Object TrustAllCertsPolicy

$TmpDir = "$env:TEMP\virtus-edr-setup"
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

# 1. Install Endpoint Agent (4.14.10)
$MsiPath = "$TmpDir\virtus-edr-sensor.msi"
$MsiUrl = "https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.10-1.msi"
Write-Host "[1/4] Downloading Virtus EDR MSI package..."
Invoke-WebRequest -Uri $MsiUrl -OutFile $MsiPath -UseBasicParsing

Write-Host "[2/4] Installing & enrolling sensor to $ServerIP..."
$ArgsList = "/i `"$MsiPath`" /q WAZUH_MANAGER=`"$ServerIP`" WAZUH_AGENT_NAME=`"$SensorName`" WAZUH_AGENT_GROUP=`"$Group`" WAZUH_REGISTRATION_SERVER=`"$ServerIP`""
Start-Process msiexec.exe -ArgumentList $ArgsList -Wait

# 2. Enable Windows 4688 CommandLine Auditing & PowerShell ScriptBlock Logging (4104)
Write-Host "[3/4] Enabling Process Command-Line (4688) & PowerShell ScriptBlock (4104) telemetry..."
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable | Out-Null
New-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Name "ProcessCreationIncludeCmdLine_Enabled" -Type DWord -Value 1
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -Type DWord -Value 1

# 3. Install Sysmon64 + Virtus Low-Noise XML
if (-not $SkipSysmon) {
  Write-Host "[4/4] Installing Sysmon64 with Virtus EDR Command-Line & IOA config..."
  $SysmonZip = "$TmpDir\Sysmon64.exe"
  $SysmonCfg = "$TmpDir\virtus-sysmon.xml"
  try {
    Invoke-WebRequest -Uri "https://live.sysinternals.com/Sysmon64.exe" -OutFile $SysmonZip -UseBasicParsing
    Invoke-WebRequest -Uri "https://$ServerIP/virtus-assets/virtus-sysmon.xml" -OutFile $SysmonCfg -UseBasicParsing
    if (Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue) {
      & $SysmonZip -c $SysmonCfg | Out-Null
    } else {
      & $SysmonZip -accepteula -i $SysmonCfg | Out-Null
    }
  } catch {
    Write-Warning "Sysmon download skipped ($_); Windows 4688 + PowerShell 4104 remain active."
  }
}

# 4. Install Virtus RTR Remote Response Responder + Hourly Auto-Updater
$ArBin = "C:\Program Files (x86)\ossec-agent\active-response\bin"
if (Test-Path $ArBin) {
  try {
    Invoke-WebRequest -Uri "https://$ServerIP/virtus-assets/virtus-rtr.cmd" -OutFile "$ArBin\virtus-rtr.cmd" -UseBasicParsing
    Invoke-WebRequest -Uri "https://$ServerIP/virtus-assets/virtus-rtr-core.ps1" -OutFile "$ArBin\virtus-rtr-core.ps1" -UseBasicParsing
    Invoke-WebRequest -Uri "https://$ServerIP/virtus-assets/virtus-rtr.ps1" -OutFile "$ArBin\virtus-rtr.ps1" -UseBasicParsing
    Invoke-WebRequest -Uri "https://$ServerIP/virtus-assets/virtus-self-update.ps1" -OutFile "$ArBin\virtus-self-update.ps1" -UseBasicParsing
    Invoke-WebRequest -Uri "https://$ServerIP/virtus-assets/virtus-rtr-manifest.json" -OutFile "$ArBin\virtus-rtr-manifest.json" -UseBasicParsing
    $act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$ArBin\virtus-self-update.ps1`" -ServerIP $ServerIP"
    $trg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 1)
    Register-ScheduledTask -TaskName "VirtusEdrAutoUpdate" -Action $act -Trigger $trg -User "SYSTEM" -RunLevel Highest -Force | Out-Null
  } catch {
    Write-Warning "Virtus RTR responder setup skipped ($_)"
  }
}

# 5. Start Sensor Service
NET START WazuhSvc 2>$null | Out-Null
Restart-Service -Name WazuhSvc -ErrorAction SilentlyContinue
Write-Host "[OK] Virtus EDR Sensor '$SensorName' active and streaming command telemetry to $ServerIP!" -ForegroundColor Green
