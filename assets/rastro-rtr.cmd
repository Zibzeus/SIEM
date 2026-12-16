@echo off
if exist "%~dp0..\..\shared\rastro-rtr-core.ps1" (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\..\shared\rastro-rtr-core.ps1" -CoreSource shared
) else if exist "%~dp0rastro-rtr-core.ps1" (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0rastro-rtr-core.ps1" -CoreSource local
) else (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0rastro-rtr.ps1"
)
