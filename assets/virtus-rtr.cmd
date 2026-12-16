@echo off
if exist "%~dp0..\..\shared\virtus-rtr-core.ps1" (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0..\..\shared\virtus-rtr-core.ps1" -CoreSource shared
) else if exist "%~dp0virtus-rtr-core.ps1" (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0virtus-rtr-core.ps1" -CoreSource local
) else (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0virtus-rtr.ps1"
)
