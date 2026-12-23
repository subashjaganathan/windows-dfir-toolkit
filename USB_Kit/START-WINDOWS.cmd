@echo off
rem Starts the USB kit. Uses the PowerShell that belongs to Windows, never one found elsewhere.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Kit\Start-Hawk.ps1" %*
if errorlevel 1 pause
