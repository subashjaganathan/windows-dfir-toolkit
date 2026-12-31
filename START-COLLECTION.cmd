@echo off
rem Opens the collection window. Uses the PowerShell that belongs to Windows, never one found elsewhere.
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0USB_Kit\Start-Hawk.ps1" %*
if errorlevel 1 pause
