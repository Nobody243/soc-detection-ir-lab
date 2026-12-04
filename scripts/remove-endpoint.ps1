<#
  remove-endpoint.ps1 - undo setup-endpoint.ps1 (run in an ADMINISTRATOR PowerShell window).
  Removes the Wazuh agent and Sysmon from this PC. The C:\SOCLab folder is left in place.
#>
$ErrorActionPreference = "Stop"
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
          [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw "Run this script in an Administrator PowerShell window." }

$agent = Get-CimInstance Win32_Product -Filter "Name='Wazuh Agent'" -ErrorAction SilentlyContinue
if ($agent) {
    Start-Process msiexec.exe -Wait -ArgumentList @("/x", $agent.IdentifyingNumber, "/q")
    Write-Host "Wazuh agent removed."
} else { Write-Host "Wazuh agent not installed." }

$sysmon = Join-Path (Split-Path $PSScriptRoot -Parent) "downloads\Sysmon\Sysmon64.exe"
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
    & $sysmon -u force | Out-Null
    Write-Host "Sysmon removed."
} else { Write-Host "Sysmon not installed." }
