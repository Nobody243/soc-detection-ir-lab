<#
  setup-endpoint.ps1 - turn this Windows PC into the monitored endpoint of the SOC lab.
  ITC411 Project 4 (simulated Bahria E-8 case study).

  What it does (run it in an ADMINISTRATOR PowerShell window):
    1. Checks the Wazuh server is reachable on the host-only network.
    2. Installs Sysmon (Microsoft Sysinternals) with the SwiftOnSecurity config.
    3. Installs the Wazuh agent, pointed at the Wazuh server.
    4. Tells the agent to also collect Sysmon events and the synthetic portal log.
    5. Starts the agent.

  It is safe to run more than once. To undo: scripts\remove-endpoint.ps1 (or
  "Sysmon64.exe -u" and uninstall "Wazuh Agent" from Windows Settings > Apps).

  Usage:
    powershell -ExecutionPolicy Bypass -File .\setup-endpoint.ps1
    powershell -ExecutionPolicy Bypass -File .\setup-endpoint.ps1 -ManagerIP 192.168.56.101
#>
param(
    [string]$ManagerIP   = "192.168.56.101",
    [string]$AgentVer    = "4.14.11-1",
    [string]$DownloadDir = (Join-Path (Split-Path $PSScriptRoot -Parent) "downloads"),
    [string]$PortalLog   = "C:\SOCLab\logs\bahria-portal.json"
)

$ErrorActionPreference = "Stop"
function Step($msg) { Write-Host "`n== $msg" -ForegroundColor Cyan }
function Ok($msg)   { Write-Host "   OK: $msg" -ForegroundColor Green }

# --- 0. must be admin --------------------------------------------------------
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
          [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw "Run this script in an Administrator PowerShell window." }

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
New-Item -ItemType Directory -Force -Path $DownloadDir | Out-Null

function Get-FileIfMissing($url, $path) {
    if (-not (Test-Path $path)) {
        Write-Host "   downloading $url"
        Invoke-WebRequest -Uri $url -OutFile $path -UseBasicParsing
    }
}
function Assert-Signed($path, $publisher) {
    $sig = Get-AuthenticodeSignature $path
    if ($sig.Status -ne "Valid" -or $sig.SignerCertificate.Subject -notmatch $publisher) {
        throw "Signature check failed for $path (status $($sig.Status)). Not installing it."
    }
    Ok "$(Split-Path $path -Leaf) is signed by $publisher"
}

# --- 1. can we reach the Wazuh server? ---------------------------------------
Step "Checking the Wazuh server at $ManagerIP"
foreach ($port in 1514, 1515) {
    $t = Test-NetConnection $ManagerIP -Port $port -WarningAction SilentlyContinue
    if (-not $t.TcpTestSucceeded) {
        throw "Cannot reach ${ManagerIP}:$port. Is the wazuh-soc VM running, and is VMnet1 set to 192.168.56.0/24?"
    }
}
Ok "ports 1514 and 1515 are reachable"

# --- 2. Sysmon ---------------------------------------------------------------
Step "Installing Sysmon"
$sysZip = Join-Path $DownloadDir "Sysmon.zip"
$sysDir = Join-Path $DownloadDir "Sysmon"
$sysCfg = Join-Path $DownloadDir "sysmonconfig-export.xml"
Get-FileIfMissing "https://download.sysinternals.com/files/Sysmon.zip" $sysZip
Get-FileIfMissing "https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml" $sysCfg
if (-not (Test-Path (Join-Path $sysDir "Sysmon64.exe"))) { Expand-Archive $sysZip -DestinationPath $sysDir -Force }
$sysExe = Join-Path $sysDir "Sysmon64.exe"
Assert-Signed $sysExe "Microsoft"

if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
    & $sysExe -c $sysCfg | Out-Null            # already installed: just refresh the config
    Ok "Sysmon was already installed; configuration refreshed"
} else {
    & $sysExe -accepteula -i $sysCfg | Out-Null
    Ok "Sysmon installed"
}
if ((Get-Service Sysmon64).Status -ne "Running") { throw "Sysmon64 service is not running." }

# --- 3. Wazuh agent ----------------------------------------------------------
Step "Installing the Wazuh agent"
$msi = Join-Path $DownloadDir "wazuh-agent-$AgentVer.msi"
Get-FileIfMissing "https://packages.wazuh.com/4.x/windows/wazuh-agent-$AgentVer.msi" $msi
Assert-Signed $msi "Wazuh"

$agentDir = "C:\Program Files (x86)\ossec-agent"
$conf     = Join-Path $agentDir "ossec.conf"
if (-not (Test-Path $conf)) {
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @(
        "/i", "`"$msi`"", "/q", "WAZUH_MANAGER=$ManagerIP", "WAZUH_AGENT_NAME=$env:COMPUTERNAME")
    if ($p.ExitCode -ne 0) { throw "Wazuh agent installer failed with exit code $($p.ExitCode)." }
    Ok "Wazuh agent installed"
} else {
    Ok "Wazuh agent was already installed"
}

# --- 4. extra log sources ----------------------------------------------------
Step "Adding Sysmon and the synthetic portal log to the agent configuration"
New-Item -ItemType Directory -Force -Path (Split-Path $PortalLog -Parent) | Out-Null
if (-not (Test-Path $PortalLog)) { New-Item -ItemType File -Path $PortalLog | Out-Null }

$marker = "<!-- SOC-LAB additions -->"
$text   = Get-Content $conf -Raw
if ($text -notmatch [regex]::Escape($marker)) {
    Copy-Item $conf "$conf.orig" -Force
    $block = @"

$marker
<ossec_config>
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>$PortalLog</location>
    <log_format>json</log_format>
  </localfile>
</ossec_config>
"@
    Add-Content -Path $conf -Value $block -Encoding UTF8
    Ok "configuration updated (original saved as ossec.conf.orig)"
} else {
    Ok "configuration already contains the lab additions"
}

# --- 5. start ----------------------------------------------------------------
Step "Starting the Wazuh agent"
Restart-Service WazuhSvc
Start-Sleep -Seconds 12
$state = Get-Content (Join-Path $agentDir "wazuh-agent.state") -ErrorAction SilentlyContinue | Select-String "^status"
Write-Host "   service: $((Get-Service WazuhSvc).Status)   agent $state"

Write-Host "`nDone. This PC should appear as an Active agent in the Wazuh dashboard within a minute." -ForegroundColor Green
