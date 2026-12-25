<#
.SYNOPSIS
  Collects Windows 10/11 security configuration for Scan2Secure (read-only, changes nothing).
  Note: password, lockout and logon-auditing settings are read from English command output; other display
  languages show N/A.
.EXAMPLE
  # Administrator PowerShell on the Windows machine being assessed:
  Set-ExecutionPolicy -Scope Process Bypass -Force
  .\win_audit.ps1 -UploadUrl http://192.168.1.20:8000/1a2b3c4d   # URL printed by 'scan2secure.py receive'
  .\win_audit.ps1 -OutFile C:\audit.json                          # or just save locally
.NOTES
  Author: Abhishek Joshi | Copyright (c) 2026 Abhishek Joshi | MIT License
#>
[CmdletBinding()]
param(
    [string]$OutFile,
    [string]$UploadUrl
)
$ErrorActionPreference = 'SilentlyContinue'

if (-not $OutFile) {
    # The real Desktop folder (OneDrive may have moved it), otherwise the current folder
    $folder = [Environment]::GetFolderPath('Desktop')
    if (-not $folder -or -not (Test-Path $folder)) { $folder = (Get-Location).ProviderPath }
    $OutFile = Join-Path $folder ('audit_{0}.json' -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
}
# .NET resolves relative paths against the folder PowerShell started in (System32 for an admin shell), so use the full path
$OutFile = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)

function Get-Reg([string]$Path, [string]$Name) {
    try { (Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Warning 'Not running as Administrator: some checks will be N/A.' }

$keys = 'Firewall','Defender','LastHotfixDays','LastHotfixId','SMB1Enabled','SMBSigningRequired','UACEnabled',
        'GuestEnabled','MinPasswordLength','LockoutThreshold','RDPEnabled','RDPNLA','AutoRunDisabled',
        'LLMNRDisabled','PSv2Enabled','ScriptBlockLogging','LogonAuditing','BitLockerOn','LocalAdminCount','LocalAdmins'
$r = [ordered]@{}
$os = Get-CimInstance Win32_OperatingSystem
$r.ComputerName = $env:COMPUTERNAME
$r.OSCaption    = $os.Caption
$r.OSBuild      = $os.BuildNumber
$r.CollectedAt  = (Get-Date).ToString('s')
$r.IsAdmin      = $isAdmin
foreach ($k in $keys) { $r[$k] = $null }

Write-Host '[*] Firewall'
$fw = Get-NetFirewallProfile -PolicyStore ActiveStore      # what is really in force, including Group Policy
if (-not $fw) { $fw = Get-NetFirewallProfile }
if ($fw) { $r.Firewall = @($fw | ForEach-Object { [ordered]@{ Name = $_.Name; Enabled = ($_.Enabled -eq 'True') } }) }

Write-Host '[*] Defender';  $mp = Get-MpComputerStatus
if ($mp) {
    $r.Defender = [ordered]@{
        AntivirusEnabled          = [bool]$mp.AntivirusEnabled
        RealTimeProtectionEnabled = [bool]$mp.RealTimeProtectionEnabled
        SignatureAgeDays          = [int]$mp.AntivirusSignatureAge
        TamperProtected           = [bool]$mp.IsTamperProtected
    }
}

Write-Host '[*] Updates'
$hf = @(Get-HotFix | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending)
if ($hf.Count -gt 0) {
    $r.LastHotfixDays = [int]((Get-Date) - $hf[0].InstalledOn).TotalDays
    $r.LastHotfixId   = $hf[0].HotFixID
}

Write-Host '[*] SMB'; $smb = Get-SmbServerConfiguration
if ($smb) { $r.SMB1Enabled = [bool]$smb.EnableSMB1Protocol; $r.SMBSigningRequired = [bool]$smb.RequireSecuritySignature }

Write-Host '[*] Accounts & policy'
$lua = Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
if ($null -ne $lua) { $r.UACEnabled = ($lua -eq 1) }
$guest = Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }
if ($guest) { $r.GuestEnabled = [bool]$guest.Enabled }
foreach ($line in (net accounts 2>$null)) {
    if ($line -match '^Minimum password length:\s*(\d+)') { $r.MinPasswordLength = [int]$Matches[1] }
    if ($line -match '^Lockout threshold:\s*(\S+)') {
        $value = $Matches[1]                             # keep it: the next -match overwrites $Matches
        $r.LockoutThreshold = if ($value -match '^\d+$') { [int]$value } else { 0 }   # "Never" = 0
    }
}
$adm = Get-LocalGroupMember -SID 'S-1-5-32-544'
if ($adm) { $r.LocalAdminCount = @($adm).Count; $r.LocalAdmins = @($adm | ForEach-Object { $_.Name }) }

Write-Host '[*] Remote access'
$deny = Get-Reg 'HKLM:\System\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
if ($null -ne $deny) { $r.RDPEnabled = ($deny -eq 0) }
$nla = Get-Reg 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
if ($null -ne $nla) { $r.RDPNLA = ($nla -eq 1) }

Write-Host '[*] Hardening settings'
$r.AutoRunDisabled    = ((Get-Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun') -eq 255)
$r.LLMNRDisabled      = ((Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast') -eq 0)
$r.ScriptBlockLogging = ((Get-Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging') -eq 1)

if ($isAdmin) {
    $f = Get-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -ErrorVariable problem
    if ($f) { $r.PSv2Enabled = ($f.State -eq 'Enabled') }
    elseif ($problem | Where-Object { $_.Exception.HResult -eq 0x800F080C -or "$_" -match 'is unknown' }) {
        $r.PSv2Enabled = $false                          # "unknown feature": this Windows version no longer contains it
    }
    $ap = auditpol /get /subcategory:"Logon" 2>$null | Out-String
    if ($LASTEXITCODE -eq 0) { $r.LogonAuditing = ($ap -match 'Success and Failure') }
    $bl = Get-BitLockerVolume -MountPoint $env:SystemDrive
    if ($bl) { $r.BitLockerOn = ($bl.ProtectionStatus -eq 'On') }
}

$json = $r | ConvertTo-Json -Depth 5
try {
    [IO.File]::WriteAllText($OutFile, $json, (New-Object Text.UTF8Encoding $false))
    Write-Host "[+] Saved $OutFile" -ForegroundColor Green
} catch {
    Write-Warning "Could not save ${OutFile}: $($_.Exception.Message)"
    if (-not $UploadUrl) { exit 1 }
}

if ($UploadUrl) {
    try {
        Invoke-RestMethod -Uri $UploadUrl -Method Post -Body ([Text.Encoding]::UTF8.GetBytes($json)) -ContentType 'application/json' -ErrorAction Stop | Out-Null
        Write-Host "[+] Uploaded to $UploadUrl" -ForegroundColor Green
    } catch { Write-Warning "Upload failed: $($_.Exception.Message). Copy $OutFile to the scanner manually." }
}
