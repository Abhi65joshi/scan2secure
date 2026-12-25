<#
.SYNOPSIS
  Applies Scan2Secure mitigations on Windows 10/11. Dry-run unless -Apply is given.
  With -Apply a System Restore point is created first (skip with -NoRestorePoint).
.EXAMPLE
  .\win_harden.ps1                                   # list available fixes
  .\win_harden.ps1 -Only HOST-FW,NET-SMB1            # preview
  .\win_harden.ps1 -Only HOST-FW,NET-SMB1 -Apply     # apply (Administrator)
  .\win_harden.ps1 -All -Apply                       # every fix except disabling RDP
  On a virtual machine you can additionally take a snapshot first.
.NOTES
  Author: Abhishek Joshi | Copyright (c) 2026 Abhishek Joshi | MIT License
#>
[CmdletBinding()]
param([string[]]$Only, [switch]$All, [switch]$Apply, [switch]$NoRestorePoint)
$ErrorActionPreference = 'Stop'      # a fix that fails must be reported as failed, not as done

function Invoke-Tool([scriptblock]$Command) {      # net.exe and auditpol.exe report failure only through the exit code
    & $Command | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "exit code $LASTEXITCODE" }
}

function New-VerifiedRestorePoint {
    # Checkpoint-Computer only warns, without an error, when Windows skips the restore point (one per 24 hours by
    # default), so compare the newest restore point before and after.
    $newest = { (Get-ComputerRestorePoint -ErrorAction SilentlyContinue | Measure-Object -Property SequenceNumber -Maximum).Maximum }
    Enable-ComputerRestore -Drive "$env:SystemDrive\"
    $old = & $newest
    Checkpoint-Computer -Description 'Scan2Secure - before hardening' -RestorePointType MODIFY_SETTINGS -WarningAction SilentlyContinue
    $new = & $newest
    if (-not $new -or $new -le $old) { throw 'Windows skipped it (by default it allows one restore point per 24 hours).' }
}

function Set-Dword([string]$Path, [string]$Name, [int]$Value) {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

$smb1 = { Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force
          Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -ErrorAction SilentlyContinue | Out-Null }
$smbsign = { Set-SmbServerConfiguration -RequireSecuritySignature $true -EnableSecuritySignature $true -Force }
$nla  = { Set-Dword 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication' 1 }

$Fixes = [ordered]@{
  'NET-MS17010'  = @{ D = 'Disable SMBv1 (removes EternalBlue path) - ALSO install Windows updates'; A = $smb1; Reboot = $true }
  'NET-SMB1'     = @{ D = 'Disable SMBv1 server + feature'; A = $smb1; Reboot = $true }
  'HOST-SMB1'    = @{ D = 'Disable SMBv1 server + feature'; A = $smb1; Reboot = $true }
  'NET-SMBSIGN'  = @{ D = 'Require SMB signing'; A = $smbsign }
  'HOST-SMBSIGN' = @{ D = 'Require SMB signing'; A = $smbsign }
  'NET-RDP-NLA'  = @{ D = 'Require NLA for RDP'; A = $nla }
  'HOST-RDP-NLA' = @{ D = 'Require NLA for RDP'; A = $nla }
  'NET-RDP'      = @{ D = 'Disable RDP and its firewall rules'; A = {
                        Set-Dword 'HKLM:\System\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections' 1
                        Disable-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue } }
  'NET-WINRM-HTTP' = @{ D = 'Disable WinRM / PS Remoting'; A = {
                        Disable-PSRemoting -Force -WarningAction SilentlyContinue
                        Stop-Service WinRM -Force; Set-Service WinRM -StartupType Disabled } }
  'NET-NETBIOS'  = @{ D = 'Disable NetBIOS over TCP/IP on all adapters'; A = {
                        Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=true' |
                          Invoke-CimMethod -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 } | Out-Null } }
  'HOST-FW'      = @{ D = 'Enable Windows Firewall (all profiles)'; A = { Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True } }
  'HOST-AV'      = @{ D = 'Turn Defender real-time protection on'; A = { Set-MpPreference -DisableRealtimeMonitoring $false } }
  'HOST-AVSIG'   = @{ D = 'Update Defender signatures'; A = { Update-MpSignature } }
  'HOST-UAC'     = @{ D = 'Enable UAC'; A = { Set-Dword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA' 1 }; Reboot = $true }
  'HOST-GUEST'   = @{ D = 'Disable Guest account'; A = { Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Disable-LocalUser } }
  'HOST-PWLEN'   = @{ D = 'Minimum password length 12'; A = { Invoke-Tool { net accounts /minpwlen:12 } } }
  'HOST-LOCKOUT' = @{ D = 'Lockout after 5 bad attempts for 15 min'; A = { Invoke-Tool { net accounts /lockoutthreshold:5 /lockoutduration:15 /lockoutwindow:15 } } }
  'HOST-LLMNR'   = @{ D = 'Disable LLMNR'; A = { Set-Dword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' 0 } }
  'HOST-AUTORUN' = @{ D = 'Disable AutoRun on all drives'; A = { Set-Dword 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun' 255 } }
  'HOST-PS2'     = @{ D = 'Remove PowerShell v2 engine'; A = { Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart | Out-Null } }
  'HOST-PSLOG'   = @{ D = 'Enable PowerShell script block logging (Event 4104)'; A = { Set-Dword 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' 1 } }
  'HOST-AUDIT'   = @{ D = 'Audit logon success + failure (Events 4624/4625)'; A = { Invoke-Tool { auditpol /set /subcategory:"Logon" /success:enable /failure:enable } } }
}

if (-not $Only -and -not $All) {
    Write-Host "Available automated fixes:`n"
    $Fixes.GetEnumerator() | ForEach-Object { '  {0,-15} {1}' -f $_.Key, $_.Value.D }
    Write-Host "`nUse -Only ID1,ID2 [-Apply] or -All [-Apply]."
    return
}

$ids = if ($Only) { $Only | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToUpper() } | Where-Object { $_ } }
       else { $Fixes.Keys | Where-Object { $_ -ne 'NET-RDP' } }
$ids = $ids | Select-Object -Unique

if ($Apply) {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) { throw 'Run this from an Administrator PowerShell.' }
    if (-not $NoRestorePoint) {
        try {
            New-VerifiedRestorePoint
            Write-Host '[+] System Restore point created (undo: rstrui.exe)' -ForegroundColor Green
        } catch {
            Write-Warning "No new restore point: $($_.Exception.Message)"
            Write-Warning 'Continue only if you have a recent restore point or another backup.'
            $ans = Read-Host 'Continue without a new restore point? (y/N)'
            if ($ans -notmatch '^[yY]') { Write-Host 'Aborted. Nothing changed.'; return }
        }
    }
}

$done = @{}; $needReboot = $false
foreach ($id in $ids) {
    if (-not $Fixes.Contains($id)) { Write-Host "[-] $id : no automated fix - follow the manual steps in the report" -ForegroundColor Yellow; continue }
    $f = $Fixes[$id]
    if ($done.ContainsKey($f.D)) { continue }           # same fix already applied via another ID
    $done[$f.D] = $true
    if (-not $Apply) { Write-Host "[dry-run] $id : $($f.D)"; continue }
    try {
        & $f.A
        Write-Host "[+] $id : $($f.D)" -ForegroundColor Green
        if ($f.Reboot) { $needReboot = $true }
    } catch { Write-Host "[!] $id failed: $($_.Exception.Message)" -ForegroundColor Red }
}
if (-not $Apply) { Write-Host "`nNothing changed. Add -Apply to make these changes." }
elseif ($needReboot) { Write-Host "`nReboot required for some changes: Restart-Computer" -ForegroundColor Cyan }
if ($ids -contains 'HOST-AV') { Write-Host 'Note: if Tamper Protection blocks HOST-AV, turn real-time protection on in Windows Security.' }
