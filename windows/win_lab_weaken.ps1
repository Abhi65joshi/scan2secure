<#
.SYNOPSIS
  OPTIONAL. Deliberately misconfigures a LAB Windows virtual machine so the scanner has something to find.
  It refuses to run on a physical computer. Use only on an isolated network, AFTER taking a snapshot.
  Undo by reverting the snapshot, or with .\win_harden.ps1 -All -Apply and then
  .\win_harden.ps1 -Only NET-RDP -Apply (-All leaves RDP on).
.EXAMPLE
  .\win_lab_weaken.ps1 -IUnderstandThisIsALab
.NOTES
  Author: Abhishek Joshi | Copyright (c) 2026 Abhishek Joshi | MIT License
#>
param([switch]$IUnderstandThisIsALab)
if (-not $IUnderstandThisIsALab) { Write-Warning 'Refusing to run without -IUnderstandThisIsALab'; return }

# Safety: never weaken a real (physical) computer.
$cs = Get-CimInstance Win32_ComputerSystem
$hw = "$($cs.Manufacturer) $($cs.Model)"
if ($hw -notmatch 'VMware|VirtualBox|innotek|Virtual Machine|KVM|QEMU|Xen|Parallels|HVM') {
    Write-Warning "This looks like a physical computer ($hw)."
    Write-Warning 'win_lab_weaken.ps1 only runs inside a virtual machine. Nothing was changed.'
    return
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Write-Warning 'Run this from an Administrator PowerShell. Nothing was changed.'; return }
$ErrorActionPreference = 'Stop'      # a step that fails must be reported as failed

function Invoke-Tool([scriptblock]$Command) {
    & $Command | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "exit code $LASTEXITCODE" }
}
function Set-Dword($Path, $Name, $Value) {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}
$steps = [ordered]@{
  'Firewall off'              = { Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled False }
  'SMBv1 on'                  = { Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart -All | Out-Null
                                  Set-SmbServerConfiguration -EnableSMB1Protocol $true -Force }
  'SMB signing optional'      = { Set-SmbServerConfiguration -RequireSecuritySignature $false -Force }
  'RDP on, NLA off'           = { Set-Dword 'HKLM:\System\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections' 0
                                  Set-Dword 'HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication' 0 }
  'WinRM on'                  = { Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null }
  'Guest on'                  = { Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Enable-LocalUser }
  'Weak password/lockout'     = { Invoke-Tool { net accounts /minpwlen:0 /lockoutthreshold:0 } }
  'LLMNR policy removed'      = { Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' 'EnableMulticast' -ErrorAction SilentlyContinue }
  'Script logging off'        = { Remove-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging' -ErrorAction SilentlyContinue }
  'Logon auditing off'        = { Invoke-Tool { auditpol /set /subcategory:"Logon" /success:disable /failure:disable } }
}
foreach ($s in $steps.GetEnumerator()) {
    try { & $s.Value; Write-Host "[x] $($s.Key)" -ForegroundColor Yellow } catch { Write-Host "[!] $($s.Key): $($_.Exception.Message)" -ForegroundColor Red }
}
Write-Host "`nReboot now (Restart-Computer) so SMBv1 loads, then run win_audit.ps1 and scan from the scanner." -ForegroundColor Cyan
