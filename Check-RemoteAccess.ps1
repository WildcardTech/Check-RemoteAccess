<#
.SYNOPSIS
    Audits Windows 11 for built-in remote access settings, third-party RMM tools,
    listening ports, active external connections, inbound firewall rules, and recent RDP logons.
.DESCRIPTION
    Check-RemoteAccess.ps1 performs a read-only security audit across eight key areas:
    1. Built-in RDP & Remote Assistance registry states
    2. Active console and RDP sessions (qwinsta)
    3. Installed/running third-party RMM and remote access services
    4. Common remote access TCP/UDP ports (SSH, RDP, VNC, TeamViewer, WinRM, AnyDesk, RustDesk)
    5. All listening TCP ports mapped to owning processes and executable paths
    6. Active non-loopback established TCP connections
    7. Enabled port-specific inbound Windows Firewall allow rules
    8. Recent RDP logon and reconnection events (Event IDs 21 & 25)
.EXAMPLE
    .\Check-RemoteAccess.ps1
.EXAMPLE
    .\Check-RemoteAccess.ps1 | Out-File -FilePath "$env:USERPROFILE\Desktop\RemoteAccessAudit.txt" -Encoding UTF8
.NOTES
    Requires Administrator privileges for full process paths, firewall rules, and event log access.
#>

#Requires -RunAsAdministrator

$ErrorActionPreference = 'SilentlyContinue'

function Write-SectionHeader {
    param([string]$Title)
    Write-Host "`n============================================================" -ForegroundColor Cyan
    Write-Host " $Title" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
}

# 1. Built-in RDP & Remote Assistance Registry Settings
Write-SectionHeader "1. BUILT-IN RDP & REMOTE ASSISTANCE SETTINGS"

$rdpKey = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name 'fDenyTSConnections'
$rdpStatus = if ($rdpKey.fDenyTSConnections -eq 0) { "ENABLED (Risk)" } else { "Disabled" }

$raKey = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' -Name 'fAllowToGetHelp'
$raStatus = if ($raKey.fAllowToGetHelp -eq 1) { "ENABLED (Risk)" } else { "Disabled" }

[PSCustomObject]@{
    Feature = "Remote Desktop (RDP)"
    Status  = $rdpStatus
},
[PSCustomObject]@{
    Feature = "Remote Assistance"
    Status  = $raStatus
} | Format-Table -AutoSize

# 2. Active RDP / Console Sessions
Write-SectionHeader "2. ACTIVE CONSOLE & REMOTE SESSIONS (qwinsta)"
qwinsta

# 3. Third-Party Remote Access / RMM Services
Write-SectionHeader "3. REMOTE ACCESS & RMM SERVICES"
$rmmPattern = "Remote|TeamViewer|AnyDesk|ScreenConnect|Splashtop|RustDesk|LogMeIn|VNC|BeyondTrust|Bomgar|GoToAssist|DameWare|ZohoAssist|MeshAgent|Atera|NinjaRMM|Datto|ConnectWise"
$services = Get-Service | Where-Object { $_.DisplayName -match $rmmPattern -or $_.Name -match $rmmPattern } |
    Select-Object Status, Name, DisplayName

if ($services) {
    $services | Format-Table -AutoSize
} else {
    Write-Host "No matching remote access services found." -ForegroundColor Green
}

# 4. Common Remote Access Ports Check (TCP & UDP)
Write-SectionHeader "4. COMMON REMOTE ACCESS PORTS (22, 3389, 5900, 5938, 5985-86, 7070, 21115-19)"
$targetPorts = @(22, 3389, 5900, 5938, 5985, 5986, 7070, 21115, 21116, 21117, 21118, 21119)

$tcpHits = Get-NetTCPConnection -State Listen | Where-Object { $targetPorts -contains $_.LocalPort } | ForEach-Object {
    $proc = Get-Process -Id $_.OwningProcess
    [PSCustomObject]@{
        Protocol     = "TCP"
        LocalAddress = $_.LocalAddress
        LocalPort    = $_.LocalPort
        PID          = $_.OwningProcess
        Process      = $proc.ProcessName
        Path         = $proc.Path
    }
}

$udpHits = Get-NetUDPEndpoint | Where-Object { $targetPorts -contains $_.LocalPort } | ForEach-Object {
    $proc = Get-Process -Id $_.OwningProcess
    [PSCustomObject]@{
        Protocol     = "UDP"
        LocalAddress = $_.LocalAddress
        LocalPort    = $_.LocalPort
        PID          = $_.OwningProcess
        Process      = $proc.ProcessName
        Path         = $proc.Path
    }
}

$portHits = @($tcpHits) + @($udpHits)
if ($portHits.Count -gt 0) {
    $portHits | Sort-Object LocalPort | Format-Table -AutoSize
} else {
    Write-Host "None of the standard remote access ports are currently listening." -ForegroundColor Green
}

# 5. All Listening TCP Ports
Write-SectionHeader "5. ALL LISTENING TCP PORTS"
Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess,
    @{Name="Process"; Expression={(Get-Process -Id $_.OwningProcess).ProcessName}},
    @{Name="Path";    Expression={(Get-Process -Id $_.OwningProcess).Path}} |
    Sort-Object LocalPort | Format-Table -AutoSize

# 6. Active External Connections (Established, Non-Loopback)
Write-SectionHeader "6. ACTIVE EXTERNAL CONNECTIONS (ESTABLISHED)"
$established = Get-NetTCPConnection -State Established |
    Where-Object { $_.RemoteAddress -notmatch "^(127\.|::1|0\.0\.0\.0|::)" } |
    Select-Object LocalPort, RemoteAddress, RemotePort, OwningProcess,
        @{Name="Process"; Expression={(Get-Process -Id $_.OwningProcess).ProcessName}} |
    Sort-Object Process, RemoteAddress

if ($established) {
    $established | Format-Table -AutoSize
} else {
    Write-Host "No active non-loopback TCP connections." -ForegroundColor Green
}

# 7. Enabled Inbound Firewall Allow Rules (Specific Ports)
Write-SectionHeader "7. ENABLED INBOUND FIREWALL ALLOW RULES (PORT-SPECIFIC)"
Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow | ForEach-Object {
    $portFilter = $_ | Get-NetFirewallPortFilter
    if ($portFilter.LocalPort -ne "Any") {
        [PSCustomObject]@{
            DisplayName = $_.DisplayName
            Protocol    = $portFilter.Protocol
            LocalPort   = ($portFilter.LocalPort -join ",")
            Profile     = $_.Profile
        }
    }
} | Sort-Object LocalPort | Format-Table -AutoSize

# 8. Recent RDP Logon Events (Last 10 Events - ID 21 & 25)
Write-SectionHeader "8. RECENT RDP LOGON / RECONNECT EVENTS (Event IDs 21 & 25)"
$rdpEvents = Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
    Id      = 21, 25
} -MaxEvents 10

if ($rdpEvents) {
    $rdpEvents | Select-Object TimeCreated, Id, @{Name="Details"; Expression={($_.Message -split "`r?`n")[0..2] -join " | "}} | Format-Table -Wrap -AutoSize
} else {
    Write-Host "No recent RDP logon (Event 21) or reconnect (Event 25) entries found." -ForegroundColor Green
}

Write-Host "`nAudit complete." -ForegroundColor Cyan
