# Check-RemoteAccess

A lightweight, read-only PowerShell security audit script for Windows 11 that inspects built-in remote access features, third-party RMM agents, listening network ports, active external connections, inbound firewall exceptions, and recent RDP session history.

## What It Checks

1. **Built-in RDP & Remote Assistance Settings** — Queries the Windows Registry (`fDenyTSConnections` and `fAllowToGetHelp`) to verify whether RDP or Remote Assistance is enabled.
2. **Active Console & Remote Sessions** — Runs `qwinsta` to list active local console and `rdp-tcp` sessions.
3. **Third-Party Remote Access & RMM Services** — Scans Windows services for common remote support tools (TeamViewer, AnyDesk, ScreenConnect, Splashtop, RustDesk, LogMeIn, VNC, BeyondTrust, MeshAgent, NinjaRMM, Datto, etc.).
4. **Common Remote Access Ports (TCP & UDP)** — Checks whether standard remote management ports (`22`, `3389`, `5900`, `5938`, `5985`, `5986`, `7070`, `21115–21119`) are actively listening and resolves their owning PIDs and executable paths.
5. **All Listening TCP Ports** — Lists every listening TCP socket mapped to its process name and full binary path.
6. **Active External Connections** — Filters `Established` TCP connections (excluding loopback) to highlight live outbound or inbound remote sessions.
7. **Inbound Firewall Allow Rules** — Lists enabled inbound Windows Defender Firewall rules that explicitly permit traffic on specific ports.
8. **Recent RDP Logon Events** — Queries `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational` for the 10 most recent **Event ID 21** (session logon) and **Event ID 25** (session reconnection) entries.

## Prerequisites

- **OS:** Windows 10 / Windows 11
- **PowerShell:** Windows PowerShell 5.1 or PowerShell 7+
- **Privileges:** Must be run as **Administrator** (`#Requires -RunAsAdministrator`) to resolve executable paths, enumerate firewall port filters, and read TerminalServices operational logs.

## Usage

1. Open **Windows Terminal** or **PowerShell** as **Administrator**.
2. Navigate to the folder containing `Check-RemoteAccess.ps1` and run:

```powershell
.\Check-RemoteAccess.ps1
```

### Bypass Execution Policy (Single Session)

If script execution is restricted on the target system, allow it for the current PowerShell session only:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\Check-RemoteAccess.ps1
```

### Export Results to a Text Report

```powershell
.\Check-RemoteAccess.ps1 | Out-File -FilePath "$env:USERPROFILE\Desktop\RemoteAccessAudit.txt" -Encoding UTF8
```

## Disclaimer

This script performs **read-only** diagnostic queries and does not modify system settings, firewall rules, or running services. Always test administrative scripts in a controlled environment and verify findings before terminating processes or removing software.

## License

Licensed under the [MIT License](LICENSE).
