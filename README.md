# SmbForge (.NET Framework 4.7.2 build)

Same application as the .NET 8 build, retargeted to **.NET Framework 4.7.2** (WPF, x64, requires administrator).
Windows 10 1803+ and Windows 11 already include .NET Framework 4.7.2 or later, so nothing needs installing.

## Build
1. Visual Studio 2022 (17.8+) with the ".NET desktop development" workload and the **.NET Framework 4.7.2 targeting pack**.
2. Open `SmbForge.sln` and restore NuGet (only `System.Text.Json` 8.0.5; `System.ServiceProcess` is a framework reference).
3. Run Visual Studio **as Administrator** to debug (the manifest requires elevation).
4. Release: Build > Configuration Manager > Release, or `msbuild SmbForge.sln /p:Configuration=Release`.
   Output folder: `bin\Release\net472\` (SmbForge.exe + a few DLLs + SmbForge.exe.config; copy the whole folder).

## What changed vs the .NET 8 build
| Area | .NET 8 build | .NET Framework 4.7.2 build |
|---|---|---|
| Project | `net8.0-windows`, ServiceController NuGet | `net472`, `System.ServiceProcess` framework reference, `System.Text.Json` NuGet |
| Packaging | self-contained single-file EXE | EXE + DLLs (see below for single file) |
| Folder picker | `OpenFolderDialog` | `UI/Services/FolderPicker.cs` (shell COM dialog, still multi-select) |
| Missing BCL APIs | built in | `Core/Infrastructure/Compat.cs` (`WaitForExitAsync`, `Kill` process tree, `string.Contains(.., StringComparison)`, `IsExternalInit`) |
| Small edits | | no `[..n]` ranges, `Enum.GetValues(typeof)`, sync file IO wrapped in `Task.Run`, entry-assembly path instead of `Environment.ProcessPath` |

All service logic, PowerShell scripts, view models, XAML and safety rules are identical.

## Optional: single-file EXE on .NET Framework
.NET Framework has no built-in single-file publish. Add the NuGet package `Costura.Fody` (5.x) to the project and build Release;
it embeds the DLLs into SmbForge.exe. (Not included by default because it needs a Fody weaver config you may prefer to tune.)

## Test first
Not compiled in the authoring environment. Build it, then try it in a Windows 10/11 VM before using it on a real machine.

## New pages: Printers, Remote Desktop, UPnP & DLNA
| Page | What it manages | Windows interfaces |
|---|---|---|
| **Printers** | list printers, share/unshare with a custom share name, copy `\\PC\Printer` path, clear a stuck print queue (stops the spooler, deletes spool files, restarts, verifies), start the Print Spooler, shows PrintNightmare hardening state | `Get-Printer`, `Set-Printer -Shared/-ShareName`, `Spooler` service, `Point and Print` policy registry (read-only) |
| **Remote Desktop** | turn incoming RDP on/off per firewall profile, require/relax NLA, add/remove users of *Remote Desktop Users* (found by SID, language independent), shows port and service state | `fDenyTSConnections`, `UserAuthentication`, `TermService`, firewall group `@FirewallAPI.dll,-28752`, `Get/Add/Remove-LocalGroupMember` |
| **UPnP & DLNA** | SSDP Discovery and UPnP Device Host services, DLNA media server (Windows Media Player Network Sharing Service), the *Windows Media Player* optional feature, and the media streaming firewall rules per profile | `SSDPSRV`, `upnphost`, `WMPNetworkSvc`, `Get/Enable/Disable-WindowsOptionalFeature`, `Get-NetFirewallServiceFilter` |

Safety rules for the new pages (same philosophy as the rest of the app):
* every change asks for confirmation; opening **Public** profile rules, turning **NLA off** need a typed phrase (`ALLOW PUBLIC`, `TURN OFF NLA`)
* the Windows Firewall is never switched off; only rule groups for the chosen profile change
* Windows **Home** is detected: it cannot accept incoming Remote Desktop, so that toggle is disabled with an explanation
* each change is read back and only reported as successful when verified
* Dashboard gets a "Remote, printing and media" card; Repair checks the Print Spooler; Backups record the related services and RDP registry values (RDP settings are informational and are not auto-restored)

Note: which libraries/devices the DLNA server shares is configured inside Windows Media Player (Stream > More streaming options); this tool manages the service, the Windows feature and the firewall around it.
