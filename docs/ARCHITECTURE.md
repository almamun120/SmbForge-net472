# SmbForge architecture

## Goals
Windows 10/11 SMB management and file-sharing utility. C# / .NET 8 / WPF, x64, elevated, self-contained single-file EXE.
Safety rules enforced in code (not just in the UI):

| Rule | Where it is enforced |
|---|---|
| SMB 1.0 off by default, never enabled silently | `SmbConfigService.SetComponentAsync` refuses SMB1 enables without `acknowledgeSmb1Risk`; UI requires typing `ENABLE SMB1`; Repair and Restore never pass the flag |
| Firewall never disabled | No code path calls `Set-NetFirewallProfile -Enabled False`; only individual rules are toggled; Restore ignores profile on/off state |
| Confirmation before changes | Every ViewModel action calls `IDialogService.Confirm/ConfirmTyped` before invoking a service |
| Success only when verified | Every service re-reads state after writing and returns `OperationResult.Fail` on mismatch |
| Safety backup before bulk changes | Repair and Restore call `IBackupService.CreateAutoBackupAsync` first |
| Lock-out protection | NTFS: SYSTEM/Administrators cannot be reduced or removed; shares: administrative shares cannot be removed |

## Layers
```
UI (WPF, MVVM)            Views.xaml templates  ->  ViewModels  ->  IDialogService / UiState
-------------------------------------------------------------------------------------------
Core.Services             Smb, Share, Permission, AdvancedSharing, NetworkBinding, Repair, Backup, Dashboard, WindowsServiceManager
Core.Infrastructure       PowerShellRunner, ProcessRunner, SystemRegistry, WindowsInfo, RebootTracker, ElevationHelper, OperationResult
Core.Models / Logging     plain data classes, AppLogger (daily file + live event)
```
The UI references Core only through interfaces; Core has no WPF dependency, so it can be unit-tested or reused from a CLI.

## Project structure
```
SmbForge.sln / SmbForge.csproj / app.manifest (requireAdministrator, PerMonitorV2)
App.xaml(.cs)                      composition root (manual DI), global error handlers, elevation check
Core/Infrastructure/*              OperationResult, PsHelpers (safe quoting + JSON readers), PowerShellRunner, ProcessRunner,
                                   SystemRegistry, WindowsInfo, RebootTracker, ElevationHelper
Core/Logging/AppLogger.cs          %ProgramData%\SmbForge\Logs\smbforge-yyyyMMdd.log (30 day retention)
Core/Models/*                      Models.cs, BackupModels.cs
Core/Services/*                    one file per module (see below)
UI/Mvvm, UI/Services, UI/Converters, UI/Dialogs
UI/ViewModels/*                    one ViewModel per page + MainViewModel
UI/Themes/Fluent.xaml              Fluent-style palette, buttons, cards, data grid
UI/Views/Views.xaml                DataTemplate per ViewModel (no code-behind)
```

## Modules and the Windows interfaces they use
| Module | Interfaces |
|---|---|
| SMB Management | `Get/Set-SmbServerConfiguration`, `Get/Set-SmbClientConfiguration`, `Get/Enable/Disable-WindowsOptionalFeature` (SMB1Protocol-Client/-Server, SmbDirect), `sc.exe config` for `mrxsmb10`/`mrxsmb20` + `LanmanWorkstation` dependencies, `Get-NetAdapterRdma` |
| Share Manager | `Get/New/Set/Remove-SmbShare`, `Block-SmbShareAccess` |
| Permission Manager | `Get/Grant/Revoke-SmbShareAccess`, `Get-LocalUser/Group/GroupMember`; NTFS via .NET `DirectorySecurity` (`FileSystemAclExtensions`), SID translation via `NTAccount`/`SecurityIdentifier` |
| Advanced Sharing | `Get/Set-NetFirewallRule -Group` (locale-independent groups `@FirewallAPI.dll,-32752` / `-28502`), `Get/Set-NetConnectionProfile`, `Get/Enable-NetAdapterBinding`, `LanmanServer`/discovery services, Lsa registry value |
| SMB Repair | read-only scan (services, drivers, SMB config, port 445 listener, firewall, bindings, shares); repairs limited to Windows defaults |
| Backup/Restore | JSON document (schema v1); restore builds a diff plan, user ticks steps, each step verified |
| Dashboard | one PowerShell query + registry + `NetworkInterface` + `ServiceController` |

PowerShell runs out-of-process (`powershell.exe -EncodedCommand`, 64-bit) so the EXE has no PowerShell SDK dependency and stays single-file friendly. Output is exchanged as JSON behind a sentinel marker, so stray warnings cannot corrupt parsing. All user-supplied values are inserted through `PsHelpers.Q` (handles typographic quotes that PowerShell treats as quotes).

## Lessons taken from ShareFix
ShareFix (VB.NET console) repairs the `Bind`/`Export`/`Route` values under `HKLM\SYSTEM\CurrentControlSet\Services\{NetBT,LanmanServer,LanmanWorkstation}\Linkage`. When those lose per-adapter entries (Windows upgrades, Hyper-V), shares work on localhost but not on the LAN IP. SmbForge integrates this as the `net.linkage` repair (`NetworkBindingService`) with these changes:
* additive only; ShareFix's optional "clear old values" step wipes all three values and is intentionally not offered
* values are logged before writing, included in backups (`Linkage`), and restorable
* entry lists are generated per service/value; the original appends `NetbiosSmb` entries to the wrong list in several places
* only adapters that exist now (NetBT interface keys intersected with live NICs) are bound; verification re-reads the registry; restart is flagged
