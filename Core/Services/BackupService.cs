using System.Text.Json.Serialization;

namespace SmbForge.Core.Services;

public interface IBackupService
{
    string AutoBackupFolder { get; }
    Task<OperationResult> CreateBackupAsync(BackupSections sections, string path, string reason, CancellationToken ct = default);
    /// <summary>Creates a timestamped safety backup in the auto-backup folder (used before repairs/restores).</summary>
    Task<OperationResult> CreateAutoBackupAsync(string reason, CancellationToken ct = default);
    Task<BackupDocument> LoadAsync(string path);
    Task<IReadOnlyList<RestoreStep>> BuildRestorePlanAsync(BackupDocument doc, bool includeNtfs, CancellationToken ct = default);
}

public sealed class BackupService : IBackupService
{
    private static readonly string[] ServiceNames =
        { "LanmanServer", "LanmanWorkstation", "FDResPub", "fdPHost", "SSDPSRV", "upnphost", "lmhosts", "Dnscache", "srv2", "mrxsmb20", "Spooler", "TermService", "WMPNetworkSvc" };

    private const string LsaKey = @"SYSTEM\CurrentControlSet\Control\Lsa";
    private const string WorkstationParams = @"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly ISmbConfigService _smb;
    private readonly IShareService _shares;
    private readonly IPermissionService _perm;
    private readonly IAdvancedSharingService _adv;
    private readonly IWindowsServiceManager _svc;
    private readonly INetworkBindingService _bindings;
    private readonly IAppLogger _log;

    public string AutoBackupFolder { get; }

    public BackupService(ISmbConfigService smb, IShareService shares, IPermissionService perm, IAdvancedSharingService adv,
        IWindowsServiceManager svc, INetworkBindingService bindings, IAppLogger log)
    {
        _smb = smb; _shares = shares; _perm = perm; _adv = adv; _svc = svc; _bindings = bindings; _log = log;
        AutoBackupFolder = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SmbForge", "Backups");
    }

    // ------------------------------------------------------------------ create

    public async Task<OperationResult> CreateAutoBackupAsync(string reason, CancellationToken ct = default)
    {
        try
        {
            Directory.CreateDirectory(AutoBackupFolder);
            string file = Path.Combine(AutoBackupFolder, $"auto-{DateTime.Now:yyyyMMdd-HHmmss}.smbbackup.json");
            return await CreateBackupAsync(BackupSections.All, file, reason, ct);
        }
        catch (Exception ex)
        {
            return OperationResult.Fail("The safety backup could not be created.", ex.Message);
        }
    }

    public async Task<OperationResult> CreateBackupAsync(BackupSections sections, string path, string reason, CancellationToken ct = default)
    {
        if (sections == BackupSections.None) return OperationResult.Fail("Select at least one section to back up.");
        try
        {
            _log.Audit("Backup", $"Creating backup '{path}' ({sections}); reason: {reason}");
            var os = WindowsInfo.Detect();
            var doc = new BackupDocument
            {
                AppVersion = typeof(BackupService).Assembly.GetName().Version?.ToString() ?? "1.0",
                CreatedUtc = DateTime.UtcNow,
                MachineName = Environment.MachineName,
                OsDescription = os.Description,
                Reason = reason,
                Sections = Enum.GetValues(typeof(BackupSections)).Cast<BackupSections>()
                    .Where(s => s is not (BackupSections.None or BackupSections.All) && sections.HasFlag(s))
                    .Select(s => s.ToString()).ToList()
            };

            if (sections.HasFlag(BackupSections.SmbConfig)) doc.Smb = await CaptureSmbAsync(ct);
            if (sections.HasFlag(BackupSections.Shares)) doc.Shares = await CaptureSharesAsync(ct);
            if (sections.HasFlag(BackupSections.Firewall))
                doc.Firewall = new FirewallBackup
                {
                    Rules = (await _adv.GetRelatedRulesAsync(ct)).Select(r => new FirewallRuleBackup
                    {
                        Key = r.Key, Name = r.Name, DisplayName = r.DisplayName, Enabled = r.Enabled, Direction = r.Direction, ProfileMask = r.ProfileMask
                    }).ToList(),
                    Profiles = (await _adv.GetFirewallProfilesAsync(ct)).Select(p => new FirewallProfileBackup { Name = p.Name, Enabled = p.Enabled }).ToList()
                };
            if (sections.HasFlag(BackupSections.Services))
                doc.Services = ServiceNames.Select(n => _svc.Query(n)).Where(s => s.Exists)
                    .Select(s => new ServiceBackup { Name = s.Name, StartMode = s.StartMode.ToString(), Running = s.IsRunning }).ToList();
            if (sections.HasFlag(BackupSections.SystemSettings))
            {
                doc.Registry = new Dictionary<string, int?>
                {
                    ["Lsa.LimitBlankPasswordUse"] = SystemRegistry.GetDword(LsaKey, "LimitBlankPasswordUse"),
                    ["Lsa.forceguest"] = SystemRegistry.GetDword(LsaKey, "forceguest"),
                    ["Lsa.everyoneincludesanonymous"] = SystemRegistry.GetDword(LsaKey, "everyoneincludesanonymous"),
                    ["LanmanWorkstation.AllowInsecureGuestAuth"] = SystemRegistry.GetDword(WorkstationParams, "AllowInsecureGuestAuth"),
                    ["TerminalServer.fDenyTSConnections"] = SystemRegistry.GetDword(@"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections"),
                    ["TerminalServer.UserAuthentication"] = SystemRegistry.GetDword(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication")
                };
                doc.Linkage = _bindings.ReadLinkage();
                doc.NetworkProfiles = (await _adv.GetNetworkProfilesAsync(ct)).Select(n => new NetworkProfileBackup
                    { Name = n.Name, InterfaceAlias = n.InterfaceAlias, Category = n.Category }).ToList();
            }

            string? dir = Path.GetDirectoryName(Path.GetFullPath(path));
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            string json = JsonSerializer.Serialize(doc, JsonOptions);
            await Task.Run(() => File.WriteAllText(path, json), ct);

            // Verify by reading it back.
            var check = await LoadAsync(path);
            if (check.CreatedUtc != doc.CreatedUtc) return OperationResult.Fail("The backup file could not be verified after writing.");
            return OperationResult.Ok($"Backup saved: {path}");
        }
        catch (Exception ex)
        {
            _log.Error("Backup", "Backup failed", ex);
            return OperationResult.Fail("The backup could not be created.", ex.Message);
        }
    }

    private async Task<SmbConfigBackup> CaptureSmbAsync(CancellationToken ct)
    {
        var snap = await _smb.GetSnapshotAsync(ct);
        var c = snap.Config;
        return new SmbConfigBackup
        {
            Smb1ServerEnabled = c.Smb1ServerEnabled, Smb2ServerEnabled = c.Smb2ServerEnabled, EncryptData = c.EncryptData,
            RequireSecuritySignature = c.RequireSecuritySignature, EnableSecuritySignature = c.EnableSecuritySignature,
            RejectUnencryptedAccess = c.RejectUnencryptedAccess, AuditSmb1Access = c.AuditSmb1Access,
            ClientRequireSecuritySignature = c.ClientRequireSecuritySignature, ClientEnableSecuritySignature = c.ClientEnableSecuritySignature,
            Components = snap.Components.ToDictionary(x => x.Id, x => x.State.ToString()),
            WorkstationDependencies = (SystemRegistry.GetMultiString(@"SYSTEM\CurrentControlSet\Services\LanmanWorkstation", "DependOnService") ?? Array.Empty<string>()).ToList()
        };
    }

    private async Task<List<ShareBackup>> CaptureSharesAsync(CancellationToken ct)
    {
        var result = new List<ShareBackup>();
        foreach (var s in (await _shares.GetSharesAsync(ct)).Where(x => !x.IsSpecial))
        {
            var access = await _perm.GetShareAccessAsync(s.Name, ct);
            result.Add(new ShareBackup
            {
                Name = s.Name, Path = s.Path, Description = s.Description, ConcurrentUserLimit = s.ConcurrentUserLimit,
                FolderEnumerationMode = s.FolderEnumerationMode, CachingMode = s.CachingMode, EncryptData = s.EncryptData,
                Access = access.Select(a => new ShareAccessBackup { Account = a.AccountName, Sid = a.Sid, Type = a.Type, Right = a.Right.ToString() }).ToList(),
                NtfsSddl = Directory.Exists(s.Path) ? _perm.GetNtfsSddl(s.Path) : null
            });
        }
        return result;
    }

    // ------------------------------------------------------------------ load

    public async Task<BackupDocument> LoadAsync(string path)
    {
        string json = await Task.Run(() => File.ReadAllText(path));
        var doc = JsonSerializer.Deserialize<BackupDocument>(json, JsonOptions)
                  ?? throw new InvalidDataException("The file is empty or not a valid SmbForge backup.");
        if (doc.SchemaVersion != 1) throw new InvalidDataException("Unsupported backup schema version " + doc.SchemaVersion + ".");
        if (doc.CreatedUtc == default) throw new InvalidDataException("The file is not a SmbForge backup (missing creation date).");
        return doc;
    }

    // ------------------------------------------------------------------ restore plan

    private static ShareAccessRight ParseRight(string s) => s switch { "Full" => ShareAccessRight.Full, "Change" => ShareAccessRight.Change, _ => ShareAccessRight.Read };

    private static string AclKey(string? sid, string account, string type, string right) =>
        ((sid ?? account).ToUpperInvariant()) + "|" + type + "|" + right;

    public async Task<IReadOnlyList<RestoreStep>> BuildRestorePlanAsync(BackupDocument doc, bool includeNtfs, CancellationToken ct = default)
    {
        var plan = new List<RestoreStep>();
        if (doc.Smb != null) await PlanSmbAsync(doc.Smb, plan, ct);
        if (doc.Shares != null) await PlanSharesAsync(doc.Shares, includeNtfs, plan, ct);
        if (doc.Firewall != null) await PlanFirewallAsync(doc.Firewall, plan, ct);
        if (doc.Services != null) PlanServices(doc.Services, plan);
        PlanSystemSettings(doc, plan);
        if (doc.NetworkProfiles != null) await PlanNetworkProfilesAsync(doc.NetworkProfiles, plan, ct);
        return plan;
    }

    private async Task PlanSmbAsync(SmbConfigBackup b, List<RestoreStep> plan, CancellationToken ct)
    {
        var cur = await _smb.GetSnapshotAsync(ct);

        foreach (var kv in b.Components)
        {
            var comp = cur.Components.FirstOrDefault(c => c.Id == kv.Key);
            if (comp == null || !comp.Supported) continue;
            bool wantEnabled = kv.Value == "Enabled";
            bool wantDisabled = kv.Value == "Disabled";
            if (!wantEnabled && !wantDisabled) continue;
            if (wantEnabled == comp.IsEnabled) continue;

            string id = comp.Id;
            if (comp.IsSmb1 && wantEnabled)
            {
                plan.Add(new RestoreStep
                {
                    Section = "SMB", Description = $"Enable {comp.Name}", Risk = Severity.Error, Blocked = true,
                    BlockedReason = "Restore never re-enables SMB 1.0. Use the SMB Management page and its explicit confirmation if you really need it."
                });
                continue;
            }
            plan.Add(new RestoreStep
            {
                Section = "SMB",
                Description = $"{(wantEnabled ? "Enable" : "Disable")} {comp.Name}" + (comp.RequiresReboot ? " (restart required)" : ""),
                Risk = wantEnabled ? Severity.Info : (id == SmbComponentIds.Smb2ServerProtocol || id == SmbComponentIds.Smb2ClientDriver ? Severity.Warning : Severity.Ok),
                Apply = () => _smb.SetComponentAsync(id, wantEnabled, false, CancellationToken.None)
            });
        }

        void Opt(string label, bool? want, bool? now, string prop, bool server, bool lowersWhenFalse)
        {
            if (want == null || now == null || want == now) return;
            bool w = want.Value;
            plan.Add(new RestoreStep
            {
                Section = "SMB", Description = $"Set {(server ? "server" : "client")} option {label} to {(w ? "Yes" : "No")}",
                Risk = lowersWhenFalse && !w ? Severity.Warning : Severity.Info,
                Apply = () => server ? _smb.SetServerOptionAsync(prop, w) : _smb.SetClientOptionAsync(prop, w)
            });
        }
        var c = cur.Config;
        Opt("encrypt data", b.EncryptData, c.EncryptData, "EncryptData", true, true);
        Opt("require security signature", b.RequireSecuritySignature, c.RequireSecuritySignature, "RequireSecuritySignature", true, true);
        Opt("enable security signature", b.EnableSecuritySignature, c.EnableSecuritySignature, "EnableSecuritySignature", true, true);
        Opt("reject unencrypted access", b.RejectUnencryptedAccess, c.RejectUnencryptedAccess, "RejectUnencryptedAccess", true, true);
        Opt("audit SMB 1.0 access", b.AuditSmb1Access, c.AuditSmb1Access, "AuditSmb1Access", true, false);
        Opt("require security signature", b.ClientRequireSecuritySignature, c.ClientRequireSecuritySignature, "RequireSecuritySignature", false, true);
        Opt("enable security signature", b.ClientEnableSecuritySignature, c.ClientEnableSecuritySignature, "EnableSecuritySignature", false, true);
    }

    private async Task PlanSharesAsync(List<ShareBackup> backups, bool includeNtfs, List<RestoreStep> plan, CancellationToken ct)
    {
        var current = await _shares.GetSharesAsync(ct);
        foreach (var b in backups)
        {
            var existing = current.FirstOrDefault(s => s.Name.Equals(b.Name, StringComparison.OrdinalIgnoreCase));
            string name = b.Name;

            if (existing == null)
            {
                var def = new ShareDefinition
                {
                    Name = b.Name, Path = b.Path, Description = b.Description, Hidden = b.Name.EndsWith("$"),
                    ConcurrentUserLimit = (int)b.ConcurrentUserLimit,
                    AccessBasedEnumeration = b.FolderEnumerationMode == "AccessBased", CachingMode = b.CachingMode, EncryptData = b.EncryptData,
                    Permissions = b.Access.Select(a => new ShareAccessEntry
                        { AccountName = a.Sid != null ? PermissionService.SidToName(a.Sid) : a.Account, Sid = a.Sid, Type = a.Type, Right = ParseRight(a.Right) }).ToList()
                };
                string? problem = _shares.ValidateDefinition(def, true, current);
                plan.Add(new RestoreStep
                {
                    Section = "Shares", Description = $"Re-create share '{name}' -> {b.Path} ({b.Access.Count} permission entries)",
                    Risk = Severity.Warning, Blocked = problem != null, BlockedReason = problem,
                    Apply = problem == null ? () => _shares.CreateShareAsync(def) : null
                });
            }
            else if (!existing.Path.TrimEnd('\\').Equals(b.Path.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            {
                plan.Add(new RestoreStep
                {
                    Section = "Shares", Description = $"Share '{name}' exists but points to {existing.Path} (backup: {b.Path})", Risk = Severity.Warning,
                    Blocked = true, BlockedReason = "A share path cannot be changed. Remove the share first if you want the backed-up path."
                });
            }
            else
            {
                // properties
                bool propsDiffer = existing.Description != b.Description || existing.ConcurrentUserLimit != b.ConcurrentUserLimit
                    || existing.FolderEnumerationMode != b.FolderEnumerationMode || existing.CachingMode != b.CachingMode || existing.EncryptData != b.EncryptData;
                if (propsDiffer)
                {
                    var def = new ShareDefinition
                    {
                        Name = b.Name, Path = b.Path, Description = b.Description, Hidden = b.Name.EndsWith("$"),
                        ConcurrentUserLimit = (int)b.ConcurrentUserLimit, AccessBasedEnumeration = b.FolderEnumerationMode == "AccessBased",
                        CachingMode = b.CachingMode, EncryptData = b.EncryptData
                    };
                    plan.Add(new RestoreStep { Section = "Shares", Description = $"Restore settings of share '{name}'", Risk = Severity.Info, Apply = () => _shares.UpdateShareAsync(def) });
                }

                // share ACL
                var nowAcl = await _perm.GetShareAccessAsync(name, ct);
                var nowKeys = nowAcl.Select(a => AclKey(a.Sid, a.AccountName, a.Type, a.Right.ToString())).ToHashSet();
                var wantKeys = b.Access.Select(a => AclKey(a.Sid, a.Account, a.Type, a.Right)).ToHashSet();
                if (!nowKeys.SetEquals(wantKeys) && b.Access.Count > 0)
                {
                    var entries = b.Access.Select(a => new ShareAccessEntry
                        { AccountName = a.Sid != null ? PermissionService.SidToName(a.Sid) : a.Account, Sid = a.Sid, Type = a.Type, Right = ParseRight(a.Right) }).ToList();
                    plan.Add(new RestoreStep
                    {
                        Section = "Permissions", Description = $"Restore share permissions of '{name}' ({entries.Count} entries)",
                        Risk = Severity.Warning, Apply = () => _perm.ReplaceShareAccessAsync(name, entries)
                    });
                }
            }

            if (includeNtfs && b.NtfsSddl != null && Directory.Exists(b.Path))
            {
                string? nowSddl = _perm.GetNtfsSddl(b.Path);
                if (!string.Equals(nowSddl, b.NtfsSddl, StringComparison.OrdinalIgnoreCase))
                {
                    string path = b.Path, sddl = b.NtfsSddl;
                    plan.Add(new RestoreStep
                    {
                        Section = "NTFS", Description = $"Overwrite the NTFS permissions of '{path}' with the backed-up ACL",
                        Risk = Severity.Warning, Apply = () => Task.FromResult(_perm.SetNtfsSddl(path, sddl))
                    });
                }
            }
        }
    }

    private async Task PlanFirewallAsync(FirewallBackup fb, List<RestoreStep> plan, CancellationToken ct)
    {
        var now = (await _adv.GetRelatedRulesAsync(ct)).ToDictionary(r => r.Name, r => r, StringComparer.OrdinalIgnoreCase);
        foreach (var grp in fb.Rules.GroupBy(r => r.Key))
        {
            var diffs = grp.Where(r => now.TryGetValue(r.Name, out var c) && c.Enabled != r.Enabled).ToList();
            if (diffs.Count == 0) continue;
            string label = grp.Key == "ND" ? "Network Discovery" : "File and Printer Sharing";
            bool opensPublic = diffs.Any(d => d.Enabled && ((d.ProfileMask & 4) != 0 || d.ProfileMask == 0));
            plan.Add(new RestoreStep
            {
                Section = "Firewall",
                Description = $"Restore {diffs.Count} {label} firewall rule(s) ({diffs.Count(d => d.Enabled)} to enabled, {diffs.Count(d => !d.Enabled)} to disabled)",
                Risk = opensPublic ? Severity.Warning : Severity.Info,
                Apply = async () =>
                {
                    var failures = new List<string>();
                    foreach (var r in diffs)
                    {
                        var res = await _adv.SetFirewallRuleEnabledAsync(r.Name, r.Enabled);
                        if (!res.Success) failures.Add(r.DisplayName + ": " + res.Message);
                    }
                    return failures.Count == 0
                        ? OperationResult.Ok($"{diffs.Count} {label} rule(s) restored.")
                        : OperationResult.Fail($"{failures.Count} of {diffs.Count} rule(s) failed.", string.Join(" | ", failures));
                }
            });
        }
        // The firewall profile on/off state is intentionally never restored (restoring "off" would disable the firewall).
    }

    private void PlanServices(List<ServiceBackup> services, List<RestoreStep> plan)
    {
        foreach (var b in services)
        {
            var now = _svc.Query(b.Name);
            if (!now.Exists) continue;
            if (!Enum.TryParse<StartMode>(b.StartMode, out var mode)) continue;
            bool modeDiffers = now.StartMode != mode;
            bool needStart = b.Running && !now.IsRunning && mode != StartMode.Disabled;
            if (!modeDiffers && !needStart) continue;
            string name = b.Name;
            plan.Add(new RestoreStep
            {
                Section = "Services",
                Description = $"Service '{name}': " + (modeDiffers ? $"startup {now.StartText} -> {mode}" : "") + (needStart ? (modeDiffers ? ", " : "") + "start it" : ""),
                Risk = mode == StartMode.Disabled ? Severity.Warning : Severity.Info,
                Apply = async () =>
                {
                    if (modeDiffers)
                    {
                        var r = await _svc.SetStartModeAsync(name, mode);
                        if (!r.Success) return r;
                    }
                    return needStart ? await _svc.StartAsync(name) : OperationResult.Ok($"Service '{name}' restored.");
                }
            });
        }
    }

    private void PlanSystemSettings(BackupDocument doc, List<RestoreStep> plan)
    {
        if (doc.Registry != null && doc.Registry.TryGetValue("Lsa.LimitBlankPasswordUse", out var want) && want != null)
        {
            int? now = SystemRegistry.GetDword(LsaKey, "LimitBlankPasswordUse");
            if ((now ?? 1) != want)
            {
                bool enable = want != 0;
                plan.Add(new RestoreStep
                {
                    Section = "Sharing", Description = $"Password protected sharing -> {(enable ? "ON" : "OFF")}",
                    Risk = enable ? Severity.Info : Severity.Warning,
                    Apply = () => _adv.SetPasswordProtectedSharingAsync(enable)
                });
            }
        }

        if (doc.Linkage != null)
        {
            var nowLink = _bindings.ReadLinkage();
            foreach (var kv in doc.Linkage)
            {
                if (nowLink.TryGetValue(kv.Key, out var cur) && cur.SequenceEqual(kv.Value, StringComparer.Ordinal)) continue;
                string key = kv.Key; string[] values = kv.Value;
                plan.Add(new RestoreStep
                {
                    Section = "Bindings", Description = $"Restore network binding value {key} ({values.Length} entries; restart required)",
                    Risk = Severity.Warning, Apply = () => Task.FromResult(_bindings.WriteLinkage(key, values))
                });
            }
        }
    }

    private async Task PlanNetworkProfilesAsync(List<NetworkProfileBackup> backups, List<RestoreStep> plan, CancellationToken ct)
    {
        var now = await _adv.GetNetworkProfilesAsync(ct);
        foreach (var b in backups)
        {
            var cur = now.FirstOrDefault(n => n.InterfaceAlias == b.InterfaceAlias && n.Name == b.Name);
            if (cur == null || cur.Category == b.Category) continue;
            if (b.Category is not ("Private" or "Public")) continue;
            int index = cur.InterfaceIndex; string cat = b.Category;
            plan.Add(new RestoreStep
            {
                Section = "Network", Description = $"Network '{b.Name}' ({b.InterfaceAlias}): {cur.Category} -> {cat}",
                Risk = cat == "Private" ? Severity.Warning : Severity.Info,
                Apply = () => _adv.SetNetworkCategoryAsync(index, cat)
            });
        }
    }
}
