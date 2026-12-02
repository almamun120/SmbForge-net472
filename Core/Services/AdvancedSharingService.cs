using System.Text;

namespace SmbForge.Core.Services;

public interface IAdvancedSharingService
{
    Task<AdvancedSharingSnapshot> GetSnapshotAsync(string profile, CancellationToken ct = default);
    Task<IReadOnlyList<FirewallRuleInfo>> GetRelatedRulesAsync(CancellationToken ct = default);
    Task<IReadOnlyList<FirewallProfileInfo>> GetFirewallProfilesAsync(CancellationToken ct = default);
    Task<IReadOnlyList<NetworkProfileInfo>> GetNetworkProfilesAsync(CancellationToken ct = default);

    Task<OperationResult> SetNetworkDiscoveryAsync(string profile, bool enable, CancellationToken ct = default);
    Task<OperationResult> SetFilePrinterSharingAsync(string profile, bool enable, CancellationToken ct = default);
    Task<OperationResult> SetPublicFolderSharingAsync(bool enable, ShareAccessRight right, CancellationToken ct = default);
    Task<OperationResult> SetPasswordProtectedSharingAsync(bool enable, CancellationToken ct = default);
    Task<OperationResult> SetNetworkCategoryAsync(int interfaceIndex, string category, CancellationToken ct = default);
    /// <summary>Enables/disables the rules of one firewall rule group for one profile (never touches the firewall on/off state).</summary>
    Task<OperationResult> SetRuleGroupAsync(string group, string profile, bool enable, string label, CancellationToken ct = default);
    Task<OperationResult> SetFirewallRuleEnabledAsync(string ruleName, bool enable, CancellationToken ct = default);
}

/// <summary>
/// Manages the Windows "Advanced sharing settings" equivalents using supported cmdlets only.
/// It enables/disables individual firewall rule groups; it NEVER turns the Windows Firewall off.
/// </summary>
public sealed class AdvancedSharingService : IAdvancedSharingService
{
    // Locale-independent firewall group identifiers (the display names are localized).
    public const string NetworkDiscoveryGroup = "@FirewallAPI.dll,-32752";
    public const string FilePrinterGroup = "@FirewallAPI.dll,-28502";

    private const string LsaKey = @"SYSTEM\CurrentControlSet\Control\Lsa";
    private const string PublicShareName = "Public";

    private readonly IPowerShellRunner _ps;
    private readonly IWindowsServiceManager _services;
    private readonly IAppLogger _log;

    public AdvancedSharingService(IPowerShellRunner ps, IWindowsServiceManager services, IAppLogger log)
    {
        _ps = ps;
        _services = services;
        _log = log;
    }

    public static int ProfileBit(string profile) => profile switch
    {
        "Domain" => 1,
        "Private" => 2,
        "Public" => 4,
        _ => throw new ArgumentException("Unknown network profile: " + profile)
    };

    /// <summary>Rules this tool manages for a profile (Public rules for Public; Domain/Private-only rules otherwise).</summary>
    public static bool IsManagedFor(string profile, int mask)
    {
        int bit = ProfileBit(profile);
        return profile == "Public"
            ? (mask & 4) != 0
            : mask != 0 && (mask & 4) == 0 && (mask & bit) != 0;
    }

    public static string PublicFolderPath() =>
        Environment.GetEnvironmentVariable("PUBLIC") ?? Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\", "Users", "Public");

    // ------------------------------------------------------------------ reads

    public async Task<IReadOnlyList<FirewallRuleInfo>> GetRelatedRulesAsync(CancellationToken ct = default)
    {
        string script =
            "$groups = [ordered]@{ ND = " + PsHelpers.Q(NetworkDiscoveryGroup) + "; FPS = " + PsHelpers.Q(FilePrinterGroup) + " }\n" +
            @"foreach ($k in $groups.Keys) {
  Get-NetFirewallRule -Group $groups[$k] -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{ Key = $k; Name = $_.Name; DisplayName = $_.DisplayName; Enabled = [string]$_.Enabled
      Direction = [string]$_.Direction; Action = [string]$_.Action; Profile = [string]$_.Profile; Mask = [int]$_.Profile }
  }
}";
        var rows = await _ps.QueryAsync(script, 120, ct);
        return rows.Select(r => new FirewallRuleInfo
        {
            Key = r.Str("Key"),
            Name = r.Str("Name"),
            DisplayName = r.Str("DisplayName"),
            Enabled = r.Str("Enabled").Equals("True", StringComparison.OrdinalIgnoreCase),
            Direction = r.Str("Direction"),
            Action = r.Str("Action"),
            Profile = r.Str("Profile"),
            ProfileMask = r.Int("Mask")
        }).OrderBy(x => x.Key).ThenBy(x => x.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public async Task<IReadOnlyList<FirewallProfileInfo>> GetFirewallProfilesAsync(CancellationToken ct = default)
    {
        const string script = "Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Enabled = ([string]$_.Enabled -eq 'True') } }";
        var rows = await _ps.QueryAsync(script, 60, ct);
        return rows.Select(r => new FirewallProfileInfo { Name = r.Str("Name"), Enabled = r.Bool("Enabled") }).ToList();
    }

    public async Task<IReadOnlyList<NetworkProfileInfo>> GetNetworkProfilesAsync(CancellationToken ct = default)
    {
        const string script = @"
Get-NetConnectionProfile | ForEach-Object {
  [pscustomobject]@{ Name = $_.Name; Alias = $_.InterfaceAlias; Index = [int]$_.InterfaceIndex
    Category = [string]$_.NetworkCategory; Ipv4 = [string]$_.IPv4Connectivity }
}";
        var rows = await _ps.QueryAsync(script, 60, ct);
        return rows.Select(r => new NetworkProfileInfo
        {
            Name = r.Str("Name"),
            InterfaceAlias = r.Str("Alias"),
            InterfaceIndex = r.Int("Index"),
            Category = r.Str("Category"),
            Ipv4Connectivity = r.Str("Ipv4")
        }).ToList();
    }

    private static (ToggleState State, int Enabled, int Total) ComputeState(IEnumerable<FirewallRuleInfo> rules, string key, string profile)
    {
        var scoped = rules.Where(r => r.Key == key && r.Direction == "Inbound" && IsManagedFor(profile, r.ProfileMask)).ToList();
        if (scoped.Count == 0) return (ToggleState.Unknown, 0, 0);
        int enabled = scoped.Count(r => r.Enabled);
        var state = enabled == scoped.Count ? ToggleState.Enabled : enabled == 0 ? ToggleState.Disabled : ToggleState.Partial;
        return (state, enabled, scoped.Count);
    }

    public async Task<AdvancedSharingSnapshot> GetSnapshotAsync(string profile, CancellationToken ct = default)
    {
        var rulesTask = GetRelatedRulesAsync(ct);
        var networksTask = GetNetworkProfilesAsync(ct);
        var fwTask = GetFirewallProfilesAsync(ct);
        var extraTask = _ps.QueryAsync(
            "$b = @(Get-NetAdapterBinding -ComponentID ms_server -ErrorAction SilentlyContinue | ForEach-Object { [pscustomobject]@{ Enabled = [bool]$_.Enabled } })\n" +
            "$p = Get-SmbShare -Name " + PsHelpers.Q(PublicShareName) + " -ErrorAction SilentlyContinue\n" +
            "[pscustomobject]@{ Bindings = $b; PublicPath = $(if ($p) { $p.Path } else { '' }); PublicExists = [bool]$p }", 60, ct);
        await Task.WhenAll(rulesTask, networksTask, fwTask, extraTask);

        var rules = rulesTask.Result;
        var snap = new AdvancedSharingSnapshot
        {
            Profile = profile,
            Rules = rules.ToList(),
            Networks = networksTask.Result.ToList(),
            FirewallProfiles = fwTask.Result.ToList()
        };
        (snap.NetworkDiscovery, snap.NdEnabled, snap.NdTotal) = ComputeState(rules, "ND", profile);
        (snap.FilePrinterSharing, snap.FpsEnabled, snap.FpsTotal) = ComputeState(rules, "FPS", profile);

        if (extraTask.Result.Count > 0)
        {
            var e = extraTask.Result[0];
            var bindings = e.Arr("Bindings").ToList();
            snap.FileSharingBindingEnabled = bindings.Count == 0 ? null : bindings.Any(b => b.Bool("Enabled"));
            bool exists = e.Bool("PublicExists");
            string path = e.Str("PublicPath");
            bool matches = exists && string.Equals(path.TrimEnd('\\'), PublicFolderPath().TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
            snap.PublicFolderShared = matches;
            if (exists && !matches) snap.PublicFolderConflict = $"A share named 'Public' already points to '{path}'.";
        }

        int? limit = SystemRegistry.GetDword(LsaKey, "LimitBlankPasswordUse");
        snap.PasswordProtected = limit == null ? true : limit != 0;
        return snap;
    }

    // ------------------------------------------------------------------ firewall-group toggles

    private async Task<OperationResult> SetGroupAsync(string group, string profile, bool enable, string label, CancellationToken ct)
    {
        int bit = ProfileBit(profile);
        string cond = profile == "Public"
            ? "($m -band 4) -ne 0"
            : "$m -ne 0 -and ($m -band 4) -eq 0 -and ($m -band " + bit + ") -ne 0";
        string script =
            "$rules = @(Get-NetFirewallRule -Group " + PsHelpers.Q(group) + " | Where-Object { $m = [int]$_.Profile; " + cond + " })\n" +
            "if ($rules.Count -eq 0) { throw 'No firewall rules for this feature were found for the selected profile.' }\n" +
            "$rules | Set-NetFirewallRule -Enabled " + (enable ? "True" : "False") + "\n" +
            "$bad = @($rules | ForEach-Object { Get-NetFirewallRule -Name $_.Name } | Where-Object { ([string]$_.Enabled -eq 'True') -ne " + PsHelpers.Bool(enable) + " })\n" +
            "if ($bad.Count -gt 0) { throw ($bad.Count.ToString() + ' rule(s) did not change state.') }\n" +
            "Write-Output ('CHANGED=' + $rules.Count)";
        var res = await _ps.RunAsync(script, 120, ct);
        if (!res.Success) return OperationResult.Fail($"Could not {(enable ? "enable" : "disable")} {label} for the {profile} profile.", res.ErrorText);
        return OperationResult.Ok($"{label} {(enable ? "enabled" : "disabled")} for the {profile} profile.",
            "Windows Firewall itself stays on. Rules that cover several profiles change for all of those profiles.");
    }

    public async Task<OperationResult> SetNetworkDiscoveryAsync(string profile, bool enable, CancellationToken ct = default)
    {
        _log.Audit("Advanced", $"{(enable ? "Enabling" : "Disabling")} Network Discovery firewall rules for the {profile} profile");
        var r = await SetGroupAsync(NetworkDiscoveryGroup, profile, enable, "Network Discovery", ct);
        if (!r.Success || !enable) return r;

        var notes = new StringBuilder(r.Details ?? "");
        foreach (var (svc, mode, start) in new[]
                 {
                     ("fdPHost", StartMode.Automatic, true), ("FDResPub", StartMode.Automatic, true),
                     ("SSDPSRV", StartMode.Manual, true), ("upnphost", StartMode.Manual, false)
                 })
        {
            var q = _services.Query(svc);
            if (!q.Exists) continue;
            var m = await _services.SetStartModeAsync(svc, mode);
            if (!m.Success) notes.Append(" | ").Append(m.Message);
            if (start)
            {
                var s = await _services.StartAsync(svc);
                if (!s.Success) notes.Append(" | ").Append(s.Message);
            }
        }
        return OperationResult.Ok(r.Message, notes.ToString());
    }

    public async Task<OperationResult> SetFilePrinterSharingAsync(string profile, bool enable, CancellationToken ct = default)
    {
        _log.Audit("Advanced", $"{(enable ? "Enabling" : "Disabling")} File and Printer Sharing firewall rules for the {profile} profile");
        var r = await SetGroupAsync(FilePrinterGroup, profile, enable, "File and Printer Sharing", ct);
        if (!r.Success || !enable) return r;

        var notes = new StringBuilder(r.Details ?? "");
        var srv = await _services.EnsureAutomaticAndRunningAsync("LanmanServer");
        if (!srv.Success) notes.Append(" | ").Append(srv.Message);

        var bind = await _ps.RunAsync(
            "Get-NetAdapterBinding -ComponentID ms_server -ErrorAction Stop | Where-Object { -not $_.Enabled } | ForEach-Object { Enable-NetAdapterBinding -Name $_.Name -ComponentID ms_server }", 60, ct);
        if (!bind.Success) notes.Append(" | Could not enable 'File and Printer Sharing for Microsoft Networks' binding: ").Append(bind.ErrorText);
        return OperationResult.Ok(r.Message, notes.ToString());
    }

    public async Task<OperationResult> SetFirewallRuleEnabledAsync(string ruleName, bool enable, CancellationToken ct = default)
    {
        _log.Audit("Advanced", $"Setting firewall rule '{ruleName}' to {(enable ? "enabled" : "disabled")}");
        string n = PsHelpers.Q(ruleName);
        string script =
            "Set-NetFirewallRule -Name " + n + " -Enabled " + (enable ? "True" : "False") + "\n" +
            "if (([string](Get-NetFirewallRule -Name " + n + ").Enabled -eq 'True') -ne " + PsHelpers.Bool(enable) + ") { throw 'The rule did not change state.' }";
        var res = await _ps.RunAsync(script, 60, ct);
        return res.Success
            ? OperationResult.Ok($"Firewall rule '{ruleName}' is now {(enable ? "enabled" : "disabled")}.")
            : OperationResult.Fail($"Could not change firewall rule '{ruleName}'.", res.ErrorText);
    }

    // ------------------------------------------------------------------ public folder, password protection, network profile

    public async Task<OperationResult> SetPublicFolderSharingAsync(bool enable, ShareAccessRight right, CancellationToken ct = default)
    {
        string path = PublicFolderPath();
        if (!Directory.Exists(path)) return OperationResult.Fail("The Public folder was not found at " + path);
        string n = PsHelpers.Q(PublicShareName);
        _log.Audit("Advanced", $"{(enable ? "Enabling" : "Disabling")} Public folder sharing ({path})");

        string script;
        if (enable)
        {
            string everyone = PermissionService.SidToName("S-1-1-0");
            string param = right == ShareAccessRight.Read ? "-ReadAccess" : "-ChangeAccess";
            script =
                "$existing = Get-SmbShare -Name " + n + " -ErrorAction SilentlyContinue\n" +
                "if ($existing) { if ($existing.Path.TrimEnd('\\') -ne " + PsHelpers.Q(path.TrimEnd('\\')) + ") { throw ('A different share named Public already exists: ' + $existing.Path) } else { return } }\n" +
                "New-SmbShare -Name " + n + " -Path " + PsHelpers.Q(path) + " -Description 'Public folder' " + param + " " + PsHelpers.Q(everyone) + " | Out-Null\n" +
                "if (-not (Get-SmbShare -Name " + n + " -ErrorAction SilentlyContinue)) { throw 'The Public share was not found after creation.' }";
        }
        else
        {
            script =
                "$existing = Get-SmbShare -Name " + n + " -ErrorAction SilentlyContinue\n" +
                "if (-not $existing) { return }\n" +
                "if ($existing.Path.TrimEnd('\\') -ne " + PsHelpers.Q(path.TrimEnd('\\')) + ") { throw 'The Public share points to a different folder; not removing it.' }\n" +
                "Remove-SmbShare -Name " + n + " -Force -Confirm:$false\n" +
                "if (Get-SmbShare -Name " + n + " -ErrorAction SilentlyContinue) { throw 'The Public share still exists after removal.' }";
        }
        var res = await _ps.RunAsync(script, 60, ct);
        return res.Success
            ? OperationResult.Ok($"Public folder sharing {(enable ? "enabled (share 'Public')" : "disabled")}.")
            : OperationResult.Fail($"Could not {(enable ? "enable" : "disable")} Public folder sharing.", res.ErrorText);
    }

    public Task<OperationResult> SetPasswordProtectedSharingAsync(bool enable, CancellationToken ct = default)
    {
        _log.Audit("Advanced", $"{(enable ? "Enabling" : "Disabling")} password protected sharing (Lsa LimitBlankPasswordUse)");
        try
        {
            SystemRegistry.SetDword(LsaKey, "LimitBlankPasswordUse", enable ? 1 : 0);
            int? now = SystemRegistry.GetDword(LsaKey, "LimitBlankPasswordUse");
            bool ok = enable ? now == 1 : now == 0;
            return Task.FromResult(ok
                ? OperationResult.Ok("Password protected sharing is now " + (enable ? "ON." : "OFF. Accounts with blank passwords can now sign in over the network."))
                : OperationResult.Fail("The registry value did not change as expected (now " + now + ")."));
        }
        catch (Exception ex)
        {
            return Task.FromResult(OperationResult.Fail("Could not change the password protected sharing setting.", ex.Message));
        }
    }

    public Task<OperationResult> SetRuleGroupAsync(string group, string profile, bool enable, string label, CancellationToken ct = default)
    {
        _log.Audit("Advanced", $"{(enable ? "Enabling" : "Disabling")} firewall group '{label}' for the {profile} profile");
        return SetGroupAsync(group, profile, enable, label, ct);
    }

    public async Task<OperationResult> SetNetworkCategoryAsync(int interfaceIndex, string category, CancellationToken ct = default)
    {
        if (category is not ("Private" or "Public")) return OperationResult.Fail("Only the Private and Public categories can be set manually.");
        _log.Audit("Advanced", $"Setting network category of interface {interfaceIndex} to {category}");
        string script =
            "Set-NetConnectionProfile -InterfaceIndex " + interfaceIndex + " -NetworkCategory " + category + "\n" +
            "if ([string](Get-NetConnectionProfile -InterfaceIndex " + interfaceIndex + ").NetworkCategory -ne '" + category + "') { throw 'The category did not change.' }";
        var res = await _ps.RunAsync(script, 60, ct);
        return res.Success
            ? OperationResult.Ok($"Network profile changed to {category}.")
            : OperationResult.Fail("Could not change the network profile.", res.ErrorText);
    }
}
