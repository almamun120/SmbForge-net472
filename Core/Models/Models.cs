namespace SmbForge.Core.Models;

public enum ComponentState { Enabled, Disabled, NotInstalled, Unknown }
public enum Severity { Ok, Info, Warning, Error }
public enum ShareAccessRight { Read, Change, Full }
public enum NtfsLevel { Read, Modify, FullControl }
public enum ToggleState { Enabled, Partial, Disabled, Unknown }

public sealed record InfoRow(string Name, string Value, Severity Level = Severity.Info);

// ---------------------------------------------------------------- SMB configuration

public sealed class SmbComponent
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public ComponentState State { get; set; }
    public string Detail { get; set; } = "";
    public bool Supported { get; set; } = true;
    public string? UnsupportedReason { get; set; }
    public bool IsSmb1 { get; set; }
    public bool RequiresReboot { get; set; }

    public bool IsEnabled => State == ComponentState.Enabled;

    public string StateText => State switch
    {
        ComponentState.Enabled => "Enabled",
        ComponentState.Disabled => "Disabled",
        ComponentState.NotInstalled => "Not installed",
        _ => "Unknown"
    };

    public Severity Level => State switch
    {
        ComponentState.Enabled => IsSmb1 ? Severity.Warning : Severity.Ok,
        ComponentState.Disabled => IsSmb1 ? Severity.Ok : Severity.Info,
        ComponentState.NotInstalled => Severity.Info,
        _ => Severity.Info
    };

    public string ActionText => !Supported ? "Unavailable" : IsEnabled ? "Disable" : "Enable";
}

public sealed class SmbConfiguration
{
    public bool? Smb1ServerEnabled { get; set; }
    public bool? Smb2ServerEnabled { get; set; }
    public bool? EncryptData { get; set; }
    public bool? RequireSecuritySignature { get; set; }
    public bool? EnableSecuritySignature { get; set; }
    public bool? RejectUnencryptedAccess { get; set; }
    public bool? AuditSmb1Access { get; set; }
    public bool? ClientRequireSecuritySignature { get; set; }
    public bool? ClientEnableSecuritySignature { get; set; }
    public List<string> RdmaAdapters { get; set; } = new();

    private static string T(bool? v) => v == null ? "Unknown" : v.Value ? "Yes" : "No";

    public IEnumerable<InfoRow> ToRows()
    {
        yield return new InfoRow("SMB 1.0 server protocol", T(Smb1ServerEnabled), Smb1ServerEnabled == true ? Severity.Warning : Severity.Ok);
        yield return new InfoRow("SMB 2/3 server protocol", T(Smb2ServerEnabled), Smb2ServerEnabled == false ? Severity.Error : Severity.Ok);
        yield return new InfoRow("Server: require security signature", T(RequireSecuritySignature));
        yield return new InfoRow("Server: enable security signature", T(EnableSecuritySignature));
        yield return new InfoRow("Server: encrypt data (global)", T(EncryptData));
        yield return new InfoRow("Server: reject unencrypted access", T(RejectUnencryptedAccess));
        yield return new InfoRow("Server: audit SMB 1.0 access", T(AuditSmb1Access));
        yield return new InfoRow("Client: require security signature", T(ClientRequireSecuritySignature));
        yield return new InfoRow("Client: enable security signature", T(ClientEnableSecuritySignature));
        yield return new InfoRow("RDMA-capable adapters", RdmaAdapters.Count == 0 ? "None detected" : string.Join(", ", RdmaAdapters));
    }
}

public sealed class SmbSnapshot
{
    public SmbConfiguration Config { get; set; } = new();
    public List<SmbComponent> Components { get; set; } = new();
    public WindowsVersionInfo Os { get; set; } = new();
}

// ---------------------------------------------------------------- Shares and permissions

public sealed class ShareInfo
{
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public string Description { get; set; } = "";
    public bool IsSpecial { get; set; }
    public string ScopeName { get; set; } = "*";
    public long ConcurrentUserLimit { get; set; }
    public string FolderEnumerationMode { get; set; } = "";
    public string CachingMode { get; set; } = "";
    public bool EncryptData { get; set; }
    public int CurrentUsers { get; set; }

    public bool IsHidden => Name.EndsWith("$", StringComparison.Ordinal);
    public string UncPath => @"\\" + Environment.MachineName + "\\" + Name;
    public string TypeText => IsSpecial ? "Administrative" : IsHidden ? "Hidden" : "Visible";
    public string LimitText => ConcurrentUserLimit == 0 ? "Unlimited" : ConcurrentUserLimit.ToString();
}

public sealed class ShareAccessEntry
{
    public string AccountName { get; set; } = "";
    public string? Sid { get; set; }
    public ShareAccessRight Right { get; set; } = ShareAccessRight.Read;
    /// <summary>"Allow" or "Deny".</summary>
    public string Type { get; set; } = "Allow";

    public string RightText => Right switch
    {
        ShareAccessRight.Full => "Full Control",
        ShareAccessRight.Change => "Change",
        _ => "Read"
    };
}

public sealed class ShareDefinition
{
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public string Description { get; set; } = "";
    public bool Hidden { get; set; }
    /// <summary>0 = unlimited.</summary>
    public int ConcurrentUserLimit { get; set; }
    public bool AccessBasedEnumeration { get; set; }
    public string CachingMode { get; set; } = "Manual";
    public bool EncryptData { get; set; }
    public List<ShareAccessEntry> Permissions { get; set; } = new();

    /// <summary>Name as it will be created, with '$' appended for hidden shares.</summary>
    public string EffectiveName
    {
        get
        {
            string n = Name.Trim();
            if (Hidden && !n.EndsWith("$", StringComparison.Ordinal)) return n + "$";
            if (!Hidden && n.EndsWith("$", StringComparison.Ordinal)) return n.TrimEnd('$');
            return n;
        }
    }
}

public sealed class PrincipalInfo
{
    public string Name { get; set; } = "";
    public string Sid { get; set; } = "";
    public string Kind { get; set; } = "";
    public bool Enabled { get; set; } = true;
}

public sealed class NtfsAccessEntry
{
    public string Identity { get; set; } = "";
    public string Sid { get; set; } = "";
    public string Type { get; set; } = "Allow";
    public string Level { get; set; } = "";
    public string Rights { get; set; } = "";
    public bool IsInherited { get; set; }
    public string AppliesTo { get; set; } = "";
    public string InheritedText => IsInherited ? "Inherited" : "Explicit";
}

public sealed class EffectiveAccessReport
{
    public string Principal { get; set; } = "";
    public string ShareLevel { get; set; } = "";
    public string NtfsLevel { get; set; } = "";
    public string Effective { get; set; } = "";
    public List<InfoRow> Notes { get; set; } = new();
}

// ---------------------------------------------------------------- Advanced sharing

public sealed class FirewallRuleInfo
{
    /// <summary>"ND" (Network Discovery) or "FPS" (File and Printer Sharing).</summary>
    public string Key { get; set; } = "";
    public string Name { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public bool Enabled { get; set; }
    public string Direction { get; set; } = "";
    public string Action { get; set; } = "";
    public string Profile { get; set; } = "";
    public int ProfileMask { get; set; }

    public string GroupText => Key == "ND" ? "Network Discovery" : "File and Printer Sharing";
    public string EnabledText => Enabled ? "Enabled" : "Disabled";
    public string ToggleText => Enabled ? "Disable" : "Enable";
}

public sealed class FirewallProfileInfo
{
    public string Name { get; set; } = "";
    public bool Enabled { get; set; }
}

public sealed class NetworkProfileInfo
{
    public string Name { get; set; } = "";
    public string InterfaceAlias { get; set; } = "";
    public int InterfaceIndex { get; set; }
    public string Category { get; set; } = "";
    public string Ipv4Connectivity { get; set; } = "";
}

public sealed class AdvancedSharingSnapshot
{
    public string Profile { get; set; } = "Private";
    public ToggleState NetworkDiscovery { get; set; } = ToggleState.Unknown;
    public int NdEnabled { get; set; }
    public int NdTotal { get; set; }
    public ToggleState FilePrinterSharing { get; set; } = ToggleState.Unknown;
    public int FpsEnabled { get; set; }
    public int FpsTotal { get; set; }
    public bool? FileSharingBindingEnabled { get; set; }
    public bool PublicFolderShared { get; set; }
    public string? PublicFolderConflict { get; set; }
    public bool? PasswordProtected { get; set; }
    public List<NetworkProfileInfo> Networks { get; set; } = new();
    public List<FirewallRuleInfo> Rules { get; set; } = new();
    public List<FirewallProfileInfo> FirewallProfiles { get; set; } = new();
}

// ---------------------------------------------------------------- Repair

public sealed class DiagnosticFinding
{
    public string Id { get; set; } = "";
    public string Category { get; set; } = "";
    public string Title { get; set; } = "";
    public Severity Level { get; set; }
    public string Details { get; set; } = "";
    /// <summary>Non-null when an automatic repair exists.</summary>
    public string? RepairId { get; set; }
    public string? RepairDescription { get; set; }

    public bool CanRepair => RepairId != null;
    public string RepairText => RepairDescription ?? (Level == Severity.Ok ? "" : "Manual action required");

    public static DiagnosticFinding Create(string id, string category, string title, Severity level, string details,
        string? repairId = null, string? repairDescription = null) =>
        new()
        {
            Id = id, Category = category, Title = title, Level = level, Details = details,
            RepairId = repairId, RepairDescription = repairDescription
        };
}

// ---------------------------------------------------------------- Dashboard

public sealed class DashboardCard
{
    public string Title { get; set; } = "";
    public string Headline { get; set; } = "";
    public Severity Level { get; set; }
    public List<InfoRow> Rows { get; set; } = new();
}

public sealed class DashboardSnapshot
{
    public List<DashboardCard> Cards { get; set; } = new();
    public List<InfoRow> Attention { get; set; } = new();
    public string OsText { get; set; } = "";
    public DateTime Time { get; set; } = DateTime.Now;
}

// ---------------------------------------------------------------- Printers, Remote Desktop, UPnP/DLNA

public sealed class PrinterInfo
{
    public string Name { get; set; } = "";
    public string DriverName { get; set; } = "";
    public string PortName { get; set; } = "";
    public bool Shared { get; set; }
    public string ShareName { get; set; } = "";
    public string Status { get; set; } = "";
    public string Type { get; set; } = "";

    public string SharedText => Shared ? "Shared" : "Not shared";
    public string UncPath => Shared && ShareName.Length > 0 ? @"\\" + Environment.MachineName + "\\" + ShareName : "";
}

public sealed class RemoteDesktopState
{
    public string Profile { get; set; } = "Private";
    public bool Supported { get; set; } = true;
    public string? UnsupportedReason { get; set; }
    public bool Enabled { get; set; }
    public bool NlaRequired { get; set; } = true;
    public int Port { get; set; } = 3389;
    public string ServiceText { get; set; } = "";
    public ToggleState Firewall { get; set; } = ToggleState.Unknown;
    public int FirewallEnabled { get; set; }
    public int FirewallTotal { get; set; }
    public List<PrincipalInfo> Users { get; set; } = new();
}

/// <summary>A switchable feature on the UPnP / DLNA page (service, Windows feature or firewall rule set).</summary>
public sealed class FeatureItem
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public ComponentState State { get; set; }
    public string Detail { get; set; } = "";
    public bool Supported { get; set; } = true;
    public string? UnsupportedReason { get; set; }
    public Severity Level { get; set; } = Severity.Info;
    public bool RequiresReboot { get; set; }

    public bool IsEnabled => State == ComponentState.Enabled;
    public string StateText => State switch
    {
        ComponentState.Enabled => "On",
        ComponentState.Disabled => "Off",
        ComponentState.NotInstalled => "Not installed",
        _ => "Unknown"
    };
    public string ActionText => !Supported ? "Unavailable" : IsEnabled ? "Turn off" : "Turn on";
}
