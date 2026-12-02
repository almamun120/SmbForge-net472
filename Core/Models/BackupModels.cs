namespace SmbForge.Core.Models;

[Flags]
public enum BackupSections
{
    None = 0,
    SmbConfig = 1,
    Shares = 2,
    Firewall = 4,
    Services = 8,
    SystemSettings = 16,
    All = SmbConfig | Shares | Firewall | Services | SystemSettings
}

public sealed class BackupDocument
{
    public int SchemaVersion { get; set; } = 1;
    public string AppVersion { get; set; } = "";
    public DateTime CreatedUtc { get; set; }
    public string MachineName { get; set; } = "";
    public string OsDescription { get; set; } = "";
    public string Reason { get; set; } = "";
    public List<string> Sections { get; set; } = new();

    public SmbConfigBackup? Smb { get; set; }
    public List<ShareBackup>? Shares { get; set; }
    public FirewallBackup? Firewall { get; set; }
    public List<ServiceBackup>? Services { get; set; }
    public Dictionary<string, int?>? Registry { get; set; }
    /// <summary>NetBT/LanmanServer/LanmanWorkstation Linkage values, key "Service.Value".</summary>
    public Dictionary<string, string[]>? Linkage { get; set; }
    public List<NetworkProfileBackup>? NetworkProfiles { get; set; }
}

public sealed class SmbConfigBackup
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
    /// <summary>Component id -> "Enabled" | "Disabled" | "NotInstalled" | "Unknown".</summary>
    public Dictionary<string, string> Components { get; set; } = new();
    public List<string> WorkstationDependencies { get; set; } = new();
}

public sealed class ShareBackup
{
    public string Name { get; set; } = "";
    public string Path { get; set; } = "";
    public string Description { get; set; } = "";
    public long ConcurrentUserLimit { get; set; }
    public string FolderEnumerationMode { get; set; } = "Unrestricted";
    public string CachingMode { get; set; } = "Manual";
    public bool EncryptData { get; set; }
    public List<ShareAccessBackup> Access { get; set; } = new();
    public string? NtfsSddl { get; set; }
}

public sealed class ShareAccessBackup
{
    public string Account { get; set; } = "";
    public string? Sid { get; set; }
    public string Type { get; set; } = "Allow";
    public string Right { get; set; } = "Read";
}

public sealed class FirewallBackup
{
    public List<FirewallRuleBackup> Rules { get; set; } = new();
    public List<FirewallProfileBackup> Profiles { get; set; } = new();
}

public sealed class FirewallRuleBackup
{
    public string Key { get; set; } = "";
    public string Name { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public bool Enabled { get; set; }
    public string Direction { get; set; } = "";
    public int ProfileMask { get; set; }
}

public sealed class FirewallProfileBackup
{
    public string Name { get; set; } = "";
    public bool Enabled { get; set; }
}

public sealed class ServiceBackup
{
    public string Name { get; set; } = "";
    public string StartMode { get; set; } = "Manual";
    public bool Running { get; set; }
}

public sealed class NetworkProfileBackup
{
    public string Name { get; set; } = "";
    public string InterfaceAlias { get; set; } = "";
    public string Category { get; set; } = "";
}

/// <summary>One reviewable change in a restore plan.</summary>
public sealed class RestoreStep
{
    public string Section { get; set; } = "";
    public string Description { get; set; } = "";
    public Severity Risk { get; set; } = Severity.Info;
    public bool Blocked { get; set; }
    public string? BlockedReason { get; set; }
    public Func<Task<OperationResult>>? Apply { get; set; }
}
