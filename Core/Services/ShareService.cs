using System.Text;
using System.Text.RegularExpressions;

namespace SmbForge.Core.Services;

public interface IShareService
{
    Task<IReadOnlyList<ShareInfo>> GetSharesAsync(CancellationToken ct = default);
    Task<OperationResult> CreateShareAsync(ShareDefinition def, CancellationToken ct = default);
    Task<OperationResult> UpdateShareAsync(ShareDefinition def, CancellationToken ct = default);
    Task<OperationResult> RemoveShareAsync(string name, CancellationToken ct = default);

    string BuildUncPath(string shareName);
    /// <summary>Returns a validation error, or null when the definition is acceptable.</summary>
    string? ValidateDefinition(ShareDefinition def, bool isNew, IEnumerable<ShareInfo> existing);
    IReadOnlyList<string> GetPathWarnings(string path);
    string SuggestName(string path, IEnumerable<ShareInfo> existing);
}

public sealed class ShareService : IShareService
{
    private static readonly Regex InvalidNameChars = new(@"[\\/:*?""<>|\x00-\x1F]", RegexOptions.Compiled);
    private static readonly string[] CachingModes = { "None", "Manual", "Documents", "Programs", "BranchCache" };

    private readonly IPowerShellRunner _ps;
    private readonly IAppLogger _log;

    public ShareService(IPowerShellRunner ps, IAppLogger log)
    {
        _ps = ps;
        _log = log;
    }

    public async Task<IReadOnlyList<ShareInfo>> GetSharesAsync(CancellationToken ct = default)
    {
        const string script = @"
Get-SmbShare | ForEach-Object {
  [pscustomobject]@{
    Name = $_.Name; Path = $_.Path; Description = $_.Description; Special = [bool]$_.Special
    Scope = $_.ScopeName; Limit = [int64]$_.ConcurrentUserLimit; Enum = [string]$_.FolderEnumerationMode
    Caching = [string]$_.CachingMode; Encrypt = [bool]$_.EncryptData; Current = [int]$_.CurrentUsers
  }
}";
        var rows = await _ps.QueryAsync(script, 60, ct);
        return rows.Select(r => new ShareInfo
        {
            Name = r.Str("Name"),
            Path = r.Str("Path"),
            Description = r.Str("Description"),
            IsSpecial = r.Bool("Special"),
            ScopeName = r.Str("Scope", "*"),
            ConcurrentUserLimit = r.Long("Limit"),
            FolderEnumerationMode = r.Str("Enum"),
            CachingMode = r.Str("Caching"),
            EncryptData = r.Bool("Encrypt"),
            CurrentUsers = r.Int("Current")
        }).OrderBy(s => s.IsSpecial).ThenBy(s => s.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public string BuildUncPath(string shareName) => @"\\" + Environment.MachineName + "\\" + shareName;

    public string? ValidateDefinition(ShareDefinition def, bool isNew, IEnumerable<ShareInfo> existing)
    {
        string name = def.EffectiveName;
        string bare = name.TrimEnd('$');
        if (string.IsNullOrWhiteSpace(bare)) return "Enter a share name.";
        if (name.Length > 80) return "A share name can be at most 80 characters.";
        if (InvalidNameChars.IsMatch(name)) return "The share name contains characters that are not allowed: \\ / : * ? \" < > |";
        if (name != name.Trim() || name.EndsWith(".", StringComparison.Ordinal)) return "The share name cannot start/end with spaces or end with a dot.";
        if (name.Equals("IPC$", StringComparison.OrdinalIgnoreCase) || name.Equals("ADMIN$", StringComparison.OrdinalIgnoreCase)
            || Regex.IsMatch(name, @"^[A-Za-z]\$$"))
            return "That name is reserved for a Windows administrative share.";
        if (isNew && existing.Any(s => s.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
            return "A share named '" + name + "' already exists.";
        if (def.ConcurrentUserLimit < 0) return "The user limit cannot be negative (0 means unlimited).";
        if (!CachingModes.Contains(def.CachingMode, StringComparer.OrdinalIgnoreCase)) return "Invalid caching mode.";

        if (string.IsNullOrWhiteSpace(def.Path)) return "Select a folder or drive to share.";
        if (!Path.IsPathRooted(def.Path) || def.Path.StartsWith(@"\\", StringComparison.Ordinal))
            return "Only local folders and drives can be shared.";
        if (!Directory.Exists(def.Path)) return "The folder '" + def.Path + "' does not exist.";
        try
        {
            var drive = new DriveInfo(Path.GetPathRoot(def.Path)!);
            if (drive.DriveType is DriveType.Network or DriveType.NoRootDirectory or DriveType.Unknown)
                return "That location is not a local drive.";
        }
        catch (Exception ex)
        {
            return "The drive could not be inspected: " + ex.Message;
        }

        if (isNew && def.Permissions.Count(p => p.Type == "Allow") == 0)
            return "Add at least one permission entry. (A share without explicit permissions would default to Everyone: Read.)";
        return null;
    }

    public IReadOnlyList<string> GetPathWarnings(string path)
    {
        var w = new List<string>();
        try
        {
            string full = Path.GetFullPath(path).TrimEnd('\\');
            string root = Path.GetPathRoot(path)?.TrimEnd('\\') ?? "";
            if (full.Equals(root, StringComparison.OrdinalIgnoreCase))
                w.Add("This is an entire drive. Everything on it, including system folders, becomes reachable to anyone granted access.");
            string windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\');
            if (full.StartsWith(windir, StringComparison.OrdinalIgnoreCase))
                w.Add("This is inside the Windows folder. Sharing system files is strongly discouraged.");
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles).TrimEnd('\\');
            if (full.StartsWith(pf, StringComparison.OrdinalIgnoreCase))
                w.Add("This is inside Program Files.");
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).TrimEnd('\\');
            if (full.Equals(profile, StringComparison.OrdinalIgnoreCase))
                w.Add("This is a user profile root; it contains personal data, browser profiles and credentials caches.");
        }
        catch { /* warnings are advisory */ }
        return w;
    }

    public string SuggestName(string path, IEnumerable<ShareInfo> existing)
    {
        string full = Path.GetFullPath(path).TrimEnd('\\');
        string root = Path.GetPathRoot(path)?.TrimEnd('\\') ?? "";
        string baseName = full.Equals(root, StringComparison.OrdinalIgnoreCase)
            ? root.TrimEnd(':') + "_Drive"
            : Path.GetFileName(full);
        baseName = InvalidNameChars.Replace(baseName, "_").Trim().TrimEnd('.');
        if (baseName.Length == 0) baseName = "Share";
        if (baseName.Length > 70) baseName = baseName.Substring(0, 70);

        var names = new HashSet<string>(existing.Select(s => s.Name), StringComparer.OrdinalIgnoreCase);
        string candidate = baseName;
        int i = 2;
        while (names.Contains(candidate)) candidate = baseName + "_" + i++;
        return candidate;
    }

    public async Task<OperationResult> CreateShareAsync(ShareDefinition def, CancellationToken ct = default)
    {
        var existing = await GetSharesAsync(ct);
        string? error = ValidateDefinition(def, true, existing);
        if (error != null) return OperationResult.Fail(error);

        string name = def.EffectiveName;
        _log.Audit("Shares", $"Creating share '{name}' -> '{def.Path}' with {def.Permissions.Count} permission entries");

        var sb = new StringBuilder();
        sb.Append("New-SmbShare -Name ").Append(PsHelpers.Q(name)).Append(" -Path ").Append(PsHelpers.Q(def.Path));
        if (!string.IsNullOrWhiteSpace(def.Description)) sb.Append(" -Description ").Append(PsHelpers.Q(def.Description));
        sb.Append(" -FolderEnumerationMode ").Append(def.AccessBasedEnumeration ? "AccessBased" : "Unrestricted");
        sb.Append(" -CachingMode ").Append(PsHelpers.Q(def.CachingMode));
        sb.Append(" -ConcurrentUserLimit ").Append(def.ConcurrentUserLimit);
        sb.Append(" -EncryptData ").Append(PsHelpers.Bool(def.EncryptData));

        void AppendAccess(string param, ShareAccessRight right)
        {
            var accounts = def.Permissions.Where(p => p.Type == "Allow" && p.Right == right).Select(p => p.AccountName).Distinct().ToList();
            if (accounts.Count > 0) sb.Append(' ').Append(param).Append(' ').Append(PsHelpers.QList(accounts));
        }
        AppendAccess("-ReadAccess", ShareAccessRight.Read);
        AppendAccess("-ChangeAccess", ShareAccessRight.Change);
        AppendAccess("-FullAccess", ShareAccessRight.Full);
        sb.Append(" | Out-Null\n");

        foreach (var deny in def.Permissions.Where(p => p.Type == "Deny"))
            sb.Append("Block-SmbShareAccess -Name ").Append(PsHelpers.Q(name)).Append(" -AccountName ")
              .Append(PsHelpers.Q(deny.AccountName)).Append(" -Force | Out-Null\n");

        sb.Append("$s = Get-SmbShare -Name ").Append(PsHelpers.Q(name)).Append(" -ErrorAction SilentlyContinue\n");
        sb.Append("if ($null -eq $s) { throw 'The share was not found after creation.' }");

        var res = await _ps.RunAsync(sb.ToString(), 90, ct);
        if (!res.Success) return OperationResult.Fail($"Could not create share '{name}'.", res.ErrorText);
        return OperationResult.Ok($"Share '{name}' created: {BuildUncPath(name)}");
    }

    public async Task<OperationResult> UpdateShareAsync(ShareDefinition def, CancellationToken ct = default)
    {
        var existing = await GetSharesAsync(ct);
        string name = def.EffectiveName;
        var current = existing.FirstOrDefault(s => s.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (current == null) return OperationResult.Fail($"Share '{name}' no longer exists.");
        if (current.IsSpecial) return OperationResult.Fail("Administrative shares cannot be edited.");
        if (def.ConcurrentUserLimit < 0) return OperationResult.Fail("The user limit cannot be negative.");
        if (!CachingModes.Contains(def.CachingMode, StringComparer.OrdinalIgnoreCase)) return OperationResult.Fail("Invalid caching mode.");

        _log.Audit("Shares", $"Updating share '{name}'");
        string script =
            "Set-SmbShare -Name " + PsHelpers.Q(name) +
            " -Description " + PsHelpers.Q(def.Description) +
            " -ConcurrentUserLimit " + def.ConcurrentUserLimit +
            " -FolderEnumerationMode " + (def.AccessBasedEnumeration ? "AccessBased" : "Unrestricted") +
            " -CachingMode " + PsHelpers.Q(def.CachingMode) +
            " -EncryptData " + PsHelpers.Bool(def.EncryptData) +
            " -Force -Confirm:$false\n" +
            "$s = Get-SmbShare -Name " + PsHelpers.Q(name) + "\n" +
            "if ([int64]$s.ConcurrentUserLimit -ne " + def.ConcurrentUserLimit + ") { throw 'User limit was not applied.' }\n" +
            "if ([string]$s.CachingMode -ne " + PsHelpers.Q(def.CachingMode) + ") { throw 'Caching mode was not applied.' }";
        var res = await _ps.RunAsync(script, 60, ct);
        return res.Success
            ? OperationResult.Ok($"Share '{name}' updated.")
            : OperationResult.Fail($"Could not update share '{name}'.", res.ErrorText);
    }

    public async Task<OperationResult> RemoveShareAsync(string name, CancellationToken ct = default)
    {
        var existing = await GetSharesAsync(ct);
        var share = existing.FirstOrDefault(s => s.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
        if (share == null) return OperationResult.Fail($"Share '{name}' does not exist.");
        if (share.IsSpecial) return OperationResult.Fail("Windows administrative shares (ADMIN$, IPC$, drive$) are not removed by this tool.");

        _log.Audit("Shares", $"Removing share '{name}' (path '{share.Path}'). Files on disk are not touched.");
        string script =
            "Remove-SmbShare -Name " + PsHelpers.Q(name) + " -Force -Confirm:$false\n" +
            "if (Get-SmbShare -Name " + PsHelpers.Q(name) + " -ErrorAction SilentlyContinue) { throw 'The share still exists after removal.' }";
        var res = await _ps.RunAsync(script, 60, ct);
        return res.Success
            ? OperationResult.Ok($"Share '{name}' removed. The folder and its files were not changed.")
            : OperationResult.Fail($"Could not remove share '{name}'.", res.ErrorText);
    }
}
