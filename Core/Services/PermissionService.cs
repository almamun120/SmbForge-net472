using System.Security.AccessControl;
using System.Security.Principal;

namespace SmbForge.Core.Services;

public interface IPermissionService
{
    Task<IReadOnlyList<PrincipalInfo>> GetPrincipalsAsync(CancellationToken ct = default);

    // Share-level (SMB) permissions
    Task<IReadOnlyList<ShareAccessEntry>> GetShareAccessAsync(string shareName, CancellationToken ct = default);
    Task<OperationResult> SetShareAccessAsync(string shareName, string account, ShareAccessRight right, CancellationToken ct = default);
    Task<OperationResult> RemoveShareAccessAsync(string shareName, string account, CancellationToken ct = default);
    Task<OperationResult> ReplaceShareAccessAsync(string shareName, IReadOnlyList<ShareAccessEntry> entries, CancellationToken ct = default);

    // NTFS permissions
    IReadOnlyList<NtfsAccessEntry> GetNtfsAccess(string path);
    OperationResult SetNtfsAccess(string path, string account, NtfsLevel level);
    OperationResult RemoveNtfsAccess(string path, string account);
    string? GetNtfsSddl(string path);
    OperationResult SetNtfsSddl(string path, string sddl);

    Task<EffectiveAccessReport> AnalyzeAsync(string shareName, string path, string principal, CancellationToken ct = default);
}

public sealed class PermissionService : IPermissionService
{
    private const string SidEveryone = "S-1-1-0";
    private const string SidNetwork = "S-1-5-2";
    private const string SidAuthUsers = "S-1-5-11";
    private const string SidSystem = "S-1-5-18";
    private const string SidAdmins = "S-1-5-32-544";

    private static readonly int ReadMask = (int)FileSystemRights.ReadAndExecute;
    private static readonly int ModifyMask = (int)FileSystemRights.Modify;
    private static readonly int FullMask = (int)FileSystemRights.FullControl;

    private readonly IPowerShellRunner _ps;
    private readonly IAppLogger _log;

    public PermissionService(IPowerShellRunner ps, IAppLogger log)
    {
        _ps = ps;
        _log = log;
    }

    // ------------------------------------------------------------------ identity helpers

    public static string? TryResolveSid(string account)
    {
        if (string.IsNullOrWhiteSpace(account)) return null;
        try
        {
            if (account.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
                return new SecurityIdentifier(account).Value;
            return ((SecurityIdentifier)new NTAccount(account.Trim()).Translate(typeof(SecurityIdentifier))).Value;
        }
        catch
        {
            return null;
        }
    }

    public static string SidToName(string sid)
    {
        try { return ((NTAccount)new SecurityIdentifier(sid).Translate(typeof(NTAccount))).Value; }
        catch { return sid; }
    }

    public async Task<IReadOnlyList<PrincipalInfo>> GetPrincipalsAsync(CancellationToken ct = default)
    {
        var list = new List<PrincipalInfo>();
        foreach (var sid in new[] { SidEveryone, SidAuthUsers, "S-1-5-32-545", SidAdmins, "S-1-5-32-546" })
            list.Add(new PrincipalInfo { Sid = sid, Name = SidToName(sid), Kind = "Well-known" });

        const string script = @"
Get-LocalUser | ForEach-Object { [pscustomobject]@{ Kind = 'User'; Sid = $_.SID.Value; Enabled = [bool]$_.Enabled } }
Get-LocalGroup | ForEach-Object { [pscustomobject]@{ Kind = 'Group'; Sid = $_.SID.Value; Enabled = $true } }";
        try
        {
            foreach (var r in await _ps.QueryAsync(script, 60, ct))
            {
                string sid = r.Str("Sid");
                if (list.Any(p => p.Sid == sid)) continue;
                list.Add(new PrincipalInfo { Sid = sid, Name = SidToName(sid), Kind = r.Str("Kind"), Enabled = r.Bool("Enabled", true) });
            }
        }
        catch (Exception ex)
        {
            _log.Warn("Permissions", "Could not enumerate local users/groups: " + ex.Message);
        }
        return list;
    }

    // ------------------------------------------------------------------ share permissions

    public async Task<IReadOnlyList<ShareAccessEntry>> GetShareAccessAsync(string shareName, CancellationToken ct = default)
    {
        string script = "Get-SmbShareAccess -Name " + PsHelpers.Q(shareName) +
                        " | ForEach-Object { [pscustomobject]@{ Account = $_.AccountName; Type = [string]$_.AccessControlType; Right = [string]$_.AccessRight } }";
        var rows = await _ps.QueryAsync(script, 60, ct);
        return rows.Select(r => new ShareAccessEntry
        {
            AccountName = r.Str("Account"),
            Sid = TryResolveSid(r.Str("Account")),
            Type = r.Str("Type", "Allow"),
            Right = r.Str("Right") switch { "Full" => ShareAccessRight.Full, "Change" => ShareAccessRight.Change, _ => ShareAccessRight.Read }
        }).ToList();
    }

    private static string RightToken(ShareAccessRight r) => r switch
    {
        ShareAccessRight.Full => "Full",
        ShareAccessRight.Change => "Change",
        _ => "Read"
    };

    public async Task<OperationResult> SetShareAccessAsync(string shareName, string account, ShareAccessRight right, CancellationToken ct = default)
    {
        string? sid = TryResolveSid(account);
        if (sid == null) return OperationResult.Fail($"The account '{account}' could not be resolved on this computer.");

        _log.Audit("Permissions", $"Setting share permission on '{shareName}': {account} -> {right}");
        string n = PsHelpers.Q(shareName), a = PsHelpers.Q(account);
        string script =
            "try { Revoke-SmbShareAccess -Name " + n + " -AccountName " + a + " -Force -Confirm:$false -ErrorAction Stop | Out-Null } catch { }\n" +
            "Grant-SmbShareAccess -Name " + n + " -AccountName " + a + " -AccessRight " + RightToken(right) + " -Force -Confirm:$false | Out-Null";
        var res = await _ps.RunAsync(script, 60, ct);
        if (!res.Success) return OperationResult.Fail($"Could not set the share permission for '{account}'.", res.ErrorText);

        var after = await GetShareAccessAsync(shareName, ct);
        bool ok = after.Any(e => e.Type == "Allow" && e.Right == right && string.Equals(e.Sid, sid, StringComparison.OrdinalIgnoreCase));
        return ok
            ? OperationResult.Ok($"'{account}' now has {right} access to share '{shareName}'.")
            : OperationResult.Fail("The permission was submitted but could not be verified on the share.");
    }

    public async Task<OperationResult> RemoveShareAccessAsync(string shareName, string account, CancellationToken ct = default)
    {
        string? sid = TryResolveSid(account);
        _log.Audit("Permissions", $"Removing share permission on '{shareName}' for {account}");
        string script = "Revoke-SmbShareAccess -Name " + PsHelpers.Q(shareName) + " -AccountName " + PsHelpers.Q(account) + " -Force -Confirm:$false | Out-Null";
        var res = await _ps.RunAsync(script, 60, ct);
        if (!res.Success) return OperationResult.Fail($"Could not remove '{account}' from share '{shareName}'.", res.ErrorText);

        var after = await GetShareAccessAsync(shareName, ct);
        bool still = after.Any(e => sid != null && string.Equals(e.Sid, sid, StringComparison.OrdinalIgnoreCase));
        return still
            ? OperationResult.Fail($"'{account}' is still present in the share permissions.")
            : OperationResult.Ok($"'{account}' removed from share '{shareName}'.");
    }

    public async Task<OperationResult> ReplaceShareAccessAsync(string shareName, IReadOnlyList<ShareAccessEntry> entries, CancellationToken ct = default)
    {
        if (entries.Count == 0) return OperationResult.Fail("A share permission list cannot be replaced with an empty list.");
        _log.Audit("Permissions", $"Replacing the share permission list of '{shareName}' with {entries.Count} entries");

        var wanted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sb = new System.Text.StringBuilder();
        string n = PsHelpers.Q(shareName);
        // Grant first, revoke stale entries afterwards, so the share is never left without access.
        foreach (var e in entries)
        {
            string? sid = e.Sid ?? TryResolveSid(e.AccountName);
            if (sid == null) return OperationResult.Fail($"The account '{e.AccountName}' cannot be resolved on this computer.");
            wanted.Add(sid);
            string a = PsHelpers.Q(sid.StartsWith("S-1-", StringComparison.Ordinal) ? SidToName(sid) : e.AccountName);
            sb.Append("try { Revoke-SmbShareAccess -Name ").Append(n).Append(" -AccountName ").Append(a).Append(" -Force -Confirm:$false -ErrorAction Stop | Out-Null } catch { }\n");
            if (e.Type == "Deny")
                sb.Append("Block-SmbShareAccess -Name ").Append(n).Append(" -AccountName ").Append(a).Append(" -Force -Confirm:$false | Out-Null\n");
            else
                sb.Append("Grant-SmbShareAccess -Name ").Append(n).Append(" -AccountName ").Append(a).Append(" -AccessRight ").Append(RightToken(e.Right)).Append(" -Force -Confirm:$false | Out-Null\n");
        }
        var first = await _ps.RunAsync(sb.ToString(), 120, ct);
        if (!first.Success) return OperationResult.Fail("Could not apply the share permissions.", first.ErrorText);

        var current = await GetShareAccessAsync(shareName, ct);
        foreach (var stale in current.Where(c => c.Sid == null || !wanted.Contains(c.Sid)))
        {
            var r = await RemoveShareAccessAsync(shareName, stale.AccountName, ct);
            if (!r.Success) return r;
        }

        var final = await GetShareAccessAsync(shareName, ct);
        var finalKeys = final.Select(f => (f.Sid ?? f.AccountName).ToUpperInvariant() + "|" + f.Type + "|" + f.Right).ToHashSet();
        foreach (var e in entries)
        {
            string key = ((e.Sid ?? TryResolveSid(e.AccountName)) ?? e.AccountName).ToUpperInvariant() + "|" + e.Type + "|" + e.Right;
            if (!finalKeys.Contains(key)) return OperationResult.Fail($"Verification failed: entry for '{e.AccountName}' is missing after the change.");
        }
        return OperationResult.Ok($"Share permissions of '{shareName}' restored ({entries.Count} entries).");
    }

    // ------------------------------------------------------------------ NTFS permissions

    private static string NtfsLevelText(FileSystemRights r)
    {
        int m = (int)r;
        if ((m & FullMask) == FullMask) return "Full Control";
        if ((m & ModifyMask) == ModifyMask) return "Modify";
        if ((m & ReadMask) == ReadMask) return "Read & Execute";
        return "Special";
    }

    private static string AppliesToText(InheritanceFlags f, PropagationFlags p)
    {
        bool c = f.HasFlag(InheritanceFlags.ContainerInherit), o = f.HasFlag(InheritanceFlags.ObjectInherit);
        string s = c && o ? "This folder, subfolders and files" : c ? "This folder and subfolders" : o ? "This folder and files" : "This folder only";
        if (p.HasFlag(PropagationFlags.InheritOnly)) s = s.Replace("This folder, ", "").Replace("This folder and ", "").Replace("This folder only", "(none)") + " (inherit only)";
        return s;
    }

    public IReadOnlyList<NtfsAccessEntry> GetNtfsAccess(string path)
    {
        var sec = new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access);
        var list = new List<NtfsAccessEntry>();
        foreach (FileSystemAccessRule rule in sec.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            string sid = rule.IdentityReference.Value;
            list.Add(new NtfsAccessEntry
            {
                Sid = sid,
                Identity = SidToName(sid),
                Type = rule.AccessControlType == AccessControlType.Allow ? "Allow" : "Deny",
                Level = NtfsLevelText(rule.FileSystemRights),
                Rights = rule.FileSystemRights.ToString(),
                IsInherited = rule.IsInherited,
                AppliesTo = AppliesToText(rule.InheritanceFlags, rule.PropagationFlags)
            });
        }
        return list;
    }

    private static FileSystemRights RightsFor(NtfsLevel level) => level switch
    {
        NtfsLevel.Read => FileSystemRights.ReadAndExecute,
        NtfsLevel.Modify => FileSystemRights.Modify,
        _ => FileSystemRights.FullControl
    };

    private static string LevelName(NtfsLevel l) => l switch { NtfsLevel.Read => "Read & Execute", NtfsLevel.Modify => "Modify", _ => "Full Control" };

    public OperationResult SetNtfsAccess(string path, string account, NtfsLevel level)
    {
        string? sidText = TryResolveSid(account);
        if (sidText == null) return OperationResult.Fail($"The account '{account}' could not be resolved on this computer.");
        if (!Directory.Exists(path)) return OperationResult.Fail("The folder does not exist: " + path);
        if (sidText is SidSystem or SidAdmins && level != NtfsLevel.FullControl)
            return OperationResult.Fail("Reducing access for SYSTEM or Administrators can lock Windows out of the folder and is blocked.");

        try
        {
            _log.Audit("Permissions", $"Setting NTFS permission on '{path}': {account} -> {level}");
            var sid = new SecurityIdentifier(sidText);
            var di = new DirectoryInfo(path);
            var sec = di.GetAccessControl(AccessControlSections.Access);
            sec.SetAccessRule(new FileSystemAccessRule(sid, RightsFor(level),
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
            di.SetAccessControl(sec);

            bool ok = GetNtfsAccess(path).Any(e => e.Sid == sidText && e.Type == "Allow" && !e.IsInherited && e.Level == LevelName(level));
            return ok
                ? OperationResult.Ok($"'{account}' now has {LevelName(level)} on '{path}'.")
                : OperationResult.Fail("The NTFS permission was submitted but could not be verified.");
        }
        catch (Exception ex)
        {
            _log.Error("Permissions", "SetNtfsAccess failed", ex);
            return OperationResult.Fail("Could not change the NTFS permissions.", ex.Message);
        }
    }

    public OperationResult RemoveNtfsAccess(string path, string account)
    {
        string? sidText = TryResolveSid(account);
        if (sidText == null) return OperationResult.Fail($"The account '{account}' could not be resolved.");
        if (sidText is SidSystem or SidAdmins)
            return OperationResult.Fail("Removing SYSTEM or Administrators from an NTFS ACL is blocked to prevent lock-out.");
        try
        {
            _log.Audit("Permissions", $"Removing explicit NTFS permissions on '{path}' for {account}");
            var sid = new SecurityIdentifier(sidText);
            var di = new DirectoryInfo(path);
            var sec = di.GetAccessControl(AccessControlSections.Access);
            sec.RemoveAccessRuleAll(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
            sec.RemoveAccessRuleAll(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Deny));
            di.SetAccessControl(sec);

            bool stillExplicit = GetNtfsAccess(path).Any(e => e.Sid == sidText && !e.IsInherited);
            return stillExplicit
                ? OperationResult.Fail("Explicit entries for the account are still present.")
                : OperationResult.Ok($"Explicit NTFS entries for '{account}' removed from '{path}'. Inherited entries (if any) remain.");
        }
        catch (Exception ex)
        {
            _log.Error("Permissions", "RemoveNtfsAccess failed", ex);
            return OperationResult.Fail("Could not remove the NTFS permission.", ex.Message);
        }
    }

    public string? GetNtfsSddl(string path)
    {
        try
        {
            return new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access)
                .GetSecurityDescriptorSddlForm(AccessControlSections.Access);
        }
        catch (Exception ex)
        {
            _log.Warn("Permissions", "Could not read NTFS ACL of " + path + ": " + ex.Message);
            return null;
        }
    }

    public OperationResult SetNtfsSddl(string path, string sddl)
    {
        try
        {
            _log.Audit("Permissions", $"Restoring NTFS ACL of '{path}' from SDDL");
            var di = new DirectoryInfo(path);
            var sec = di.GetAccessControl(AccessControlSections.Access);
            sec.SetSecurityDescriptorSddlForm(sddl, AccessControlSections.Access);
            di.SetAccessControl(sec);
            string? now = GetNtfsSddl(path);
            return string.Equals(now, sddl, StringComparison.OrdinalIgnoreCase)
                ? OperationResult.Ok($"NTFS permissions of '{path}' restored.")
                : OperationResult.Fail("The ACL was written but differs from the backup (inheritance may have changed it).");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail("Could not restore the NTFS permissions.", ex.Message);
        }
    }

    // ------------------------------------------------------------------ effective access

    private static string LevelFromMask(int mask)
    {
        if ((mask & FullMask) == FullMask) return "Full Control";
        if ((mask & ModifyMask) == ModifyMask) return "Change / Modify";
        if ((mask & ReadMask) == ReadMask) return "Read";
        if ((mask & ((int)FileSystemRights.ReadData | (int)FileSystemRights.ListDirectory)) != 0) return "Limited";
        return "No access";
    }

    private static int ShareMask(ShareAccessRight r) => r switch
    {
        ShareAccessRight.Full => FullMask,
        ShareAccessRight.Change => ModifyMask,
        _ => ReadMask
    };

    public async Task<EffectiveAccessReport> AnalyzeAsync(string shareName, string path, string principal, CancellationToken ct = default)
    {
        var report = new EffectiveAccessReport { Principal = principal };
        string? sid = TryResolveSid(principal);
        if (sid == null)
        {
            report.Effective = "Unknown";
            report.Notes.Add(new InfoRow("Account", $"'{principal}' could not be resolved on this computer.", Severity.Error));
            return report;
        }

        // Build the approximate group set of the principal's network logon token.
        var membership = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        try
        {
            const string script = @"
foreach ($g in Get-LocalGroup) {
  try { foreach ($m in Get-LocalGroupMember -Group $g.Name -ErrorAction Stop) { [pscustomobject]@{ Group = $g.SID.Value; Member = $m.SID.Value } } } catch { }
}";
            foreach (var r in await _ps.QueryAsync(script, 90, ct))
            {
                string member = r.Str("Member");
                if (!membership.TryGetValue(member, out var l)) membership[member] = l = new List<string>();
                l.Add(r.Str("Group"));
            }
        }
        catch (Exception ex)
        {
            _log.Warn("Permissions", "Group membership lookup failed: " + ex.Message);
        }

        var token = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { sid, SidEveryone, SidNetwork };
        bool isGuest = sid.EndsWith("-501", StringComparison.Ordinal) || sid == SidEveryone;
        if (!isGuest) token.Add(SidAuthUsers);
        var queue = new Queue<string>(token);
        while (queue.Count > 0)
        {
            string cur = queue.Dequeue();
            if (membership.TryGetValue(cur, out var groups))
                foreach (var g in groups)
                    if (token.Add(g)) queue.Enqueue(g);
        }

        // Share level
        int shareAllow = 0, shareDeny = 0;
        var shareAcl = await GetShareAccessAsync(shareName, ct);
        foreach (var e in shareAcl)
        {
            if (e.Sid == null || !token.Contains(e.Sid)) continue;
            if (e.Type == "Deny") shareDeny |= ShareMask(e.Right); else shareAllow |= ShareMask(e.Right);
        }
        int shareMask = shareAllow & ~shareDeny;

        // NTFS level
        int ntfsAllow = 0, ntfsDeny = 0;
        IReadOnlyList<NtfsAccessEntry> ntfs = Array.Empty<NtfsAccessEntry>();
        try { ntfs = GetNtfsAccess(path); }
        catch (Exception ex) { report.Notes.Add(new InfoRow("NTFS", "ACL could not be read: " + ex.Message, Severity.Error)); }
        var sec = new DirectoryInfo(path);
        try
        {
            foreach (FileSystemAccessRule rule in sec.GetAccessControl(AccessControlSections.Access).GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (!token.Contains(rule.IdentityReference.Value)) continue;
                if (rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly)) continue;
                if (rule.AccessControlType == AccessControlType.Deny) ntfsDeny |= (int)rule.FileSystemRights;
                else ntfsAllow |= (int)rule.FileSystemRights;
            }
        }
        catch { /* reported above */ }
        int ntfsMask = ntfsAllow & ~ntfsDeny;

        int effective = shareMask & ntfsMask;
        report.ShareLevel = LevelFromMask(shareMask);
        report.NtfsLevel = LevelFromMask(ntfsMask);
        report.Effective = LevelFromMask(effective);

        if (shareMask == 0) report.Notes.Add(new InfoRow("Share level", "No share permission applies to this account, so network access is denied.", Severity.Error));
        if (ntfsMask == 0) report.Notes.Add(new InfoRow("NTFS level", "No NTFS permission applies to this account, so access is denied even if the share allows it.", Severity.Error));
        if (shareMask != 0 && ntfsMask != 0 && ShareMask(ShareAccessRight.Full) == shareMask && effective != shareMask)
            report.Notes.Add(new InfoRow("Most restrictive wins", "The share allows more than NTFS does. NTFS limits the effective access.", Severity.Info));
        else if (shareMask != 0 && ntfsMask != 0 && effective != ntfsMask)
            report.Notes.Add(new InfoRow("Most restrictive wins", "NTFS allows more than the share does. The share permission limits the effective access.", Severity.Info));
        if (shareDeny != 0 || ntfsDeny != 0)
            report.Notes.Add(new InfoRow("Deny entries", "A Deny entry applies and overrides Allow entries for the denied rights.", Severity.Warning));

        foreach (var e in shareAcl.Where(x => x.Type == "Allow" && x.Sid == SidEveryone && x.Right == ShareAccessRight.Full))
            report.Notes.Add(new InfoRow("Everyone: Full Control", "The share grants Everyone Full Control. Real protection depends entirely on NTFS.", Severity.Warning));
        if (!ntfs.Any(n => n.Sid == SidAdmins || n.Sid == SidSystem))
            report.Notes.Add(new InfoRow("NTFS", "Neither SYSTEM nor Administrators appear in the NTFS ACL, which is unusual.", Severity.Warning));

        report.Notes.Add(new InfoRow("Estimate",
            "Calculated from share and NTFS ACLs and local group membership. Domain group nesting, UAC remote token filtering for local administrators " +
            "(LocalAccountTokenFilterPolicy), Guest/anonymous policy and the owner's implicit rights are not evaluated.", Severity.Info));
        return report;
    }
}
