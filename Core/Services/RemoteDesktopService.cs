namespace SmbForge.Core.Services;

public interface IRemoteDesktopService
{
    Task<RemoteDesktopState> GetStateAsync(string profile, CancellationToken ct = default);
    Task<OperationResult> SetEnabledAsync(bool enable, string profile, CancellationToken ct = default);
    Task<OperationResult> SetNlaAsync(bool required, CancellationToken ct = default);
    Task<OperationResult> AddUserAsync(string account, CancellationToken ct = default);
    Task<OperationResult> RemoveUserAsync(string account, CancellationToken ct = default);
}

/// <summary>
/// Manages incoming Remote Desktop: fDenyTSConnections, NLA, the TermService service, the 'Remote Desktop' firewall rule group
/// and the local 'Remote Desktop Users' group (found by SID so it works on every Windows language).
/// </summary>
public sealed class RemoteDesktopService : IRemoteDesktopService
{
    public const string RdpFirewallGroup = "@FirewallAPI.dll,-28752";
    private const string TsKey = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
    private const string RdpTcpKey = TsKey + @"\WinStations\RDP-Tcp";
    private const string RdpUsersSid = "S-1-5-32-555";

    private readonly IPowerShellRunner _ps;
    private readonly IWindowsServiceManager _svc;
    private readonly IAdvancedSharingService _adv;
    private readonly IAppLogger _log;

    public RemoteDesktopService(IPowerShellRunner ps, IWindowsServiceManager svc, IAdvancedSharingService adv, IAppLogger log)
    {
        _ps = ps;
        _svc = svc;
        _adv = adv;
        _log = log;
    }

    public async Task<RemoteDesktopState> GetStateAsync(string profile, CancellationToken ct = default)
    {
        var os = WindowsInfo.Detect();
        var st = new RemoteDesktopState { Profile = profile };
        if (os.IsHome)
        {
            st.Supported = false;
            st.UnsupportedReason = "Windows Home editions can connect to other PCs but cannot accept incoming Remote Desktop connections. Windows Pro, Enterprise or Education is required.";
        }

        st.Enabled = SystemRegistry.GetDword(TsKey, "fDenyTSConnections") == 0;
        st.NlaRequired = SystemRegistry.GetDword(RdpTcpKey, "UserAuthentication") != 0;
        st.Port = SystemRegistry.GetDword(RdpTcpKey, "PortNumber") ?? 3389;
        var svc = _svc.Query("TermService");
        st.ServiceText = svc.Exists ? svc.Status + " / " + svc.StartText : "Not installed";

        const string script = @"
$rules = @(); $users = @()
try { $rules = @(Get-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction Stop | Where-Object { [string]$_.Direction -eq 'Inbound' } |
  ForEach-Object { [pscustomobject]@{ Enabled = ([string]$_.Enabled -eq 'True'); Mask = [int]$_.Profile } }) } catch { }
try { $g = Get-LocalGroup -SID 'S-1-5-32-555'
  $users = @(Get-LocalGroupMember -Group $g.Name -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Sid = $_.SID.Value } }) } catch { }
[pscustomobject]@{ Rules = $rules; Users = $users }";
        try
        {
            var rows = await _ps.QueryAsync(script, 90, ct);
            if (rows.Count > 0)
            {
                var scoped = rows[0].Arr("Rules").Where(r => AdvancedSharingService.IsManagedFor(profile, r.Int("Mask"))).ToList();
                st.FirewallTotal = scoped.Count;
                st.FirewallEnabled = scoped.Count(r => r.Bool("Enabled"));
                st.Firewall = scoped.Count == 0 ? ToggleState.Unknown
                    : st.FirewallEnabled == scoped.Count ? ToggleState.Enabled
                    : st.FirewallEnabled == 0 ? ToggleState.Disabled : ToggleState.Partial;
                st.Users = rows[0].Arr("Users").Select(u => new PrincipalInfo { Name = u.Str("Name"), Sid = u.Str("Sid") }).ToList();
            }
        }
        catch (Exception ex)
        {
            _log.Warn("RemoteDesktop", "Could not read firewall/user data: " + ex.Message);
        }
        return st;
    }

    public async Task<OperationResult> SetEnabledAsync(bool enable, string profile, CancellationToken ct = default)
    {
        _log.Audit("RemoteDesktop", $"{(enable ? "Enabling" : "Disabling")} Remote Desktop (profile {profile})");
        try
        {
            if (enable)
            {
                if (WindowsInfo.Detect().IsHome)
                    return OperationResult.Fail("Windows Home cannot accept incoming Remote Desktop connections.");

                SystemRegistry.SetDword(TsKey, "fDenyTSConnections", 0);
                var notes = new List<string>();
                var svc = await _svc.EnsureAutomaticAndRunningAsync("TermService");
                if (!svc.Success) notes.Add(svc.Message);

                var fw = await _adv.SetRuleGroupAsync(RdpFirewallGroup, profile, true, "Remote Desktop", ct);
                if (SystemRegistry.GetDword(TsKey, "fDenyTSConnections") != 0)
                    return OperationResult.Fail("The Remote Desktop setting did not change.");
                if (!fw.Success)
                    return OperationResult.Fail("Remote Desktop is switched on, but the firewall rules for the " + profile + " profile could not be opened, so other PCs cannot connect yet.", fw.Message + " " + fw.Details);
                return OperationResult.Ok($"Remote Desktop is on for the {profile} profile (TCP {SystemRegistry.GetDword(RdpTcpKey, "PortNumber") ?? 3389}).",
                    string.Join(" | ", notes));
            }

            SystemRegistry.SetDword(TsKey, "fDenyTSConnections", 1);
            foreach (var p in new[] { "Private", "Domain", "Public" })
                await _adv.SetRuleGroupAsync(RdpFirewallGroup, p, false, "Remote Desktop", ct); // best effort per profile
            return SystemRegistry.GetDword(TsKey, "fDenyTSConnections") == 1
                ? OperationResult.Ok("Remote Desktop is off and its firewall rules are closed. Existing sessions are not disconnected.")
                : OperationResult.Fail("The Remote Desktop setting did not change.");
        }
        catch (Exception ex)
        {
            _log.Error("RemoteDesktop", "SetEnabled failed", ex);
            return OperationResult.Fail("Could not change Remote Desktop.", ex.Message);
        }
    }

    public Task<OperationResult> SetNlaAsync(bool required, CancellationToken ct = default)
    {
        _log.Audit("RemoteDesktop", $"Setting Network Level Authentication to {(required ? "required" : "NOT required")}");
        try
        {
            SystemRegistry.SetDword(RdpTcpKey, "UserAuthentication", required ? 1 : 0);
            bool ok = (SystemRegistry.GetDword(RdpTcpKey, "UserAuthentication") == 1) == required;
            return Task.FromResult(ok
                ? OperationResult.Ok("Network Level Authentication is now " + (required ? "required." : "NOT required (less secure). It applies to new connections."))
                : OperationResult.Fail("The NLA setting did not change as expected."));
        }
        catch (Exception ex)
        {
            return Task.FromResult(OperationResult.Fail("Could not change NLA.", ex.Message));
        }
    }

    public async Task<OperationResult> AddUserAsync(string account, CancellationToken ct = default)
    {
        string? sid = PermissionService.TryResolveSid(account);
        if (sid == null) return OperationResult.Fail($"The account '{account}' could not be found on this computer.");
        _log.Audit("RemoteDesktop", $"Adding '{account}' to Remote Desktop Users");
        string script =
            "$g = Get-LocalGroup -SID '" + RdpUsersSid + "'\n" +
            "Add-LocalGroupMember -Group $g.Name -Member " + PsHelpers.Q(account) + "\n" +
            "if (-not (@(Get-LocalGroupMember -Group $g.Name) | Where-Object { $_.SID.Value -eq " + PsHelpers.Q(sid) + " })) { throw 'The account is not in the group after the change.' }";
        var res = await _ps.RunAsync(script, 60, ct);
        return res.Success
            ? OperationResult.Ok($"'{account}' may now connect with Remote Desktop.")
            : OperationResult.Fail($"Could not add '{account}'.", res.ErrorText);
    }

    public async Task<OperationResult> RemoveUserAsync(string account, CancellationToken ct = default)
    {
        string? sid = PermissionService.TryResolveSid(account);
        _log.Audit("RemoteDesktop", $"Removing '{account}' from Remote Desktop Users");
        string script =
            "$g = Get-LocalGroup -SID '" + RdpUsersSid + "'\n" +
            "Remove-LocalGroupMember -Group $g.Name -Member " + PsHelpers.Q(sid ?? account) + "\n" +
            (sid == null ? "" :
            "if (@(Get-LocalGroupMember -Group $g.Name) | Where-Object { $_.SID.Value -eq " + PsHelpers.Q(sid) + " }) { throw 'The account is still in the group.' }");
        var res = await _ps.RunAsync(script, 60, ct);
        return res.Success
            ? OperationResult.Ok($"'{account}' removed from Remote Desktop Users. Administrators can still connect.")
            : OperationResult.Fail($"Could not remove '{account}'.", res.ErrorText);
    }
}
