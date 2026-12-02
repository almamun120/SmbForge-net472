using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace SmbForge.Core.Services;

public interface IDashboardService
{
    Task<DashboardSnapshot> GetSnapshotAsync(CancellationToken ct = default);
}

public sealed class DashboardService : IDashboardService
{
    private const string Script = @"
$srv = Get-SmbServerConfiguration
$shares = @(Get-SmbShare)
$fw = @(); $prof = @(); $dom = ''; $inDomain = $false
try { $fw = @(Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Enabled = ([string]$_.Enabled -eq 'True') } }) } catch { }
try { $prof = @(Get-NetConnectionProfile | ForEach-Object { [pscustomobject]@{ Alias = $_.InterfaceAlias; Name = $_.Name; Category = [string]$_.NetworkCategory } }) } catch { }
try { $cs = Get-CimInstance Win32_ComputerSystem; $dom = [string]$cs.Domain; $inDomain = [bool]$cs.PartOfDomain } catch { }
[pscustomobject]@{
  Smb1 = [bool]$srv.EnableSMB1Protocol; Smb2 = [bool]$srv.EnableSMB2Protocol
  Total = $shares.Count
  Special = @($shares | Where-Object { $_.Special }).Count
  Hidden = @($shares | Where-Object { -not $_.Special -and $_.Name.EndsWith('$') }).Count
  Connections = ($shares | Measure-Object -Property CurrentUsers -Sum).Sum
  Firewall = $fw; Profiles = $prof; Domain = $dom; InDomain = $inDomain
}";

    private readonly IPowerShellRunner _ps;
    private readonly IWindowsServiceManager _svc;
    private readonly RebootTracker _reboot;
    private readonly IAppLogger _log;

    public DashboardService(IPowerShellRunner ps, IWindowsServiceManager svc, RebootTracker reboot, IAppLogger log)
    {
        _ps = ps;
        _svc = svc;
        _reboot = reboot;
        _log = log;
    }

    public async Task<DashboardSnapshot> GetSnapshotAsync(CancellationToken ct = default)
    {
        var os = WindowsInfo.Detect();
        var snap = new DashboardSnapshot { OsText = os.Description + (os.IsSupported ? "" : " (unsupported)"), Time = DateTime.Now };
        if (!string.IsNullOrEmpty(os.SupportNote)) snap.Attention.Add(new InfoRow("Windows version", os.SupportNote, Severity.Warning));

        JsonElement d = default;
        bool haveData = false;
        try
        {
            var rows = await _ps.QueryAsync(Script, 120, ct);
            if (rows.Count > 0) { d = rows[0]; haveData = true; }
        }
        catch (Exception ex)
        {
            _log.Error("Dashboard", "Could not read dashboard data", ex);
            snap.Attention.Add(new InfoRow("Data", "SMB/firewall data could not be read: " + ex.Message, Severity.Error));
        }

        // ---- SMB card
        var smb = new DashboardCard { Title = "SMB status" };
        if (haveData)
        {
            bool smb1 = d.Bool("Smb1"), smb2 = d.Bool("Smb2");
            int smb1ClientStart = SystemRegistry.GetDword(@"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start") ?? -1;
            string clientText = smb1ClientStart == -1 ? "Not installed" : smb1ClientStart == 4 ? "Disabled" : "Enabled";
            smb.Headline = smb1 ? "SMB 1.0 is ENABLED" : smb2 ? "Secure: SMB 2/3 only" : "SMB 2/3 is disabled";
            smb.Level = smb1 ? Severity.Warning : smb2 ? Severity.Ok : Severity.Error;
            smb.Rows.Add(new InfoRow("SMB 1.0 server", smb1 ? "Enabled" : "Disabled", smb1 ? Severity.Warning : Severity.Ok));
            smb.Rows.Add(new InfoRow("SMB 1.0 client driver", clientText, clientText == "Enabled" ? Severity.Warning : Severity.Ok));
            smb.Rows.Add(new InfoRow("SMB 2/3 server", smb2 ? "Enabled" : "Disabled", smb2 ? Severity.Ok : Severity.Error));
            if (smb1) snap.Attention.Add(new InfoRow("SMB 1.0", "The SMB 1.0 server protocol is enabled. It is obsolete and insecure.", Severity.Warning));
            if (!smb2) snap.Attention.Add(new InfoRow("SMB 2/3", "The SMB 2/3 server protocol is disabled; modern clients cannot connect.", Severity.Error));
        }
        else { smb.Headline = "Unavailable"; smb.Level = Severity.Error; }
        snap.Cards.Add(smb);

        // ---- Shares card
        var shares = new DashboardCard { Title = "Shared folders" };
        if (haveData)
        {
            int total = d.Int("Total"), special = d.Int("Special"), hidden = d.Int("Hidden");
            int user = total - special - hidden;
            shares.Headline = (total - special) + " share" + (total - special == 1 ? "" : "s");
            shares.Level = Severity.Info;
            shares.Rows.Add(new InfoRow("Visible shares", user.ToString()));
            shares.Rows.Add(new InfoRow("Hidden shares ($)", hidden.ToString()));
            shares.Rows.Add(new InfoRow("Administrative shares", special.ToString()));
            shares.Rows.Add(new InfoRow("Open connections", d.Int("Connections").ToString()));
        }
        else shares.Headline = "Unavailable";
        snap.Cards.Add(shares);

        // ---- Network card
        var profiles = haveData ? d.Arr("Profiles").ToList() : new List<JsonElement>();
        var net = new DashboardCard { Title = "Network", Headline = Environment.MachineName, Level = Severity.Info };
        if (haveData)
            net.Rows.Add(new InfoRow(d.Bool("InDomain") ? "Domain" : "Workgroup", d.Str("Domain", "-")));
        try
        {
            foreach (var n in NetworkInterface.GetAllNetworkInterfaces()
                         .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                                     n.NetworkInterfaceType is not (NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)))
            {
                var ip = n.GetIPProperties().UnicastAddresses
                    .FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork)?.Address.ToString() ?? "no IPv4";
                string category = profiles.FirstOrDefault(p => p.Str("Alias") == n.Name).Str("Category");
                string text = ip + (string.IsNullOrEmpty(category) ? "" : "  (" + category + ")");
                net.Rows.Add(new InfoRow(n.Name, text, category == "Public" ? Severity.Warning : Severity.Info));
            }
        }
        catch (Exception ex) { net.Rows.Add(new InfoRow("Adapters", "Could not be listed: " + ex.Message, Severity.Warning)); }
        snap.Cards.Add(net);

        // ---- Firewall card
        var fwCard = new DashboardCard { Title = "Windows Firewall" };
        if (haveData)
        {
            var fw = d.Arr("Firewall").ToList();
            int off = fw.Count(p => !p.Bool("Enabled"));
            fwCard.Headline = fw.Count == 0 ? "Unknown" : off == 0 ? "On for all profiles" : off + " profile(s) off";
            fwCard.Level = fw.Count == 0 ? Severity.Info : off == 0 ? Severity.Ok : Severity.Warning;
            foreach (var p in fw)
                fwCard.Rows.Add(new InfoRow(p.Str("Name"), p.Bool("Enabled") ? "On" : "Off", p.Bool("Enabled") ? Severity.Ok : Severity.Warning));
            if (off > 0) snap.Attention.Add(new InfoRow("Firewall", "Windows Firewall is off for at least one profile.", Severity.Warning));
        }
        else fwCard.Headline = "Unavailable";
        snap.Cards.Add(fwCard);

        // ---- Services card
        var svcCard = new DashboardCard { Title = "Services", Level = Severity.Ok };
        int problems = 0;
        foreach (var (name, label, required) in new[]
                 {
                     ("LanmanServer", "Server", true), ("LanmanWorkstation", "Workstation", true),
                     ("fdPHost", "Function Discovery Host", false), ("FDResPub", "Function Discovery Publication", false)
                 })
        {
            var s = _svc.Query(name);
            bool bad = required && (!s.Exists || !s.IsRunning);
            if (bad) problems++;
            svcCard.Rows.Add(new InfoRow(label, !s.Exists ? "Missing" : s.Status + " / " + s.StartText,
                bad ? Severity.Error : s.IsRunning ? Severity.Ok : Severity.Info));
            if (bad) snap.Attention.Add(new InfoRow(label + " service", "The " + label + " service is not running.", Severity.Error));
        }
        svcCard.Headline = problems == 0 ? "File sharing services OK" : problems + " service problem(s)";
        svcCard.Level = problems == 0 ? Severity.Ok : Severity.Error;
        snap.Cards.Add(svcCard);

        // ---- Remote and printing card
        var remote = new DashboardCard { Title = "Remote, printing and media" };
        bool rdpOn = SystemRegistry.GetDword(@"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections") == 0;
        bool nla = SystemRegistry.GetDword(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication") != 0;
        remote.Headline = rdpOn ? "Remote Desktop is ON" : "Remote Desktop is off";
        remote.Level = rdpOn ? (nla ? Severity.Warning : Severity.Error) : Severity.Ok;
        remote.Rows.Add(new InfoRow("Remote Desktop", rdpOn ? "Enabled" : "Disabled", rdpOn ? Severity.Warning : Severity.Ok));
        if (rdpOn) remote.Rows.Add(new InfoRow("NLA", nla ? "Required" : "NOT required", nla ? Severity.Ok : Severity.Error));
        foreach (var (svcName, svcLabel, warnWhenOn) in new[]
                 {
                     ("Spooler", "Print Spooler", false), ("SSDPSRV", "UPnP discovery (SSDP)", false),
                     ("upnphost", "UPnP Device Host", true), ("WMPNetworkSvc", "DLNA media server", true)
                 })
        {
            var q = _svc.Query(svcName);
            bool active = q.Exists && q.IsRunning;
            remote.Rows.Add(new InfoRow(svcLabel, !q.Exists ? "Not installed" : q.Status,
                warnWhenOn && active ? Severity.Warning : active ? Severity.Ok : Severity.Info));
        }
        if (rdpOn && !nla) snap.Attention.Add(new InfoRow("Remote Desktop", "Remote Desktop is on and Network Level Authentication is NOT required.", Severity.Error));
        snap.Cards.Add(remote);

        // ---- Restart card
        var reasons = _reboot.AllReasons();
        var rb = new DashboardCard
        {
            Title = "Pending restart",
            Headline = reasons.Count == 0 ? "No restart pending" : "Restart required",
            Level = reasons.Count == 0 ? Severity.Ok : Severity.Warning
        };
        foreach (var r in reasons) rb.Rows.Add(new InfoRow("Reason", r, Severity.Warning));
        if (reasons.Count == 0) rb.Rows.Add(new InfoRow("Status", "Nothing is waiting for a restart"));
        else snap.Attention.Add(new InfoRow("Restart", "A restart is pending: " + string.Join("; ", reasons), Severity.Warning));
        snap.Cards.Add(rb);

        return snap;
    }
}
