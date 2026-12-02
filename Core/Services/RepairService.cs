namespace SmbForge.Core.Services;

public interface IRepairService
{
    /// <summary>Scan Only mode: read-only diagnostics. Nothing is modified.</summary>
    Task<IReadOnlyList<DiagnosticFinding>> ScanAsync(CancellationToken ct = default);

    /// <summary>Applies the single repair attached to a finding. Callers must have obtained user confirmation.</summary>
    Task<OperationResult> ApplyRepairAsync(DiagnosticFinding finding, CancellationToken ct = default);
}

/// <summary>
/// Diagnoses and repairs common file-sharing problems. Repairs are deliberately limited to changes that restore
/// default Windows behaviour. It never enables SMB 1.0, never turns the firewall off, never opens the Public profile,
/// and never lowers authentication policy.
/// </summary>
public sealed class RepairService : IRepairService
{
    private const string ScanScript = @"
$srv = Get-SmbServerConfiguration
$cli = Get-SmbClientConfiguration
$fw = @(); $fps = @(); $block = @(); $prof = @(); $bind = @(); $shares = @(); $listen = -1; $errs = @()
try { $listen = @(Get-NetTCPConnection -State Listen -LocalPort 445 -ErrorAction Stop).Count } catch { $listen = 0 }
try { $fw = @(Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Enabled = ([string]$_.Enabled -eq 'True') } }) } catch { $errs += 'firewall profiles: ' + $_.Exception.Message }
try { $fps = @(Get-NetFirewallRule -Group '@FirewallAPI.dll,-28502' -ErrorAction Stop | Where-Object { [string]$_.Direction -eq 'Inbound' } |
      ForEach-Object { [pscustomobject]@{ Name = $_.Name; Display = $_.DisplayName; Enabled = ([string]$_.Enabled -eq 'True'); Mask = [int]$_.Profile } }) } catch { $errs += 'firewall rules: ' + $_.Exception.Message }
try { $block = @(Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True -ErrorAction Stop | ForEach-Object {
        $p = $_ | Get-NetFirewallPortFilter
        if ([string]$p.Protocol -eq 'TCP' -and (@($p.LocalPort) -contains '445')) { [pscustomobject]@{ Name = $_.DisplayName } } }) } catch { }
try { $prof = @(Get-NetConnectionProfile | ForEach-Object { [pscustomobject]@{ Alias = $_.InterfaceAlias; Category = [string]$_.NetworkCategory } }) } catch { }
try { $bind = @(Get-NetAdapterBinding -ComponentID ms_server -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Enabled = [bool]$_.Enabled } }) } catch { }
try { $shares = @(Get-SmbShare | Where-Object { -not $_.Special } | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Path = $_.Path } }) } catch { $errs += 'shares: ' + $_.Exception.Message }
[pscustomobject]@{
  Smb1 = [bool]$srv.EnableSMB1Protocol; Smb2 = [bool]$srv.EnableSMB2Protocol
  ServerSigning = [bool]$srv.RequireSecuritySignature; ClientSigning = [bool]$cli.RequireSecuritySignature
  Listen445 = $listen; Firewall = $fw; Fps = $fps; Block445 = $block; Profiles = $prof; Bindings = $bind; Shares = $shares; Errors = $errs
}";

    private readonly IPowerShellRunner _ps;
    private readonly IWindowsServiceManager _svc;
    private readonly ISmbConfigService _smb;
    private readonly IAdvancedSharingService _adv;
    private readonly INetworkBindingService _bindings;
    private readonly IAppLogger _log;

    public RepairService(IPowerShellRunner ps, IWindowsServiceManager svc, ISmbConfigService smb,
        IAdvancedSharingService adv, INetworkBindingService bindings, IAppLogger log)
    {
        _ps = ps;
        _svc = svc;
        _smb = smb;
        _adv = adv;
        _bindings = bindings;
        _log = log;
    }

    private static DiagnosticFinding F(string id, string cat, string title, Severity level, string details,
        string? repairId = null, string? repair = null) =>
        DiagnosticFinding.Create(id, cat, title, level, details, repairId, repair);

    // ------------------------------------------------------------------ scan

    public async Task<IReadOnlyList<DiagnosticFinding>> ScanAsync(CancellationToken ct = default)
    {
        var list = new List<DiagnosticFinding>();
        _log.Info("Repair", "Starting diagnostic scan (read-only)");

        var os = WindowsInfo.Detect();
        list.Add(os.IsSupported && string.IsNullOrEmpty(os.SupportNote)
            ? F("os", "System", "Windows version", Severity.Ok, os.Description)
            : F("os", "System", "Windows version", Severity.Warning, os.Description + ". " + os.SupportNote));

        // Services
        CheckService(list, "LanmanServer", "Server service (LanmanServer)", true);
        CheckService(list, "LanmanWorkstation", "Workstation service (LanmanWorkstation)", true);
        CheckDriver(list, "srv2", "SMB 2.0 server driver (srv2)");
        CheckDriver(list, "mrxsmb", "SMB redirector (mrxsmb)");
        CheckDriver(list, "mrxsmb20", "SMB 2.0 client driver (mrxsmb20)");
        CheckService(list, "Dnscache", "DNS Client (Dnscache)", false);
        CheckService(list, "Spooler", "Print Spooler (needed for printer sharing)", false);
        CheckService(list, "fdPHost", "Function Discovery Provider Host (network discovery)", false);
        CheckService(list, "FDResPub", "Function Discovery Resource Publication (network discovery)", false);

        // Live data
        JsonElement d;
        try
        {
            var rows = await _ps.QueryAsync(ScanScript, 240, ct);
            if (rows.Count == 0) throw new PowerShellException("No diagnostic data returned.");
            d = rows[0];
        }
        catch (Exception ex)
        {
            list.Add(F("data", "System", "Diagnostic data", Severity.Error, "Could not read SMB/firewall data: " + ex.Message));
            AddRegistryChecks(list);
            return list;
        }

        // SMB protocol configuration
        bool smb1 = d.Bool("Smb1"), smb2 = d.Bool("Smb2");
        list.Add(smb2
            ? F("smb.smb2", "SMB protocol", "SMB 2/3 server protocol", Severity.Ok, "Enabled")
            : F("smb.smb2", "SMB protocol", "SMB 2/3 server protocol", Severity.Error,
                "Disabled. Modern Windows clients cannot reach this computer's shares.",
                "smb:enable-smb2", "Enable the SMB 2/3 server protocol"));
        list.Add(smb1
            ? F("smb.smb1", "SMB protocol", "SMB 1.0 server protocol", Severity.Warning,
                "Enabled. SMB 1.0 is obsolete and insecure. Disable it on the SMB Management page unless a legacy device needs it. Repair never changes this.")
            : F("smb.smb1", "SMB protocol", "SMB 1.0 server protocol", Severity.Ok, "Disabled (recommended)"));
        if (d.Bool("ServerSigning") || d.Bool("ClientSigning"))
            list.Add(F("smb.signing", "SMB protocol", "SMB signing is required", Severity.Info,
                "Required signing blocks some NAS devices and guest connections. Not changed automatically."));

        // Listening port
        int listen = d.Int("Listen445", -1);
        list.Add(listen > 0
            ? F("net.445", "Network", "TCP port 445 listener", Severity.Ok, "The SMB server is listening.")
            : F("net.445", "Network", "TCP port 445 listener", Severity.Error,
                "Nothing is listening on TCP 445, so other computers cannot connect. Usually caused by LanmanServer being stopped, SMB 2/3 being disabled, or broken bindings."));

        // Firewall
        foreach (var p in d.Arr("Firewall"))
            if (!p.Bool("Enabled"))
                list.Add(F("fw.profile." + p.Str("Name"), "Firewall", $"Windows Firewall is off for the {p.Str("Name")} profile", Severity.Warning,
                    "This is not a sharing fault, but the computer is unprotected on that network type. Re-enable it in Windows Security. Repair never changes the firewall profile state."));

        var profiles = d.Arr("Profiles").ToList();
        var activeCategories = profiles.Select(p => p.Str("Category")).Distinct().ToList();
        var fps = d.Arr("Fps").Select(r => (Name: r.Str("Name"), Display: r.Str("Display"), Enabled: r.Bool("Enabled"), Mask: r.Int("Mask"))).ToList();

        foreach (string cat in new[] { "Private", "DomainAuthenticated" })
        {
            if (!activeCategories.Contains(cat)) continue;
            string profile = cat == "Private" ? "Private" : "Domain";
            var scoped = fps.Where(r => AdvancedSharingService.IsManagedFor(profile, r.Mask)).ToList();
            var smbIn = scoped.FirstOrDefault(r => r.Name == "FPS-SMB-In-TCP");
            int off = scoped.Count(r => !r.Enabled);
            if (smbIn.Name != null && !smbIn.Enabled)
                list.Add(F("fw.fps." + profile, "Firewall", $"File and Printer Sharing (SMB-In) blocked on {profile} network", Severity.Error,
                    $"The inbound rule for TCP 445 is disabled, so other computers cannot reach your shares. ({off} rule(s) of the group disabled)",
                    "fw:fps:" + profile, $"Enable File and Printer Sharing firewall rules for the {profile} profile"));
            else if (scoped.Count > 0)
                list.Add(F("fw.fps." + profile, "Firewall", $"File and Printer Sharing rules ({profile})", off == 0 ? Severity.Ok : Severity.Info,
                    off == 0 ? "All rules are enabled." : $"SMB-In is enabled; {off} other rule(s) of the group are disabled (for example ICMP echo or printing)."));
        }
        if (activeCategories.Contains("Public"))
            list.Add(F("net.public", "Network", "A connected network is classified Public", Severity.Info,
                "Windows blocks file sharing on Public networks by design. If this is a trusted network, change it to Private on the Advanced Sharing page. This is never done automatically."));
        foreach (var b in d.Arr("Block445"))
            list.Add(F("fw.block445." + b.Str("Name"), "Firewall", "Block rule affecting TCP 445", Severity.Error,
                $"The inbound block rule '{b.Str("Name")}' overrides allow rules for port 445. Remove or disable it manually; third-party rules are never changed automatically."));

        // Adapter binding
        var disabledBindings = d.Arr("Bindings").Where(b => !b.Bool("Enabled")).Select(b => b.Str("Name")).ToList();
        if (disabledBindings.Count > 0)
            list.Add(F("net.binding", "Network", "'File and Printer Sharing for Microsoft Networks' unbound", Severity.Warning,
                "Disabled on adapter(s): " + string.Join(", ", disabledBindings) + ". Shares are not reachable through those adapters.",
                "bind:ms_server", "Re-enable the binding on those adapters"));
        else
            list.Add(F("net.binding", "Network", "File and Printer Sharing adapter binding", Severity.Ok, "Bound on all adapters."));

        // Registry-level binding rebuild (ShareFix technique)
        var missing = _bindings.FindMissingEntries();
        list.Add(missing.Count == 0
            ? F("net.linkage", "Network", "NetBT / Server / Workstation registry bindings", Severity.Ok, "All per-adapter bindings are present.")
            : F("net.linkage", "Network", "NetBT / Server / Workstation registry bindings are incomplete", Severity.Error,
                $"{missing.Count} expected entr{(missing.Count == 1 ? "y is" : "ies are")} missing (for example after a Windows upgrade or Hyper-V install). Typical symptom: the share opens via localhost but not via the LAN IP. First: " + missing[0],
                "linkage:rebuild", "Add the missing bindings (additive only; nothing is removed). Requires a restart."));

        // Shares
        foreach (var s in d.Arr("Shares"))
        {
            string path = s.Str("Path");
            if (path.Length > 0 && !Directory.Exists(path))
                list.Add(F("share.path." + s.Str("Name"), "Shares", $"Share '{s.Str("Name")}' points to a missing folder", Severity.Warning,
                    $"'{path}' does not exist. Remove or recreate the share on the Shares page."));
        }
        foreach (var e in d.Arr("Errors")) list.Add(F("data.err", "System", "Partial data", Severity.Info, e.GetString() ?? ""));

        AddRegistryChecks(list);
        _log.Info("Repair", $"Scan complete: {list.Count(f => f.Level == Severity.Error)} error(s), {list.Count(f => f.Level == Severity.Warning)} warning(s)");
        return list;
    }

    private void AddRegistryChecks(List<DiagnosticFinding> list)
    {
        int? guest = SystemRegistry.GetDword(@"SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters", "AllowInsecureGuestAuth");
        if (guest != 1)
            list.Add(F("auth.guest", "Authentication", "Insecure guest logons are blocked", Severity.Info,
                "This is the secure default. Connecting to NAS devices that only offer guest access fails because of it. Windows Repair does not change it; use a user account on the device instead."));
        else
            list.Add(F("auth.guest", "Authentication", "Insecure guest logons are allowed", Severity.Warning,
                "Allows unauthenticated, unsigned SMB sessions to servers. Consider disabling the policy 'Enable insecure guest logons'."));

        var reboot = RebootTracker.DetectSystemReasons();
        list.Add(reboot.Count == 0
            ? F("reboot", "System", "Pending restart", Severity.Ok, "No restart is pending.")
            : F("reboot", "System", "A restart is pending", Severity.Warning, string.Join("; ", reboot) + ". Restart before judging other results."));
    }

    private void CheckService(List<DiagnosticFinding> list, string name, string label, bool required)
    {
        var s = _svc.Query(name);
        string id = "svc." + name;
        if (!s.Exists)
        {
            list.Add(F(id, "Services", label, required ? Severity.Error : Severity.Warning, "The service does not exist on this system."));
            return;
        }
        if (s.StartMode == StartMode.Disabled)
        {
            list.Add(F(id, "Services", label, required ? Severity.Error : Severity.Warning,
                $"Startup type is Disabled (status: {s.Status}).",
                $"svc:{name}:{(required ? "Automatic" : "Manual")}:start", $"Set '{name}' to {(required ? "Automatic" : "Manual")} and start it"));
            return;
        }
        if (!s.IsRunning)
        {
            bool onDemand = !required;
            list.Add(F(id, "Services", label, onDemand ? Severity.Info : Severity.Error,
                $"Not running (startup type {s.StartText}).",
                required ? $"svc:{name}:Keep:start" : null, required ? $"Start '{name}'" : null));
            return;
        }
        if (required && s.StartMode == StartMode.Manual)
            list.Add(F(id, "Services", label, Severity.Warning, "Running, but the startup type is Manual (Windows default is Automatic); sharing may fail after a restart.",
                $"svc:{name}:Automatic:start", $"Set '{name}' to Automatic"));
        else
            list.Add(F(id, "Services", label, Severity.Ok, $"Running ({s.StartText})."));
    }

    private void CheckDriver(List<DiagnosticFinding> list, string name, string label)
    {
        var s = _svc.Query(name);
        string id = "drv." + name;
        if (!s.Exists) { list.Add(F(id, "Services", label, Severity.Warning, "Driver not found.")); return; }
        if (s.StartMode == StartMode.Disabled)
            list.Add(F(id, "Services", label, Severity.Error, "The driver is disabled (SMB 2/3 was probably turned off).",
                name == "mrxsmb20" ? "smb:enable-client2" : $"svc:{name}:Manual:nostart",
                name == "mrxsmb20" ? "Re-enable the SMB 2/3 client driver (restart required)" : $"Set '{name}' back to its default start type (Manual)"));
        else
            list.Add(F(id, "Services", label, Severity.Ok, "Present and not disabled."));
    }

    // ------------------------------------------------------------------ repair

    public async Task<OperationResult> ApplyRepairAsync(DiagnosticFinding finding, CancellationToken ct = default)
    {
        string? id = finding.RepairId;
        if (id == null) return OperationResult.Fail("This finding has no automatic repair.");
        _log.Audit("Repair", $"Applying repair '{id}' for finding '{finding.Title}'");

        try
        {
            if (id.StartsWith("svc:", StringComparison.Ordinal))
            {
                string[] p = id.Split(':');
                string name = p[1];
                if (p[2] != "Keep")
                {
                    var mode = p[2] == "Automatic" ? StartMode.Automatic : StartMode.Manual;
                    var m = await _svc.SetStartModeAsync(name, mode);
                    if (!m.Success) return m;
                }
                if (p[3] == "start")
                {
                    var s = await _svc.StartAsync(name);
                    if (!s.Success) return s;
                }
                return OperationResult.Ok($"Service '{name}' repaired.");
            }

            switch (id)
            {
                case "smb:enable-smb2":
                    return await _smb.SetComponentAsync(SmbComponentIds.Smb2ServerProtocol, true, false, ct);
                case "smb:enable-client2":
                    return await _smb.SetComponentAsync(SmbComponentIds.Smb2ClientDriver, true, false, ct);
                case "fw:fps:Private":
                    return await _adv.SetFilePrinterSharingAsync("Private", true, ct);
                case "fw:fps:Domain":
                    return await _adv.SetFilePrinterSharingAsync("Domain", true, ct);
                case "bind:ms_server":
                {
                    var r = await _ps.RunAsync(
                        "Get-NetAdapterBinding -ComponentID ms_server -ErrorAction Stop | Where-Object { -not $_.Enabled } | ForEach-Object { Enable-NetAdapterBinding -Name $_.Name -ComponentID ms_server }\n" +
                        "$still = @(Get-NetAdapterBinding -ComponentID ms_server | Where-Object { -not $_.Enabled })\n" +
                        "if ($still.Count -gt 0) { throw 'Binding is still disabled on: ' + (($still | ForEach-Object { $_.Name }) -join ', ') }", 90, ct);
                    return r.Success
                        ? OperationResult.Ok("File and Printer Sharing binding re-enabled on all adapters.")
                        : OperationResult.Fail("Could not re-enable the adapter binding.", r.ErrorText);
                }
                case "linkage:rebuild":
                    return await _bindings.RebuildAsync();
                default:
                    return OperationResult.Fail("Unknown repair: " + id);
            }
        }
        catch (Exception ex)
        {
            _log.Error("Repair", "Repair failed: " + id, ex);
            return OperationResult.Fail("The repair threw an error.", ex.Message);
        }
    }
}
