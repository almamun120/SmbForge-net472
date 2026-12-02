namespace SmbForge.Core.Services;

public static class MediaFeatureIds
{
    public const string Ssdp = "svc.ssdp";
    public const string UpnpHost = "svc.upnphost";
    public const string WmpNetwork = "svc.wmpnet";
    public const string WmpFeature = "feat.wmp";
    public const string WmpFirewall = "fw.wmpnet";
}

public interface IMediaFeatureService
{
    Task<IReadOnlyList<FeatureItem>> GetItemsAsync(string profile, CancellationToken ct = default);
    Task<OperationResult> SetItemAsync(string id, bool enable, string profile, CancellationToken ct = default);
}

/// <summary>
/// UPnP / SSDP and DLNA media-streaming feature manager. DLNA in Windows is the Windows Media Player Network Sharing Service
/// (WMPNetworkSvc); which libraries and devices are served is chosen inside Windows Media Player itself.
/// </summary>
public sealed class MediaFeatureService : IMediaFeatureService
{
    private const string WmpServiceName = "WMPNetworkSvc";

    private readonly IPowerShellRunner _ps;
    private readonly IWindowsServiceManager _svc;
    private readonly IAppLogger _log;

    public MediaFeatureService(IPowerShellRunner ps, IWindowsServiceManager svc, IAppLogger log)
    {
        _ps = ps;
        _svc = svc;
        _log = log;
    }

    private const string QueryScript = @"
$feat = @(); $rules = @()
try { $feat = @(Get-WindowsOptionalFeature -Online -ErrorAction Stop | Where-Object { $_.FeatureName -eq 'WindowsMediaPlayer' } |
  ForEach-Object { [pscustomobject]@{ Name = $_.FeatureName; State = [string]$_.State } }) } catch { }
try { $rules = @(Get-NetFirewallServiceFilter -All -ErrorAction Stop | Where-Object { $_.Service -eq 'WMPNetworkSvc' } | Get-NetFirewallRule |
  Where-Object { [string]$_.Direction -eq 'Inbound' } |
  ForEach-Object { [pscustomobject]@{ Name = $_.Name; Enabled = ([string]$_.Enabled -eq 'True'); Mask = [int]$_.Profile } }) } catch { }
[pscustomobject]@{ Features = $feat; Rules = $rules }";

    private FeatureItem ServiceItem(string id, string svcName, string title, string description, Severity enabledLevel, string missingReason)
    {
        var s = _svc.Query(svcName);
        var item = new FeatureItem { Id = id, Name = title, Description = description };
        if (!s.Exists)
        {
            item.State = ComponentState.NotInstalled;
            item.Supported = false;
            item.UnsupportedReason = missingReason;
            item.Detail = "Service '" + svcName + "' not found";
            return item;
        }
        bool on = s.StartMode != StartMode.Disabled;
        item.State = on ? ComponentState.Enabled : ComponentState.Disabled;
        item.Level = on ? enabledLevel : Severity.Ok;
        item.Detail = $"Service {svcName}: {s.Status}, startup {s.StartText}";
        return item;
    }

    public async Task<IReadOnlyList<FeatureItem>> GetItemsAsync(string profile, CancellationToken ct = default)
    {
        var list = new List<FeatureItem>
        {
            ServiceItem(MediaFeatureIds.Ssdp, "SSDPSRV", "SSDP Discovery (UPnP discovery)",
                "Finds UPnP devices on the network (routers, media servers, smart TVs). Needed for network discovery and DLNA.", Severity.Info,
                "The SSDP Discovery service is missing on this system."),
            ServiceItem(MediaFeatureIds.UpnpHost, "upnphost", "UPnP Device Host",
                "Lets this PC host UPnP devices. Most PCs do not need it; leaving it off reduces attack surface.", Severity.Warning,
                "The UPnP Device Host service is missing on this system."),
            ServiceItem(MediaFeatureIds.WmpNetwork, WmpServiceName, "Media streaming / DLNA server (Windows Media Player Network Sharing)",
                "Shares your music, pictures and videos with DLNA/UPnP players (smart TVs, consoles). Choose libraries and devices in Windows Media Player > Stream.", Severity.Warning,
                "Install Windows Media Player (Legacy) to get the DLNA media server service.")
        };

        var wmpFeature = new FeatureItem
        {
            Id = MediaFeatureIds.WmpFeature, Name = "Windows Media Player (Legacy) - Windows feature",
            Description = "Optional Windows feature that provides the DLNA media server. A restart may be needed.",
            RequiresReboot = true, State = ComponentState.NotInstalled, Supported = false,
            UnsupportedReason = "This Windows build does not expose the feature 'WindowsMediaPlayer'. On Windows 11 24H2+ install it from Settings > Optional features."
        };
        var fw = new FeatureItem
        {
            Id = MediaFeatureIds.WmpFirewall, Name = $"Media streaming firewall rules ({profile} profile)",
            Description = "Inbound firewall rules of the Media Player Network Sharing Service. Windows Firewall itself is never switched off.",
            State = ComponentState.NotInstalled, Supported = false, UnsupportedReason = "No firewall rules for the media sharing service exist (it is not installed)."
        };

        try
        {
            var rows = await _ps.QueryAsync(QueryScript, 240, ct);
            if (rows.Count > 0)
            {
                var f = rows[0].Arr("Features").FirstOrDefault();
                if (f.ValueKind == JsonValueKind.Object)
                {
                    string raw = f.Str("State");
                    wmpFeature.Supported = true;
                    wmpFeature.Detail = "Windows feature state: " + raw;
                    wmpFeature.State = raw == "Enabled" || raw == "EnablePending" ? ComponentState.Enabled
                        : raw == "Disabled" || raw == "DisablePending" ? ComponentState.Disabled : ComponentState.Unknown;
                    wmpFeature.Level = wmpFeature.IsEnabled ? Severity.Info : Severity.Ok;
                }

                var scoped = rows[0].Arr("Rules").Where(r => AdvancedSharingService.IsManagedFor(profile, r.Int("Mask"))).ToList();
                if (scoped.Count > 0)
                {
                    int on = scoped.Count(r => r.Bool("Enabled"));
                    fw.Supported = true;
                    fw.State = on == scoped.Count ? ComponentState.Enabled : ComponentState.Disabled;
                    fw.Detail = $"{on} of {scoped.Count} inbound rule(s) enabled for this profile";
                    fw.Level = fw.IsEnabled ? (profile == "Public" ? Severity.Error : Severity.Warning) : Severity.Ok;
                }
            }
        }
        catch (Exception ex)
        {
            _log.Warn("MediaFeatures", "Feature/firewall query failed: " + ex.Message);
            wmpFeature.Detail = fw.Detail = "Could not be read: " + ex.Message;
        }

        list.Add(wmpFeature);
        list.Add(fw);
        return list;
    }

    public async Task<OperationResult> SetItemAsync(string id, bool enable, string profile, CancellationToken ct = default)
    {
        _log.Audit("MediaFeatures", $"{(enable ? "Enabling" : "Disabling")} {id} (profile {profile})");
        try
        {
            switch (id)
            {
                case MediaFeatureIds.Ssdp: return await SetServiceAsync("SSDPSRV", enable, ct);
                case MediaFeatureIds.UpnpHost: return await SetServiceAsync("upnphost", enable, ct);
                case MediaFeatureIds.WmpNetwork: return await SetServiceAsync(WmpServiceName, enable, ct);
                case MediaFeatureIds.WmpFeature: return await SetFeatureAsync("WindowsMediaPlayer", enable, ct);
                case MediaFeatureIds.WmpFirewall: return await SetFirewallAsync(profile, enable, ct);
                default: return OperationResult.Fail("Unknown feature: " + id);
            }
        }
        catch (Exception ex)
        {
            _log.Error("MediaFeatures", "SetItem failed", ex);
            return OperationResult.Fail("The change could not be applied.", ex.Message);
        }
    }

    private async Task<OperationResult> SetServiceAsync(string name, bool enable, CancellationToken ct)
    {
        if (!_svc.Query(name).Exists) return OperationResult.Fail($"Service '{name}' does not exist on this system.");

        if (enable)
        {
            var m = await _svc.SetStartModeAsync(name, StartMode.Manual);
            if (!m.Success) return m;
            var s = await _svc.StartAsync(name);
            return s.Success
                ? OperationResult.Ok($"Service '{name}' is enabled and running.")
                : OperationResult.Ok($"Service '{name}' is enabled (startup Manual) but could not be started right now.", s.Message);
        }

        var stop = await _ps.RunAsync(
            "$s = Get-Service -Name " + PsHelpers.Q(name) + "\nif ($s.Status -ne 'Stopped') { Stop-Service -Name " + PsHelpers.Q(name) + " -Force -ErrorAction Stop }", 60, ct);
        if (!stop.Success) return OperationResult.Fail($"Could not stop '{name}'.", stop.ErrorText);
        var d = await _svc.SetStartModeAsync(name, StartMode.Disabled);
        if (!d.Success) return d;
        var now = _svc.Query(name);
        return now.StartMode == StartMode.Disabled && !now.IsRunning
            ? OperationResult.Ok($"Service '{name}' is stopped and disabled.")
            : OperationResult.Fail($"Service '{name}' is still {now.Status} / {now.StartText}.");
    }

    private async Task<OperationResult> SetFeatureAsync(string feature, bool enable, CancellationToken ct)
    {
        string name = PsHelpers.Q(feature);
        string script = (enable
            ? "$r = Enable-WindowsOptionalFeature -Online -FeatureName " + name + " -All -NoRestart -ErrorAction Stop\n"
            : "$r = Disable-WindowsOptionalFeature -Online -FeatureName " + name + " -NoRestart -ErrorAction Stop\n") +
            "Write-Output ('STATE=' + [string](Get-WindowsOptionalFeature -Online -FeatureName " + name + ").State)";
        var res = await _ps.RunAsync(script, 900, ct);
        if (!res.Success) return OperationResult.Fail($"Windows could not {(enable ? "enable" : "disable")} '{feature}'.", res.ErrorText);

        string state = "";
        foreach (var line in res.StdOut.Split('\n'))
            if (line.Trim().StartsWith("STATE=", StringComparison.Ordinal)) state = line.Trim().Substring(6);
        bool ok = enable ? (state == "Enabled" || state == "EnablePending") : (state == "Disabled" || state == "DisablePending");
        return ok
            ? OperationResult.Ok($"Feature '{feature}' is now {(enable ? "enabled" : "disabled")}.", requiresReboot: true)
            : OperationResult.Fail($"Feature '{feature}' reports state '{state}' after the change.");
    }

    private async Task<OperationResult> SetFirewallAsync(string profile, bool enable, CancellationToken ct)
    {
        int bit = AdvancedSharingService.ProfileBit(profile);
        string cond = profile == "Public"
            ? "($m -band 4) -ne 0"
            : "$m -ne 0 -and ($m -band 4) -eq 0 -and ($m -band " + bit + ") -ne 0";
        string state = enable ? "True" : "False";
        string script =
            "$rules = @(Get-NetFirewallServiceFilter -All | Where-Object { $_.Service -eq 'WMPNetworkSvc' } | Get-NetFirewallRule | " +
            "Where-Object { $m = [int]$_.Profile; [string]$_.Direction -eq 'Inbound' -and (" + cond + ") })\n" +
            "if ($rules.Count -eq 0) { throw 'No media streaming firewall rules were found for this profile.' }\n" +
            "$rules | Set-NetFirewallRule -Enabled " + state + "\n" +
            "$bad = @($rules | ForEach-Object { Get-NetFirewallRule -Name $_.Name } | Where-Object { ([string]$_.Enabled -eq 'True') -ne " + PsHelpers.Bool(enable) + " })\n" +
            "if ($bad.Count -gt 0) { throw ($bad.Count.ToString() + ' rule(s) did not change state.') }";
        var res = await _ps.RunAsync(script, 120, ct);
        return res.Success
            ? OperationResult.Ok($"Media streaming firewall rules {(enable ? "enabled" : "disabled")} for the {profile} profile.", "Windows Firewall itself stays on.")
            : OperationResult.Fail("Could not change the media streaming firewall rules.", res.ErrorText);
    }
}
