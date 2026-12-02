using System.Text;

namespace SmbForge.Core.Services;

public static class SmbComponentIds
{
    public const string Smb1ServerProtocol = "smb1.server.protocol";
    public const string Smb1ClientDriver = "smb1.client.driver";
    public const string Smb1ClientFeature = "smb1.client.feature";
    public const string Smb1ServerFeature = "smb1.server.feature";
    public const string Smb2ServerProtocol = "smb2.server.protocol";
    public const string Smb2ClientDriver = "smb2.client.driver";
    public const string SmbDirect = "smb.direct.feature";
}

public interface ISmbConfigService
{
    Task<SmbSnapshot> GetSnapshotAsync(CancellationToken ct = default);

    /// <summary>
    /// Enables or disables one SMB component and verifies the result.
    /// Enabling any SMB 1.0 component is refused unless <paramref name="acknowledgeSmb1Risk"/> is true.
    /// </summary>
    Task<OperationResult> SetComponentAsync(string componentId, bool enable, bool acknowledgeSmb1Risk = false, CancellationToken ct = default);

    Task<OperationResult> SetServerOptionAsync(string property, bool value, CancellationToken ct = default);
    Task<OperationResult> SetClientOptionAsync(string property, bool value, CancellationToken ct = default);
}

public sealed class SmbConfigService : ISmbConfigService
{
    private const string ServicesKey = @"SYSTEM\CurrentControlSet\Services\";
    private const string Smb1Driver = "mrxsmb10";
    private const string Smb2Driver = "mrxsmb20";

    private static readonly HashSet<string> ServerOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "EnableSMB1Protocol", "EnableSMB2Protocol", "EncryptData", "RequireSecuritySignature",
        "EnableSecuritySignature", "RejectUnencryptedAccess", "AuditSmb1Access"
    };

    private static readonly HashSet<string> ClientOptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "RequireSecuritySignature", "EnableSecuritySignature"
    };

    private const string SnapshotScript = @"
$srv = Get-SmbServerConfiguration
$cli = Get-SmbClientConfiguration
$feat = @()
try {
  $feat = @(Get-WindowsOptionalFeature -Online -ErrorAction Stop |
    Where-Object { $_.FeatureName -in @('SMB1Protocol','SMB1Protocol-Client','SMB1Protocol-Server','SmbDirect') } |
    ForEach-Object { [pscustomobject]@{ Name = $_.FeatureName; State = [string]$_.State } })
} catch { }
$rdma = @()
try {
  $rdma = @(Get-NetAdapterRdma -ErrorAction Stop | Where-Object { $_.Enabled } |
    ForEach-Object { [pscustomobject]@{ Name = $_.Name } })
} catch { }
[pscustomobject]@{
  Smb1Server = [bool]$srv.EnableSMB1Protocol
  Smb2Server = [bool]$srv.EnableSMB2Protocol
  EncryptData = [bool]$srv.EncryptData
  RequireSigning = [bool]$srv.RequireSecuritySignature
  EnableSigning = [bool]$srv.EnableSecuritySignature
  RejectUnencrypted = [bool]$srv.RejectUnencryptedAccess
  AuditSmb1 = [bool]$srv.AuditSmb1Access
  ClientRequireSigning = [bool]$cli.RequireSecuritySignature
  ClientEnableSigning = [bool]$cli.EnableSecuritySignature
  Features = $feat
  Rdma = $rdma
}";

    private readonly IPowerShellRunner _ps;
    private readonly IAppLogger _log;

    public SmbConfigService(IPowerShellRunner ps, IAppLogger log)
    {
        _ps = ps;
        _log = log;
    }

    // ------------------------------------------------------------------ read

    public async Task<SmbSnapshot> GetSnapshotAsync(CancellationToken ct = default)
    {
        var rows = await _ps.QueryAsync(SnapshotScript, 240, ct);
        if (rows.Count == 0) throw new PowerShellException("Windows returned no SMB configuration data.");
        var r = rows[0];

        var cfg = new SmbConfiguration
        {
            Smb1ServerEnabled = r.BoolN("Smb1Server"),
            Smb2ServerEnabled = r.BoolN("Smb2Server"),
            EncryptData = r.BoolN("EncryptData"),
            RequireSecuritySignature = r.BoolN("RequireSigning"),
            EnableSecuritySignature = r.BoolN("EnableSigning"),
            RejectUnencryptedAccess = r.BoolN("RejectUnencrypted"),
            AuditSmb1Access = r.BoolN("AuditSmb1"),
            ClientRequireSecuritySignature = r.BoolN("ClientRequireSigning"),
            ClientEnableSecuritySignature = r.BoolN("ClientEnableSigning"),
            RdmaAdapters = r.Arr("Rdma").Select(x => x.Str("Name")).Where(x => x.Length > 0).ToList()
        };

        var feats = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var f in r.Arr("Features")) feats[f.Str("Name")] = f.Str("State");

        return new SmbSnapshot
        {
            Config = cfg,
            Components = BuildComponents(cfg, feats),
            Os = WindowsInfo.Detect()
        };
    }

    private static (ComponentState State, string Raw) MapFeature(Dictionary<string, string> feats, string name)
    {
        if (!feats.TryGetValue(name, out var raw)) return (ComponentState.NotInstalled, "Feature not present on this edition/build");
        ComponentState s = raw switch
        {
            "Enabled" or "EnablePending" => ComponentState.Enabled,
            "Disabled" or "DisablePending" => ComponentState.Disabled,
            "DisabledWithPayloadRemoved" => ComponentState.NotInstalled,
            _ => ComponentState.Unknown
        };
        return (s, "Windows feature state: " + raw);
    }

    private static (ComponentState State, string Detail) MapDriver(string driver)
    {
        string key = ServicesKey + driver;
        if (!SystemRegistry.KeyExists(key)) return (ComponentState.NotInstalled, "Driver '" + driver + "' is not installed");
        int start = SystemRegistry.GetDword(key, "Start") ?? 3;
        string[] deps = SystemRegistry.GetMultiString(ServicesKey + "LanmanWorkstation", "DependOnService") ?? Array.Empty<string>();
        bool inDeps = deps.Contains(driver, StringComparer.OrdinalIgnoreCase);
        string startText = start switch { 0 => "Boot", 1 => "System", 2 => "Automatic", 3 => "Manual", 4 => "Disabled", _ => start.ToString() };
        var state = start == 4 ? ComponentState.Disabled : ComponentState.Enabled;
        return (state, $"Driver start type: {startText}; Workstation dependency: {(inDeps ? "yes" : "no")}");
    }

    private static List<SmbComponent> BuildComponents(SmbConfiguration cfg, Dictionary<string, string> feats)
    {
        bool featuresKnown = feats.Count > 0;
        var list = new List<SmbComponent>();

        var (cliFeat, cliRaw) = MapFeature(feats, "SMB1Protocol-Client");
        list.Add(new SmbComponent
        {
            Id = SmbComponentIds.Smb1ClientFeature, Name = "SMB 1.0/CIFS Client (Windows feature)",
            Description = "Optional Windows feature that installs the legacy SMB 1.0 client. Only needed for very old NAS/devices.",
            State = cliFeat, Detail = cliRaw, IsSmb1 = true, RequiresReboot = true,
            Supported = featuresKnown && cliFeat != ComponentState.NotInstalled && cliFeat != ComponentState.Unknown,
            UnsupportedReason = featuresKnown ? "This Windows build does not offer the SMB 1.0 client feature." : "Windows feature information could not be read."
        });

        var (srvFeat, srvRaw) = MapFeature(feats, "SMB1Protocol-Server");
        list.Add(new SmbComponent
        {
            Id = SmbComponentIds.Smb1ServerFeature, Name = "SMB 1.0/CIFS Server (Windows feature)",
            Description = "Optional Windows feature that installs the legacy SMB 1.0 server. Insecure; keep disabled.",
            State = srvFeat, Detail = srvRaw, IsSmb1 = true, RequiresReboot = true,
            Supported = featuresKnown && srvFeat != ComponentState.NotInstalled && srvFeat != ComponentState.Unknown,
            UnsupportedReason = featuresKnown ? "This Windows build does not offer the SMB 1.0 server feature." : "Windows feature information could not be read."
        });

        bool srv1Installed = !featuresKnown || srvFeat is ComponentState.Enabled;
        list.Add(new SmbComponent
        {
            Id = SmbComponentIds.Smb1ServerProtocol, Name = "SMB 1.0 server protocol (runtime switch)",
            Description = "Controls whether the SMB server accepts SMB 1.0 connections (Set-SmbServerConfiguration -EnableSMB1Protocol).",
            State = cfg.Smb1ServerEnabled == true ? ComponentState.Enabled : ComponentState.Disabled,
            Detail = srv1Installed ? "Takes effect immediately" : "SMB 1.0 server feature is not installed; the switch has no effect",
            IsSmb1 = true,
            Supported = srv1Installed,
            UnsupportedReason = "Install the SMB 1.0/CIFS Server feature first."
        });

        var (d1, d1Detail) = MapDriver(Smb1Driver);
        list.Add(new SmbComponent
        {
            Id = SmbComponentIds.Smb1ClientDriver, Name = "SMB 1.0 client driver (mrxsmb10)",
            Description = "Controls whether this PC can connect to SMB 1.0 servers.",
            State = d1, Detail = d1Detail, IsSmb1 = true, RequiresReboot = true,
            Supported = d1 != ComponentState.NotInstalled,
            UnsupportedReason = "The SMB 1.0 client driver is not installed. Enable the SMB 1.0/CIFS Client feature first."
        });

        list.Add(new SmbComponent
        {
            Id = SmbComponentIds.Smb2ServerProtocol, Name = "SMB 2/3 server protocol",
            Description = "SMB 2 and SMB 3 share one switch. Disabling it stops this PC from serving files over SMB 2/3.",
            State = cfg.Smb2ServerEnabled == true ? ComponentState.Enabled : ComponentState.Disabled,
            Detail = "Takes effect immediately"
        });

        var (d2, d2Detail) = MapDriver(Smb2Driver);
        list.Add(new SmbComponent
        {
            Id = SmbComponentIds.Smb2ClientDriver, Name = "SMB 2/3 client driver (mrxsmb20)",
            Description = "Controls whether this PC can connect to SMB 2/3 servers.",
            State = d2, Detail = d2Detail, RequiresReboot = true,
            Supported = d2 != ComponentState.NotInstalled,
            UnsupportedReason = "The SMB 2/3 client driver is not installed."
        });

        var (direct, directRaw) = MapFeature(feats, "SmbDirect");
        list.Add(new SmbComponent
        {
            Id = SmbComponentIds.SmbDirect, Name = "SMB Direct (RDMA)",
            Description = "Uses RDMA-capable network adapters for high-throughput SMB. Needs a supported edition and hardware.",
            State = direct,
            Detail = directRaw + "; RDMA adapters: " + (cfg.RdmaAdapters.Count == 0 ? "none detected" : string.Join(", ", cfg.RdmaAdapters)),
            RequiresReboot = true,
            Supported = featuresKnown && direct != ComponentState.NotInstalled && direct != ComponentState.Unknown,
            UnsupportedReason = "SMB Direct is not available on this Windows edition/build."
        });

        return list;
    }

    // ------------------------------------------------------------------ write

    public async Task<OperationResult> SetComponentAsync(string componentId, bool enable, bool acknowledgeSmb1Risk = false, CancellationToken ct = default)
    {
        bool smb1 = componentId.StartsWith("smb1.", StringComparison.Ordinal);
        if (smb1 && enable && !acknowledgeSmb1Risk)
        {
            _log.Warn("Smb", "Blocked attempt to enable SMB 1.0 component without explicit acknowledgment: " + componentId);
            return OperationResult.Fail("SMB 1.0 is insecure and stays disabled unless you explicitly acknowledge the risk.");
        }

        _log.Audit("Smb", $"{(enable ? "Enabling" : "Disabling")} component {componentId}");
        OperationResult result;
        try
        {
            result = componentId switch
            {
                SmbComponentIds.Smb1ServerProtocol => await SetServerOptionAsync("EnableSMB1Protocol", enable, ct),
                SmbComponentIds.Smb2ServerProtocol => await SetServerOptionAsync("EnableSMB2Protocol", enable, ct),
                SmbComponentIds.Smb1ClientDriver => await SetClientDriverAsync(Smb1Driver, enable),
                SmbComponentIds.Smb2ClientDriver => await SetClientDriverAsync(Smb2Driver, enable),
                SmbComponentIds.Smb1ClientFeature => await SetFeatureAsync("SMB1Protocol-Client", enable, ct),
                SmbComponentIds.Smb1ServerFeature => await SetFeatureAsync("SMB1Protocol-Server", enable, ct),
                SmbComponentIds.SmbDirect => await SetFeatureAsync("SmbDirect", enable, ct),
                _ => OperationResult.Fail("Unknown SMB component: " + componentId)
            };
        }
        catch (Exception ex)
        {
            _log.Error("Smb", "SetComponent failed", ex);
            return OperationResult.Fail("The change could not be applied.", ex.Message);
        }

        if (result.Success) _log.Audit("Smb", "Component " + componentId + " -> " + (enable ? "enabled" : "disabled") + ": " + result.Message);
        else _log.Error("Smb", "Component " + componentId + " change failed: " + result);
        return result;
    }

    public async Task<OperationResult> SetServerOptionAsync(string property, bool value, CancellationToken ct = default)
    {
        if (!ServerOptions.Contains(property)) return OperationResult.Fail("Unsupported SMB server option: " + property);
        string script =
            "$prop = " + PsHelpers.Q(property) + "\n" +
            "$val = " + PsHelpers.Bool(value) + "\n" +
            "$splat = @{ $prop = $val; Force = $true; Confirm = $false }\n" +
            "Set-SmbServerConfiguration @splat\n" +
            "$now = [bool](Get-SmbServerConfiguration).$prop\n" +
            "if ($now -ne $val) { throw ('Value is still ' + $now + ' after the change.') }";
        var res = await _ps.RunAsync(script, 90, ct);
        return res.Success
            ? OperationResult.Ok($"SMB server option {property} is now {(value ? "enabled" : "disabled")}.")
            : OperationResult.Fail($"Could not change SMB server option {property}.", res.ErrorText);
    }

    public async Task<OperationResult> SetClientOptionAsync(string property, bool value, CancellationToken ct = default)
    {
        if (!ClientOptions.Contains(property)) return OperationResult.Fail("Unsupported SMB client option: " + property);
        string script =
            "$prop = " + PsHelpers.Q(property) + "\n" +
            "$val = " + PsHelpers.Bool(value) + "\n" +
            "$splat = @{ $prop = $val; Force = $true; Confirm = $false }\n" +
            "Set-SmbClientConfiguration @splat\n" +
            "$now = [bool](Get-SmbClientConfiguration).$prop\n" +
            "if ($now -ne $val) { throw ('Value is still ' + $now + ' after the change.') }";
        var res = await _ps.RunAsync(script, 90, ct);
        return res.Success
            ? OperationResult.Ok($"SMB client option {property} is now {(value ? "enabled" : "disabled")}.")
            : OperationResult.Fail($"Could not change SMB client option {property}.", res.ErrorText);
    }

    private async Task<OperationResult> SetFeatureAsync(string feature, bool enable, CancellationToken ct)
    {
        string name = PsHelpers.Q(feature);
        string script = enable
            ? "$r = Enable-WindowsOptionalFeature -Online -FeatureName " + name + " -All -NoRestart -ErrorAction Stop\n"
            : "$r = Disable-WindowsOptionalFeature -Online -FeatureName " + name + " -NoRestart -ErrorAction Stop\n";
        script += "$st = [string](Get-WindowsOptionalFeature -Online -FeatureName " + name + ").State\n" +
                  "Write-Output ('STATE=' + $st)";

        var res = await _ps.RunAsync(script, 900, ct);
        if (!res.Success) return OperationResult.Fail($"Windows could not {(enable ? "enable" : "disable")} the feature '{feature}'.", res.ErrorText);

        string state = "";
        foreach (var line in res.StdOut.Split('\n'))
            if (line.Trim().StartsWith("STATE=", StringComparison.Ordinal)) state = line.Trim().Substring(6);

        bool ok = enable
            ? (state == "Enabled" || state == "EnablePending")
            : (state == "Disabled" || state == "DisablePending" || state == "DisabledWithPayloadRemoved");
        if (!ok) return OperationResult.Fail($"Feature '{feature}' reports state '{state}' after the change.");

        bool pending = state.EndsWith("Pending", StringComparison.Ordinal);
        return OperationResult.Ok(
            $"Feature '{feature}' is now {(enable ? "enabled" : "disabled")}." + (pending ? " A restart is required to finish." : ""),
            requiresReboot: true);
    }

    private async Task<OperationResult> SetClientDriverAsync(string driver, bool enable)
    {
        string driverKey = ServicesKey + driver;
        string wsKey = ServicesKey + "LanmanWorkstation";
        if (!SystemRegistry.KeyExists(driverKey))
            return OperationResult.Fail($"The driver '{driver}' is not installed on this system.");

        var deps = (SystemRegistry.GetMultiString(wsKey, "DependOnService") ?? Array.Empty<string>()).ToList();
        deps.RemoveAll(d => d.Equals(driver, StringComparison.OrdinalIgnoreCase));
        if (enable) deps.Add(driver);
        if (deps.Count == 0) return OperationResult.Fail("Refusing to write an empty LanmanWorkstation dependency list.");

        async Task<OperationResult?> ConfigStart()
        {
            var (code, output) = await ProcessRunner.RunAsync("sc.exe", $"config {driver} start= {(enable ? "auto" : "disabled")}");
            return code == 0 ? null : OperationResult.Fail($"sc.exe could not change the start type of {driver}.", output);
        }

        async Task<OperationResult?> ConfigDeps()
        {
            var (code, output) = await ProcessRunner.RunAsync("sc.exe", "config LanmanWorkstation depend= " + string.Join("/", deps));
            return code == 0 ? null : OperationResult.Fail("sc.exe could not update the LanmanWorkstation dependencies.", output);
        }

        // Microsoft's documented order: when disabling, drop the dependency first; when enabling, enable the driver first.
        OperationResult? err = enable ? await ConfigStart() ?? await ConfigDeps() : await ConfigDeps() ?? await ConfigStart();
        if (err != null) return err;

        int start = SystemRegistry.GetDword(driverKey, "Start") ?? -1;
        var nowDeps = SystemRegistry.GetMultiString(wsKey, "DependOnService") ?? Array.Empty<string>();
        bool depPresent = nowDeps.Contains(driver, StringComparer.OrdinalIgnoreCase);
        bool depsOk = depPresent == enable;
        bool startOk = enable ? start != 4 : start == 4;
        if (!depsOk || !startOk)
            return OperationResult.Fail($"Verification failed for {driver} (Start={start}, Workstation dependency present={depPresent}).");

        return OperationResult.Ok($"{driver} is now {(enable ? "enabled" : "disabled")}. Restart Windows to apply it.", requiresReboot: true);
    }
}
