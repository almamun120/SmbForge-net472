using System.Net.NetworkInformation;

namespace SmbForge.Core.Services;

public sealed class AdapterBindingInfo
{
    public string Guid { get; set; } = "";
    public string Name { get; set; } = "";
}

public interface INetworkBindingService
{
    IReadOnlyList<AdapterBindingInfo> GetAdapters();
    /// <summary>Human-readable list of expected Linkage entries that are missing (empty = healthy).</summary>
    IReadOnlyList<string> FindMissingEntries();
    /// <summary>Snapshot of all Linkage values (key "Service.Value") for backup.</summary>
    Dictionary<string, string[]> ReadLinkage();
    /// <summary>Adds missing NetBT/LanmanServer/LanmanWorkstation bindings. Existing entries are never removed.</summary>
    Task<OperationResult> RebuildAsync();
    OperationResult WriteLinkage(string key, string[] values);
}

/// <summary>
/// Repairs the NetBT / LanmanServer / LanmanWorkstation "Linkage" registry bindings (Bind, Export, Route).
/// When these lose their per-adapter entries (typical after a Windows upgrade or a Hyper-V install), shares work
/// on localhost but not over the LAN IP. The technique follows the community "ShareFix" tool, with two safety
/// differences: it is additive only (nothing is cleared), and the previous values are logged and backed up.
/// </summary>
public sealed class NetworkBindingService : INetworkBindingService
{
    private const string Svc = @"SYSTEM\CurrentControlSet\Services\";
    private static readonly string[] Services = { "NetBT", "LanmanServer", "LanmanWorkstation" };
    private static readonly string[] Values = { "Bind", "Export", "Route" };

    private readonly IAppLogger _log;

    public NetworkBindingService(IAppLogger log) => _log = log;

    public IReadOnlyList<AdapterBindingInfo> GetAdapters()
    {
        var nics = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
                if (n.NetworkInterfaceType is not (NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel))
                    nics[n.Id] = n.Name;
        }
        catch (Exception ex)
        {
            _log.Warn("Bindings", "Adapter enumeration failed: " + ex.Message);
        }

        var result = new List<AdapterBindingInfo>();
        foreach (var sub in SystemRegistry.GetSubKeyNames(Svc + @"NetBT\Parameters\Interfaces"))
        {
            int open = sub.IndexOf('{');
            if (open < 0) continue;
            string guid = sub.Substring(open).ToUpperInvariant();
            if (nics.TryGetValue(guid, out var name))
                result.Add(new AdapterBindingInfo { Guid = guid, Name = name });
        }
        return result;
    }

    private static IEnumerable<string> Expected(string service, string value, string guid, bool includeShared)
    {
        if (service == "NetBT")
        {
            switch (value)
            {
                case "Bind":
                    yield return $@"\Device\Tcpip_{guid}";
                    yield return $@"\Device\Tcpip6_{guid}";
                    break;
                case "Export":
                    yield return $@"\Device\NetBT_Tcpip_{guid}";
                    yield return $@"\Device\NetBT_Tcpip6_{guid}";
                    break;
                case "Route":
                    yield return $"\"Tcpip\" \"{guid}\"";
                    yield return $"\"Tcpip6\" \"{guid}\"";
                    break;
            }
            yield break;
        }

        switch (value)
        {
            case "Bind":
                if (includeShared) yield return @"\Device\NetbiosSmb";
                yield return $@"\Device\Tcpip_{guid}";
                yield return $@"\Device\Tcpip6_{guid}";
                yield return $@"\Device\NetBT_Tcpip_{guid}";
                yield return $@"\Device\NetBT_Tcpip6_{guid}";
                break;
            case "Export":
                if (includeShared) yield return $@"\Device\{service}_NetbiosSmb";
                yield return $@"\Device\{service}_Tcpip_{guid}";
                yield return $@"\Device\{service}_Tcpip6_{guid}";
                yield return $@"\Device\{service}_NetBT_Tcpip_{guid}";
                yield return $@"\Device\{service}_NetBT_Tcpip6_{guid}";
                break;
            case "Route":
                if (includeShared) yield return "\"NetbiosSmb\"";
                yield return $"\"Tcpip\" \"{guid}\"";
                yield return $"\"Tcpip6\" \"{guid}\"";
                yield return $"\"NetBT\" \"Tcpip\" \"{guid}\"";
                yield return $"\"NetBT\" \"Tcpip6\" \"{guid}\"";
                break;
        }
    }

    private List<(string Service, string Value, string[] Current, List<string> Missing)> Analyze()
    {
        var adapters = GetAdapters();
        var result = new List<(string, string, string[], List<string>)>();
        foreach (var service in Services)
        {
            foreach (var value in Values)
            {
                string key = Svc + service + @"\Linkage";
                string[] current = SystemRegistry.GetMultiString(key, value) ?? Array.Empty<string>();
                var missing = new List<string>();
                bool first = true;
                foreach (var a in adapters)
                {
                    foreach (var e in Expected(service, value, a.Guid, first))
                        if (!current.Contains(e, StringComparer.OrdinalIgnoreCase) && !missing.Contains(e, StringComparer.OrdinalIgnoreCase))
                            missing.Add(e);
                    first = false;
                }
                result.Add((service, value, current, missing));
            }
        }
        return result;
    }

    public IReadOnlyList<string> FindMissingEntries()
    {
        var list = new List<string>();
        try
        {
            foreach (var (service, value, _, missing) in Analyze())
                foreach (var m in missing) list.Add($"{service}\\Linkage\\{value}: {m}");
        }
        catch (Exception ex)
        {
            _log.Warn("Bindings", "Binding analysis failed: " + ex.Message);
        }
        return list;
    }

    public Dictionary<string, string[]> ReadLinkage()
    {
        var d = new Dictionary<string, string[]>();
        foreach (var service in Services)
            foreach (var value in Values)
            {
                var v = SystemRegistry.GetMultiString(Svc + service + @"\Linkage", value);
                if (v != null) d[service + "." + value] = v;
            }
        return d;
    }

    public OperationResult WriteLinkage(string key, string[] values)
    {
        string[] parts = key.Split('.');
        if (parts.Length != 2 || !Services.Contains(parts[0]) || !Values.Contains(parts[1]))
            return OperationResult.Fail("Unsupported Linkage key: " + key);
        try
        {
            SystemRegistry.SetMultiString(Svc + parts[0] + @"\Linkage", parts[1], values);
            var now = SystemRegistry.GetMultiString(Svc + parts[0] + @"\Linkage", parts[1]) ?? Array.Empty<string>();
            return now.SequenceEqual(values, StringComparer.Ordinal)
                ? OperationResult.Ok($"Linkage value {key} restored.", requiresReboot: true)
                : OperationResult.Fail($"Linkage value {key} did not match after writing.");
        }
        catch (Exception ex)
        {
            return OperationResult.Fail($"Could not write Linkage value {key}.", ex.Message);
        }
    }

    public Task<OperationResult> RebuildAsync() => Task.Run(() =>
    {
        try
        {
            var adapters = GetAdapters();
            if (adapters.Count == 0)
                return OperationResult.Fail("No network adapters with NetBT interface entries were found.");

            var plan = Analyze().Where(p => p.Missing.Count > 0).ToList();
            if (plan.Count == 0) return OperationResult.Ok("All network bindings are already present. Nothing to change.");

            _log.Audit("Bindings", "Rebuilding Linkage bindings for adapters: " + string.Join(", ", adapters.Select(a => a.Name + " " + a.Guid)));
            int added = 0;
            foreach (var (service, value, current, missing) in plan)
            {
                string key = Svc + service + @"\Linkage";
                if (!SystemRegistry.KeyExists(key))
                    return OperationResult.Fail($"The registry key HKLM\\{key} does not exist; refusing to create it.");

                _log.Audit("Bindings", $"{service}\\Linkage\\{value} before: [{string.Join(" ; ", current)}]");
                var updated = current.Concat(missing).ToArray();
                SystemRegistry.SetMultiString(key, value, updated);

                var verify = SystemRegistry.GetMultiString(key, value) ?? Array.Empty<string>();
                if (missing.Any(m => !verify.Contains(m, StringComparer.OrdinalIgnoreCase)))
                    return OperationResult.Fail($"Verification failed for {service}\\Linkage\\{value}.");
                added += missing.Count;
            }

            if (FindMissingEntries().Count > 0)
                return OperationResult.Fail("Bindings are still incomplete after the repair.");
            return OperationResult.Ok($"Added {added} missing binding entr{(added == 1 ? "y" : "ies")} for {adapters.Count} adapter(s). Restart Windows to apply.",
                requiresReboot: true);
        }
        catch (Exception ex)
        {
            _log.Error("Bindings", "Rebuild failed", ex);
            return OperationResult.Fail("Could not rebuild the network bindings.", ex.Message);
        }
    });
}
