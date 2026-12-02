using System.ServiceProcess;

namespace SmbForge.Core.Services;

public enum StartMode { Automatic, AutomaticDelayed, Manual, Disabled }

public sealed class ServiceStatusInfo
{
    public string Name { get; set; } = "";
    public string DisplayName { get; set; } = "";
    public bool Exists { get; set; }
    public string Status { get; set; } = "Unknown";
    public StartMode StartMode { get; set; } = StartMode.Manual;
    public bool IsRunning => Status == "Running";

    public string StartText => StartMode switch
    {
        StartMode.Automatic => "Automatic",
        StartMode.AutomaticDelayed => "Automatic (Delayed)",
        StartMode.Manual => "Manual",
        _ => "Disabled"
    };
}

public interface IWindowsServiceManager
{
    ServiceStatusInfo Query(string name);
    Task<OperationResult> SetStartModeAsync(string name, StartMode mode);
    Task<OperationResult> StartAsync(string name);
    /// <summary>Ensures the service is not disabled, is set to Automatic and is running.</summary>
    Task<OperationResult> EnsureAutomaticAndRunningAsync(string name);
}

public sealed class WindowsServiceManager : IWindowsServiceManager
{
    private const string ServicesKey = @"SYSTEM\CurrentControlSet\Services\";
    private readonly IAppLogger _log;

    public WindowsServiceManager(IAppLogger log) => _log = log;

    public ServiceStatusInfo Query(string name)
    {
        var info = new ServiceStatusInfo { Name = name, DisplayName = name };
        string key = ServicesKey + name;
        if (!SystemRegistry.KeyExists(key)) return info;

        info.Exists = true;
        int start = SystemRegistry.GetDword(key, "Start") ?? 3;
        int delayed = SystemRegistry.GetDword(key, "DelayedAutostart") ?? 0;
        info.StartMode = start switch
        {
            4 => StartMode.Disabled,
            3 => StartMode.Manual,
            _ => delayed == 1 ? StartMode.AutomaticDelayed : StartMode.Automatic
        };
        try
        {
            using var sc = new ServiceController(name);
            info.Status = sc.Status.ToString();
            info.DisplayName = sc.DisplayName;
        }
        catch (Exception ex)
        {
            _log.Debug("Services", "Could not query status of " + name + ": " + ex.Message);
        }
        return info;
    }

    public async Task<OperationResult> SetStartModeAsync(string name, StartMode mode)
    {
        string arg = mode switch
        {
            StartMode.Automatic => "auto",
            StartMode.AutomaticDelayed => "delayed-auto",
            StartMode.Manual => "demand",
            _ => "disabled"
        };
        _log.Audit("Services", $"Setting startup type of '{name}' to {mode}");
        var (code, output) = await ProcessRunner.RunAsync("sc.exe", $"config {name} start= {arg}");
        if (code != 0) return OperationResult.Fail($"sc.exe could not change '{name}'.", output);

        var now = Query(name);
        bool ok = mode == StartMode.Automatic
            ? now.StartMode is StartMode.Automatic or StartMode.AutomaticDelayed
            : now.StartMode == mode;
        return ok
            ? OperationResult.Ok($"Startup type of '{name}' is now {now.StartText}.")
            : OperationResult.Fail($"Startup type of '{name}' did not change as expected (now {now.StartText}).", output);
    }

    public async Task<OperationResult> StartAsync(string name)
    {
        _log.Audit("Services", $"Starting service '{name}'");
        return await Task.Run(() =>
        {
            try
            {
                using var sc = new ServiceController(name);
                if (sc.Status != ServiceControllerStatus.Running)
                {
                    sc.Start();
                    sc.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
                }
                sc.Refresh();
                return sc.Status == ServiceControllerStatus.Running
                    ? OperationResult.Ok($"Service '{name}' is running.")
                    : OperationResult.Fail($"Service '{name}' is {sc.Status}, not Running.");
            }
            catch (Exception ex)
            {
                return OperationResult.Fail($"Could not start service '{name}'.", ex.Message);
            }
        });
    }

    public async Task<OperationResult> EnsureAutomaticAndRunningAsync(string name)
    {
        var s = Query(name);
        if (!s.Exists) return OperationResult.Fail($"Service '{name}' does not exist on this system.");
        if (s.StartMode is StartMode.Disabled or StartMode.Manual)
        {
            var r = await SetStartModeAsync(name, StartMode.Automatic);
            if (!r.Success) return r;
        }
        return await StartAsync(name);
    }
}
