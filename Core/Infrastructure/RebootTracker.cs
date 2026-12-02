namespace SmbForge.Core.Infrastructure;

/// <summary>Tracks restarts required by changes made in this session and detects OS-level pending reboots.</summary>
public sealed class RebootTracker
{
    private readonly List<string> _session = new();
    public event EventHandler? Changed;

    public IReadOnlyList<string> SessionReasons
    {
        get { lock (_session) return _session.ToList(); }
    }

    public void Mark(string reason)
    {
        lock (_session)
        {
            if (!_session.Contains(reason)) _session.Add(reason);
        }
        Changed?.Invoke(this, EventArgs.Empty);
    }

    public List<string> AllReasons()
    {
        var list = DetectSystemReasons();
        list.AddRange(SessionReasons.Select(r => "Change made by this tool: " + r));
        return list;
    }

    public static List<string> DetectSystemReasons()
    {
        var reasons = new List<string>();
        try
        {
            if (SystemRegistry.KeyExists(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending"))
                reasons.Add("Component Based Servicing (Windows features/updates) requires a restart");
            if (SystemRegistry.KeyExists(@"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired"))
                reasons.Add("Windows Update requires a restart");
            if (SystemRegistry.ValueExists(@"SYSTEM\CurrentControlSet\Control\Session Manager", "PendingFileRenameOperations"))
                reasons.Add("Pending file rename operations");
            string? active = SystemRegistry.GetString(@"SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName", "ComputerName");
            string? pending = SystemRegistry.GetString(@"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName", "ComputerName");
            if (active != null && pending != null && !active.Equals(pending, StringComparison.OrdinalIgnoreCase))
                reasons.Add("Computer rename is pending");
        }
        catch
        {
            // Registry probing is best-effort.
        }
        return reasons;
    }
}
