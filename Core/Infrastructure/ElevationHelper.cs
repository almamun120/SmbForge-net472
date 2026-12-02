using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;

namespace SmbForge.Core.Infrastructure;

public static class ElevationHelper
{
    public static bool IsAdministrator()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    /// <summary>Starts a new elevated instance (UAC prompt). Returns false if the user declined.</summary>
    public static bool RelaunchElevated()
    {
        string? exe = System.Reflection.Assembly.GetEntryAssembly()?.Location;
        if (string.IsNullOrEmpty(exe)) return false;
        try
        {
            Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas" });
            return true;
        }
        catch (Win32Exception)
        {
            return false;
        }
    }
}
