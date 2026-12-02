namespace SmbForge.Core.Infrastructure;

public sealed class WindowsVersionInfo
{
    public int Major { get; set; }
    public int Minor { get; set; }
    public int Build { get; set; }
    public string ProductName { get; set; } = "Windows";
    public string EditionId { get; set; } = "";
    public string DisplayVersion { get; set; } = "";
    public bool IsWindows11 { get; set; }
    public bool IsServer { get; set; }
    public bool IsHome { get; set; }
    public bool IsSupported { get; set; }
    public string SupportNote { get; set; } = "";

    public string Description =>
        $"{ProductName} {DisplayVersion} (build {Build})".Replace("  ", " ").Trim();
}

public static class WindowsInfo
{
    /// <summary>Oldest Windows 10 release supported by this tool (1809).</summary>
    public const int MinimumBuild = 17763;

    private const string CurrentVersionKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";

    public static WindowsVersionInfo Detect()
    {
        var v = Environment.OSVersion.Version;
        var info = new WindowsVersionInfo { Major = v.Major, Minor = v.Minor, Build = v.Build };

        info.EditionId = SystemRegistry.GetString(CurrentVersionKey, "EditionID") ?? "";
        string installType = SystemRegistry.GetString(CurrentVersionKey, "InstallationType") ?? "Client";
        info.IsServer = installType.Contains("Server", StringComparison.OrdinalIgnoreCase);
        info.IsHome = info.EditionId.StartsWith("Core", StringComparison.OrdinalIgnoreCase);
        info.IsWindows11 = v.Build >= 22000;
        info.DisplayVersion = SystemRegistry.GetString(CurrentVersionKey, "DisplayVersion")
                              ?? SystemRegistry.GetString(CurrentVersionKey, "ReleaseId") ?? "";

        string product = SystemRegistry.GetString(CurrentVersionKey, "ProductName") ?? "Windows";
        // ProductName still says "Windows 10" on Windows 11; correct it from the build number.
        if (info.IsWindows11 && product.Contains("Windows 10"))
            product = product.Replace("Windows 10", "Windows 11");
        info.ProductName = product;

        if (v.Major < 10 || v.Build < MinimumBuild)
        {
            info.IsSupported = false;
            info.SupportNote = "This version of Windows is older than Windows 10 1809. Some SMB cmdlets and features are unavailable; the tool may not work correctly.";
        }
        else if (info.IsServer)
        {
            info.IsSupported = true;
            info.SupportNote = "Windows Server detected. The tool targets Windows 10/11 clients; some pages may behave differently on Server.";
        }
        else
        {
            info.IsSupported = true;
        }
        return info;
    }
}
