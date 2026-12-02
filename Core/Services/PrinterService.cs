using System.Text.RegularExpressions;

namespace SmbForge.Core.Services;

public interface IPrinterService
{
    ServiceStatusInfo GetSpooler();
    Task<OperationResult> EnsureSpoolerAsync(CancellationToken ct = default);
    Task<IReadOnlyList<PrinterInfo>> GetPrintersAsync(CancellationToken ct = default);
    Task<OperationResult> SetSharedAsync(string printerName, bool shared, string? shareName, CancellationToken ct = default);
    /// <summary>Stops the spooler, deletes all queued print jobs, starts it again and verifies.</summary>
    Task<OperationResult> ClearQueueAsync(CancellationToken ct = default);
    IReadOnlyList<InfoRow> GetHardeningRows();
    string? ValidateShareName(string name);
    string SuggestShareName(string printerName);
}

/// <summary>Printer sharing through the PrintManagement cmdlets (Get-Printer / Set-Printer).</summary>
public sealed class PrinterService : IPrinterService
{
    private const string PointAndPrint = @"SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint";
    private static readonly Regex InvalidChars = new Regex(@"[\\/:*?""<>|,\x00-\x1F]", RegexOptions.Compiled);

    private readonly IPowerShellRunner _ps;
    private readonly IWindowsServiceManager _svc;
    private readonly IAppLogger _log;

    public PrinterService(IPowerShellRunner ps, IWindowsServiceManager svc, IAppLogger log)
    {
        _ps = ps;
        _svc = svc;
        _log = log;
    }

    public ServiceStatusInfo GetSpooler() => _svc.Query("Spooler");

    public Task<OperationResult> EnsureSpoolerAsync(CancellationToken ct = default) =>
        _svc.EnsureAutomaticAndRunningAsync("Spooler");

    public async Task<IReadOnlyList<PrinterInfo>> GetPrintersAsync(CancellationToken ct = default)
    {
        const string script = @"
Get-Printer | ForEach-Object {
  [pscustomobject]@{ Name = $_.Name; Driver = $_.DriverName; Port = $_.PortName; Shared = [bool]$_.Shared
    ShareName = $_.ShareName; Status = [string]$_.PrinterStatus; Type = [string]$_.Type }
}";
        var rows = await _ps.QueryAsync(script, 60, ct);
        return rows.Select(r => new PrinterInfo
        {
            Name = r.Str("Name"), DriverName = r.Str("Driver"), PortName = r.Str("Port"), Shared = r.Bool("Shared"),
            ShareName = r.Str("ShareName"), Status = r.Str("Status"), Type = r.Str("Type")
        }).OrderBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    public string? ValidateShareName(string name)
    {
        name = (name ?? "").Trim();
        if (name.Length == 0) return "Enter a share name.";
        if (name.Length > 80) return "A share name can be at most 80 characters.";
        if (InvalidChars.IsMatch(name)) return "The name contains characters that are not allowed: \\ / : * ? \" < > | ,";
        return null;
    }

    public string SuggestShareName(string printerName)
    {
        string s = InvalidChars.Replace(printerName, "_").Replace(' ', '_').Trim('_');
        if (s.Length == 0) s = "Printer";
        return s.Length > 70 ? s.Substring(0, 70) : s;
    }

    public async Task<OperationResult> SetSharedAsync(string printerName, bool shared, string? shareName, CancellationToken ct = default)
    {
        var sp = GetSpooler();
        if (!sp.IsRunning) return OperationResult.Fail("The Print Spooler service is not running. Start it first.");

        string n = PsHelpers.Q(printerName);
        string script;
        if (shared)
        {
            string? err = ValidateShareName(shareName ?? "");
            if (err != null) return OperationResult.Fail(err);
            _log.Audit("Printers", $"Sharing printer '{printerName}' as '{shareName}'");
            script = "Set-Printer -Name " + n + " -Shared $true -ShareName " + PsHelpers.Q(shareName!.Trim()) + "\n" +
                     "$p = Get-Printer -Name " + n + "\n" +
                     "if (-not $p.Shared) { throw 'The printer is still not shared after the change.' }";
        }
        else
        {
            _log.Audit("Printers", $"Stopping sharing of printer '{printerName}'");
            script = "Set-Printer -Name " + n + " -Shared $false\n" +
                     "if ((Get-Printer -Name " + n + ").Shared) { throw 'The printer is still shared after the change.' }";
        }

        var res = await _ps.RunAsync(script, 60, ct);
        if (!res.Success) return OperationResult.Fail($"Could not {(shared ? "share" : "unshare")} '{printerName}'.", res.ErrorText);
        string unc = @"\\" + Environment.MachineName + @"\" + (shareName ?? "").Trim();
        return OperationResult.Ok(shared
            ? "Printer '" + printerName + "' is shared as " + unc + "."
            : "Printer '" + printerName + "' is no longer shared.");
    }

    public async Task<OperationResult> ClearQueueAsync(CancellationToken ct = default)
    {
        _log.Audit("Printers", "Clearing the print queue (stopping the spooler and deleting spool files)");
        const string script = @"
$dir = Join-Path $env:SystemRoot 'System32\spool\PRINTERS'
Stop-Service -Name Spooler -Force -ErrorAction Stop
try {
  Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction Stop
} finally {
  Start-Service -Name Spooler
}
if ((Get-Service -Name Spooler).Status -ne 'Running') { throw 'The Print Spooler did not restart.' }
$left = @(Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue).Count
if ($left -gt 0) { throw ($left.ToString() + ' spool file(s) could not be removed.') }";
        var res = await _ps.RunAsync(script, 120, ct);
        return res.Success
            ? OperationResult.Ok("The print queue was cleared and the Print Spooler restarted.")
            : OperationResult.Fail("The print queue could not be cleared.", res.ErrorText);
    }

    public IReadOnlyList<InfoRow> GetHardeningRows()
    {
        var rows = new List<InfoRow>();
        try
        {
            int? restrict = SystemRegistry.GetDword(PointAndPrint, "RestrictDriverInstallationToAdministrators");
            rows.Add(restrict == 0
                ? new InfoRow("Printer driver installation", "Allowed for non-administrators (policy). This weakens PrintNightmare protection.", Severity.Warning)
                : new InfoRow("Printer driver installation", "Restricted to administrators (Windows default)", Severity.Ok));

            int? noWarn = SystemRegistry.GetDword(PointAndPrint, "NoWarningNoElevationOnInstall");
            rows.Add(noWarn == 1
                ? new InfoRow("Point and Print prompts", "Elevation prompts disabled by policy", Severity.Warning)
                : new InfoRow("Point and Print prompts", "Default (prompts shown)", Severity.Ok));
        }
        catch (Exception ex)
        {
            rows.Add(new InfoRow("Hardening", "Could not be read: " + ex.Message, Severity.Info));
        }
        rows.Add(new InfoRow("Print permissions", "New shared printers allow Everyone to print. Restrict this in Printer Properties > Security.", Severity.Info));
        return rows;
    }
}
