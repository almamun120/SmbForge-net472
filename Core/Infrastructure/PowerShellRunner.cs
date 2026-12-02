using System.Diagnostics;
using System.Text;

namespace SmbForge.Core.Infrastructure;

public sealed class PsResult
{
    public int ExitCode { get; init; }
    public string StdOut { get; init; } = "";
    public string StdErr { get; init; } = "";
    public bool TimedOut { get; init; }
    public bool Success => ExitCode == 0 && !TimedOut;

    public string ErrorText =>
        TimedOut ? "The PowerShell command timed out."
        : string.IsNullOrWhiteSpace(StdErr) ? "PowerShell exited with code " + ExitCode + "."
        : StdErr.Trim();
}

public sealed class PowerShellException : Exception
{
    public PowerShellException(string message) : base(message) { }
}

public interface IPowerShellRunner
{
    /// <summary>Runs a script in Windows PowerShell 5.1 (64-bit). Errors inside the script produce a non-zero exit code.</summary>
    Task<PsResult> RunAsync(string script, int timeoutSeconds = 120, CancellationToken ct = default);

    /// <summary>
    /// Runs a script and returns every emitted object as JSON. Throws <see cref="PowerShellException"/> on failure.
    /// </summary>
    Task<IReadOnlyList<JsonElement>> QueryAsync(string script, int timeoutSeconds = 90, CancellationToken ct = default);
}

/// <summary>
/// Executes supported PowerShell cmdlets (SmbShare, NetSecurity, NetAdapter, DISM, LocalAccounts) in an
/// out-of-process powershell.exe. Scripts are passed with -EncodedCommand so no shell quoting issues occur.
/// </summary>
public sealed class PowerShellRunner : IPowerShellRunner
{
    private const string Marker = "##JSON##";

    private const string Prelude =
        "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; $WarningPreference='SilentlyContinue'; " +
        "$InformationPreference='SilentlyContinue'; [Console]::OutputEncoding=[System.Text.Encoding]::UTF8; try {\n";

    private const string Epilogue =
        "\nexit 0\n} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }";

    private static readonly string PowerShellPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe");

    private readonly IAppLogger _log;

    public PowerShellRunner(IAppLogger log) => _log = log;

    public async Task<PsResult> RunAsync(string script, int timeoutSeconds = 120, CancellationToken ct = default)
    {
        string wrapped = Prelude + script + Epilogue;
        var psi = new ProcessStartInfo
        {
            FileName = PowerShellPath,
            Arguments = "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " +
                        Convert.ToBase64String(Encoding.Unicode.GetBytes(wrapped)),
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8
        };

        var sw = Stopwatch.StartNew();
        var stdout = new StringBuilder();
        var stderr = new StringBuilder();
        using var proc = new Process { StartInfo = psi };
        proc.OutputDataReceived += (_, e) => { if (e.Data != null) lock (stdout) stdout.AppendLine(e.Data); };
        proc.ErrorDataReceived += (_, e) => { if (e.Data != null) lock (stderr) stderr.AppendLine(e.Data); };

        try
        {
            proc.Start();
        }
        catch (Exception ex)
        {
            _log.Error("PowerShell", "Unable to start powershell.exe", ex);
            return new PsResult { ExitCode = -1, StdErr = "Unable to start PowerShell: " + ex.Message };
        }

        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();

        bool timedOut = false;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(timeoutSeconds));
        try
        {
            await proc.WaitForExitAsync(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try { proc.KillTree(); } catch { /* already exited */ }
            if (ct.IsCancellationRequested) throw;
            timedOut = true;
        }

        try { proc.WaitForExit(); } catch { /* ignore */ }

        var result = new PsResult
        {
            ExitCode = timedOut ? -2 : proc.ExitCode,
            StdOut = stdout.ToString(),
            StdErr = stderr.ToString(),
            TimedOut = timedOut
        };

        string preview = script.Length > 400 ? script.Substring(0, 400) + "..." : script;
        _log.Debug("PowerShell", $"exit={result.ExitCode} {sw.ElapsedMilliseconds}ms :: {preview.Replace("\r", " ").Replace("\n", " ")}");
        if (!result.Success) _log.Warn("PowerShell", "Command failed: " + result.ErrorText);
        return result;
    }

    public async Task<IReadOnlyList<JsonElement>> QueryAsync(string script, int timeoutSeconds = 90, CancellationToken ct = default)
    {
        string wrapped = "$__r = @( & {\n" + script + "\n} )\n" +
                         "Write-Output ('" + Marker + "' + (ConvertTo-Json -InputObject $__r -Depth 6 -Compress))";
        var res = await RunAsync(wrapped, timeoutSeconds, ct).ConfigureAwait(false);
        if (!res.Success) throw new PowerShellException(res.ErrorText);

        string? json = null;
        foreach (var line in res.StdOut.Split('\n'))
        {
            int idx = line.IndexOf(Marker, StringComparison.Ordinal);
            if (idx >= 0) json = line.Substring(idx + Marker.Length).Trim();
        }
        if (string.IsNullOrWhiteSpace(json)) return Array.Empty<JsonElement>();

        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Array) return root.EnumerateArray().Select(x => x.Clone()).ToList();
            return new[] { root.Clone() };
        }
        catch (JsonException ex)
        {
            _log.Error("PowerShell", "Could not parse JSON output", ex);
            throw new PowerShellException("Could not parse PowerShell output: " + ex.Message);
        }
    }
}
