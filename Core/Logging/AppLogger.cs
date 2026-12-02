namespace SmbForge.Core.Logging;

public enum LogLevel { Debug, Info, Warning, Error, Audit }

public sealed record LogEntry(DateTime Timestamp, LogLevel Level, string Source, string Message)
{
    public string TimeText => Timestamp.ToString("HH:mm:ss");
    public override string ToString() =>
        $"{Timestamp:yyyy-MM-dd HH:mm:ss.fff} [{Level.ToString().ToUpperInvariant(),-7}] {Source}: {Message}";
}

public interface IAppLogger
{
    string LogDirectory { get; }
    string LogFilePath { get; }
    event EventHandler<LogEntry>? EntryLogged;
    void Debug(string source, string message);
    void Info(string source, string message);
    void Warn(string source, string message);
    void Error(string source, string message, Exception? ex = null);
    /// <summary>Records a security-relevant or system-changing action.</summary>
    void Audit(string source, string message);
}

/// <summary>Thread-safe rolling daily file logger (%ProgramData%\SmbForge\Logs).</summary>
public sealed class AppLogger : IAppLogger
{
    private readonly object _gate = new();
    public string LogDirectory { get; }
    public string LogFilePath { get; }
    public event EventHandler<LogEntry>? EntryLogged;

    public AppLogger()
    {
        string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SmbForge", "Logs");
        try { Directory.CreateDirectory(dir); }
        catch
        {
            dir = Path.Combine(Path.GetTempPath(), "SmbForge", "Logs");
            Directory.CreateDirectory(dir);
        }
        LogDirectory = dir;
        LogFilePath = Path.Combine(dir, $"smbforge-{DateTime.Now:yyyyMMdd}.log");
        PruneOldLogs();
    }

    private void PruneOldLogs()
    {
        try
        {
            foreach (var f in Directory.GetFiles(LogDirectory, "smbforge-*.log"))
                if (File.GetLastWriteTime(f) < DateTime.Now.AddDays(-30)) File.Delete(f);
        }
        catch { /* best effort */ }
    }

    private void Write(LogLevel level, string source, string message)
    {
        var entry = new LogEntry(DateTime.Now, level, source, message);
        lock (_gate)
        {
            try { File.AppendAllText(LogFilePath, entry + Environment.NewLine); }
            catch { /* never let logging crash the app */ }
        }
        EntryLogged?.Invoke(this, entry);
    }

    public void Debug(string source, string message) => Write(LogLevel.Debug, source, message);
    public void Info(string source, string message) => Write(LogLevel.Info, source, message);
    public void Warn(string source, string message) => Write(LogLevel.Warning, source, message);
    public void Error(string source, string message, Exception? ex = null) =>
        Write(LogLevel.Error, source, ex == null ? message : message + " :: " + ex);
    public void Audit(string source, string message) => Write(LogLevel.Audit, source, message);
}
