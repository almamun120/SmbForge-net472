using System.Collections.ObjectModel;
using System.Windows.Input;
using SmbForge.UI.Mvvm;
using SmbForge.UI.Services;

namespace SmbForge.UI.ViewModels;

public sealed class RepairViewModel : ViewModelBase
{
    private readonly IRepairService _repair;
    private readonly IBackupService _backup;
    private string _summary = "Run a scan to check your file-sharing configuration.";

    public RepairViewModel(IRepairService repair, IBackupService backup, UiState state, IDialogService dialogs, IAppLogger log, RebootTracker reboot)
        : base(state, dialogs, log, reboot)
    {
        _repair = repair;
        _backup = backup;
        ScanCommand = new AsyncCommand(() => ScanAsync(false));
        RepairCommand = new AsyncCommand(RepairAsync);
    }

    public override string Title => "SMB Repair";
    public ObservableCollection<DiagnosticFinding> Findings { get; } = new();
    public ObservableCollection<string> ResultLines { get; } = new();
    public string Summary { get => _summary; private set => Set(ref _summary, value); }
    public ICommand ScanCommand { get; }
    public ICommand RepairCommand { get; }

    private static string Count(IReadOnlyList<DiagnosticFinding> f) =>
        $"{f.Count(x => x.Level == Severity.Error)} problem(s), {f.Count(x => x.Level == Severity.Warning)} warning(s), {f.Count(x => x.Level == Severity.Ok)} check(s) passed";

    private async Task<IReadOnlyList<DiagnosticFinding>> ScanInternalAsync(string status)
    {
        IReadOnlyList<DiagnosticFinding> result = Array.Empty<DiagnosticFinding>();
        await RunBusyAsync(status, async () => result = await _repair.ScanAsync());
        return result;
    }

    private void Show(IReadOnlyList<DiagnosticFinding> findings)
    {
        Findings.Clear();
        foreach (var f in findings.OrderByDescending(f => f.Level).ThenBy(f => f.Category)) Findings.Add(f);
        Summary = Count(findings);
    }

    /// <summary>Scan Only: read-only. Nothing is changed.</summary>
    private async Task ScanAsync(bool _)
    {
        ResultLines.Clear();
        var findings = await ScanInternalAsync("Scanning (read-only)...");
        Show(findings);
        State.StatusText = "Scan complete: " + Summary;
        ResultLines.Add("Scan Only mode: no changes were made.");
    }

    /// <summary>Automatic Repair: scan, show the plan, confirm, back up, apply, re-scan and verify.</summary>
    private async Task RepairAsync()
    {
        ResultLines.Clear();
        var findings = await ScanInternalAsync("Scanning...");
        Show(findings);
        var fixable = findings.Where(f => f.CanRepair && f.Level != Severity.Ok).ToList();

        if (fixable.Count == 0)
        {
            ResultLines.Add("Nothing can be repaired automatically.");
            var manual = findings.Count(f => f.Level is Severity.Error or Severity.Warning);
            Dialogs.ShowInfo("Automatic repair", manual == 0
                ? "No problems were found."
                : $"{manual} issue(s) need manual attention (see the Details column). They are not changed automatically because they affect security or are outside Windows defaults.");
            return;
        }

        string plan = string.Join("\n", fixable.Select(f => "•  " + f.RepairDescription));
        if (!Dialogs.Confirm("Apply these repairs?",
                "The following changes will be made:\n\n" + plan +
                "\n\nA safety backup of your current SMB, share, firewall and service settings is saved first. SMB 1.0 stays off and the firewall stays on.\n\nContinue?", false))
        {
            ResultLines.Add("Repair cancelled. No changes were made.");
            return;
        }

        OperationResult backup = OperationResult.Fail("Not run");
        await RunBusyAsync("Creating safety backup...", async () => backup = await _backup.CreateAutoBackupAsync("Before automatic repair"));
        if (!backup.Success)
        {
            if (!Dialogs.Confirm("Backup failed", "The safety backup could not be created:\n" + backup.Message + "\n\nContinue the repair without a backup?"))
            {
                ResultLines.Add("Repair cancelled because the safety backup failed.");
                return;
            }
            ResultLines.Add("WARNING: safety backup failed: " + backup.Message);
        }
        else ResultLines.Add(backup.Message);

        var applied = new List<(DiagnosticFinding Finding, OperationResult Result)>();
        foreach (var f in fixable)
        {
            OperationResult r = OperationResult.Fail("Not run");
            await RunBusyAsync("Repairing: " + f.RepairDescription, async () => r = await _repair.ApplyRepairAsync(f));
            applied.Add((f, r));
            ResultLines.Add((r.Success ? "Applied:  " : "FAILED:   ") + f.RepairDescription + (r.Success ? "" : " - " + r.Message));
            if (r.Success && r.RequiresReboot) Reboot.Mark(f.RepairDescription ?? f.Title);
        }

        // Verify: a repair only counts as fixed when a fresh scan shows the finding resolved.
        var after = await ScanInternalAsync("Verifying repairs...");
        Show(after);
        int fixedCount = 0;
        foreach (var (f, r) in applied)
        {
            var now = after.FirstOrDefault(a => a.Id == f.Id);
            bool resolved = r.Success && (now == null || now.Level == Severity.Ok);
            if (resolved) fixedCount++;
            ResultLines.Add((resolved ? "Verified: " : "Not resolved: ") + f.Title);
        }

        Summary = Count(after);
        string text = $"{fixedCount} of {applied.Count} repair(s) verified.";
        ResultLines.Add(text);
        State.StatusText = text;
        if (Reboot.AllReasons().Count > 0 && applied.Any(a => a.Result.RequiresReboot))
            Dialogs.ShowInfo("Restart required", text + "\n\nSome repairs (such as network bindings or SMB drivers) only take effect after Windows restarts.");
        else if (fixedCount < applied.Count)
            Dialogs.ShowError("Repair incomplete", text + "\n\nSee the result list for details.");
        else
            Dialogs.ShowInfo("Repair complete", text);
    }
}
