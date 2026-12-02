using System.Collections.ObjectModel;
using System.Windows.Input;
using SmbForge.UI.Mvvm;
using SmbForge.UI.Services;

namespace SmbForge.UI.ViewModels;

public sealed class RestoreStepItem : ObservableObject
{
    private bool _isSelected;
    private string _status = "";

    public RestoreStepItem(RestoreStep step)
    {
        Step = step;
        _isSelected = !step.Blocked && step.Risk != Severity.Error;
    }

    public RestoreStep Step { get; }
    public string Section => Step.Section;
    public string Description => Step.Description;
    public Severity Risk => Step.Risk;
    public bool CanSelect => !Step.Blocked;
    public string Note => Step.Blocked ? "Blocked: " + Step.BlockedReason : Step.Risk == Severity.Warning ? "Review before applying" : "";
    public bool IsSelected { get => _isSelected; set => Set(ref _isSelected, value); }
    public string Status { get => _status; set => Set(ref _status, value); }
}

public sealed class BackupViewModel : ViewModelBase
{
    private readonly IBackupService _backup;
    private bool _smb = true, _shares = true, _firewall = true, _services = true, _system = true;
    private bool _includeNtfs;
    private string _info = "No backup loaded.";
    private BackupDocument? _loaded;
    private string? _loadedPath;

    public BackupViewModel(IBackupService backup, UiState state, IDialogService dialogs, IAppLogger log, RebootTracker reboot)
        : base(state, dialogs, log, reboot)
    {
        _backup = backup;
        CreateCommand = new AsyncCommand(CreateAsync);
        ExportSmbOnlyCommand = new AsyncCommand(ExportSmbOnlyAsync);
        LoadCommand = new AsyncCommand(LoadAsync);
        ApplyCommand = new AsyncCommand(ApplyAsync, () => PlanItems.Any(i => i.IsSelected && i.CanSelect));
        OpenFolderCommand = new RelayCommand(() => { Directory.CreateDirectory(_backup.AutoBackupFolder); Dialogs.OpenFolder(_backup.AutoBackupFolder); });
    }

    public override string Title => "Backup & Restore";

    public bool IncludeSmb { get => _smb; set => Set(ref _smb, value); }
    public bool IncludeShares { get => _shares; set => Set(ref _shares, value); }
    public bool IncludeFirewall { get => _firewall; set => Set(ref _firewall, value); }
    public bool IncludeServices { get => _services; set => Set(ref _services, value); }
    public bool IncludeSystem { get => _system; set => Set(ref _system, value); }

    public bool IncludeNtfs
    {
        get => _includeNtfs;
        set { if (Set(ref _includeNtfs, value) && _loaded != null) _ = BuildPlanAsync(); }
    }

    public string Info { get => _info; private set => Set(ref _info, value); }
    public string AutoBackupFolder => _backup.AutoBackupFolder;
    public ObservableCollection<RestoreStepItem> PlanItems { get; } = new();
    public ObservableCollection<string> ResultLines { get; } = new();

    public ICommand CreateCommand { get; }
    public ICommand ExportSmbOnlyCommand { get; }
    public ICommand LoadCommand { get; }
    public ICommand ApplyCommand { get; }
    public ICommand OpenFolderCommand { get; }

    private BackupSections Selected()
    {
        var s = BackupSections.None;
        if (IncludeSmb) s |= BackupSections.SmbConfig;
        if (IncludeShares) s |= BackupSections.Shares;
        if (IncludeFirewall) s |= BackupSections.Firewall;
        if (IncludeServices) s |= BackupSections.Services;
        if (IncludeSystem) s |= BackupSections.SystemSettings;
        return s;
    }

    private async Task SaveAsync(BackupSections sections, string defaultName, string reason)
    {
        string? path = Dialogs.PromptSaveFile("Save backup", "SmbForge backup (*.smbbackup.json)|*.smbbackup.json", defaultName);
        if (path == null) return;
        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync("Creating backup...", async () => res = await _backup.CreateBackupAsync(sections, path, reason));
        if (ran && Report(res, "Create backup")) ResultLines.Insert(0, res.Message);
    }

    private Task CreateAsync()
    {
        var sections = Selected();
        if (sections == BackupSections.None)
        {
            Dialogs.ShowInfo("Backup", "Select at least one section to back up.");
            return Task.CompletedTask;
        }
        return SaveAsync(sections, $"smb-backup-{DateTime.Now:yyyyMMdd-HHmm}.smbbackup.json", "Manual backup");
    }

    private Task ExportSmbOnlyAsync() =>
        SaveAsync(BackupSections.SmbConfig, $"smb-config-{DateTime.Now:yyyyMMdd-HHmm}.smbbackup.json", "SMB configuration export");

    private async Task LoadAsync()
    {
        string? path = Dialogs.PromptOpenFile("Open backup", "SmbForge backup (*.smbbackup.json;*.json)|*.smbbackup.json;*.json", _backup.AutoBackupFolder);
        if (path == null) return;
        try
        {
            _loaded = await _backup.LoadAsync(path);
            _loadedPath = path;
        }
        catch (Exception ex)
        {
            _loaded = null;
            Dialogs.ShowError("Open backup", "This file is not a valid SmbForge backup.\n\n" + ex.Message);
            return;
        }
        await BuildPlanAsync();
    }

    private async Task BuildPlanAsync()
    {
        if (_loaded == null) return;
        var doc = _loaded;
        await RunBusyAsync("Comparing the backup with the current configuration...", async () =>
        {
            var plan = await _backup.BuildRestorePlanAsync(doc, IncludeNtfs);
            PlanItems.Clear();
            foreach (var s in plan) PlanItems.Add(new RestoreStepItem(s));
            Info = $"Backup from {doc.CreatedUtc.ToLocalTime():g} on {doc.MachineName} ({doc.OsDescription}). Sections: {string.Join(", ", doc.Sections)}. " +
                   (plan.Count == 0 ? "Nothing differs from the current configuration." : $"{plan.Count} difference(s) found; review and apply the ones you want.");
            if (doc.MachineName != Environment.MachineName)
                Info += " NOTE: this backup was made on a different computer; local account SIDs may not match.";
        });
    }

    private async Task ApplyAsync()
    {
        var chosen = PlanItems.Where(i => i.IsSelected && i.CanSelect).ToList();
        if (chosen.Count == 0) return;

        string list = string.Join("\n", chosen.Select(c => "•  [" + c.Section + "] " + c.Description));
        bool risky = chosen.Any(c => c.Risk == Severity.Warning);
        if (!Dialogs.Confirm("Restore selected settings?",
                $"{chosen.Count} change(s) will be applied:\n\n{list}\n\n" +
                (risky ? "Some changes are marked as security-relevant or overwrite permissions.\n\n" : "") +
                "A safety backup of the current state is saved first. SMB 1.0 is never re-enabled by a restore.\n\nContinue?")) return;

        OperationResult safety = OperationResult.Fail("Not run");
        await RunBusyAsync("Creating safety backup...", async () => safety = await _backup.CreateAutoBackupAsync("Before restore"));
        if (!safety.Success && !Dialogs.Confirm("Backup failed", "The safety backup could not be created:\n" + safety.Message + "\n\nRestore anyway?")) return;

        ResultLines.Clear();
        ResultLines.Add(safety.Success ? safety.Message : "WARNING: " + safety.Message);
        int ok = 0, failed = 0;
        foreach (var item in chosen)
        {
            if (item.Step.Apply == null) { item.Status = "Skipped"; continue; }
            OperationResult r = OperationResult.Fail("Not run");
            await RunBusyAsync("Restoring: " + item.Description, async () => r = await item.Step.Apply());
            item.Status = r.Success ? "Done" : "Failed";
            if (r.Success) { ok++; if (r.RequiresReboot) Reboot.Mark(item.Description); }
            else failed++;
            ResultLines.Add((r.Success ? "Done:   " : "FAILED: ") + item.Description + (r.Success ? "" : " - " + r.Message + (r.Details != null ? " (" + r.Details + ")" : "")));
            Log.Audit("Restore", item.Description + " -> " + r);
        }

        string text = $"{ok} succeeded, {failed} failed.";
        ResultLines.Add(text);
        State.StatusText = "Restore finished: " + text;
        if (failed > 0) Dialogs.ShowError("Restore finished with errors", text + "\n\nSee the result list.");
        else Dialogs.ShowInfo("Restore finished", text + (Reboot.SessionReasons.Count > 0 ? "\n\nA restart may be required for some items." : ""));

        await BuildPlanAsync(); // show what still differs
    }
}
