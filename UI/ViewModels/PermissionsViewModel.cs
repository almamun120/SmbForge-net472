using System.Collections.ObjectModel;
using System.Windows.Input;
using SmbForge.UI.Mvvm;
using SmbForge.UI.Services;

namespace SmbForge.UI.ViewModels;

public sealed class PermissionsViewModel : ViewModelBase
{
    private static readonly string[] ShareLevels = { "Read", "Change", "Full Control" };
    private static readonly string[] NtfsLevels = { "Read & Execute", "Modify", "Full Control" };

    private readonly IShareService _shares;
    private readonly IPermissionService _perm;
    private ShareInfo? _selectedShare;
    private ShareAccessEntry? _selectedShareAccess;
    private NtfsAccessEntry? _selectedNtfs;
    private string _ntfsPath = "";
    private string _effectivePrincipal = "";
    private string _effectiveSummary = "";
    private List<string> _principalNames = new();

    public PermissionsViewModel(IShareService shares, IPermissionService perm, UiState state, IDialogService dialogs, IAppLogger log, RebootTracker reboot)
        : base(state, dialogs, log, reboot)
    {
        _shares = shares;
        _perm = perm;
        RefreshCommand = new AsyncCommand(RefreshAsync);
        AddShareAccessCommand = new AsyncCommand(AddShareAccessAsync, () => SelectedShare != null);
        EditShareAccessCommand = new AsyncCommand(EditShareAccessAsync, () => SelectedShare != null && SelectedShareAccess != null);
        RemoveShareAccessCommand = new AsyncCommand(RemoveShareAccessAsync, () => SelectedShare != null && SelectedShareAccess != null);
        BrowseNtfsCommand = new AsyncCommand(BrowseNtfsAsync);
        LoadNtfsCommand = new AsyncCommand(LoadNtfsAsync, () => NtfsPath.Length > 0);
        AddNtfsCommand = new AsyncCommand(AddNtfsAsync, () => NtfsPath.Length > 0);
        EditNtfsCommand = new AsyncCommand(EditNtfsAsync, () => NtfsPath.Length > 0 && SelectedNtfs is { IsInherited: false });
        RemoveNtfsCommand = new AsyncCommand(RemoveNtfsAsync, () => NtfsPath.Length > 0 && SelectedNtfs is { IsInherited: false });
        AnalyzeCommand = new AsyncCommand(AnalyzeAsync, () => SelectedShare != null && EffectivePrincipal.Trim().Length > 0);
    }

    public override string Title => "Permission Manager";

    public ObservableCollection<ShareInfo> Shares { get; } = new();
    public ObservableCollection<ShareAccessEntry> ShareAccess { get; } = new();
    public ObservableCollection<NtfsAccessEntry> NtfsEntries { get; } = new();
    public ObservableCollection<string> Principals { get; } = new();
    public ObservableCollection<InfoRow> EffectiveNotes { get; } = new();

    public ShareInfo? SelectedShare
    {
        get => _selectedShare;
        set
        {
            if (!Set(ref _selectedShare, value)) return;
            _ = OnShareChangedAsync();
        }
    }

    public ShareAccessEntry? SelectedShareAccess { get => _selectedShareAccess; set => Set(ref _selectedShareAccess, value); }
    public NtfsAccessEntry? SelectedNtfs { get => _selectedNtfs; set => Set(ref _selectedNtfs, value); }
    public string NtfsPath { get => _ntfsPath; set => Set(ref _ntfsPath, value ?? ""); }
    public string EffectivePrincipal { get => _effectivePrincipal; set => Set(ref _effectivePrincipal, value ?? ""); }
    public string EffectiveSummary { get => _effectiveSummary; private set => Set(ref _effectiveSummary, value); }

    public ICommand RefreshCommand { get; }
    public ICommand AddShareAccessCommand { get; }
    public ICommand EditShareAccessCommand { get; }
    public ICommand RemoveShareAccessCommand { get; }
    public ICommand BrowseNtfsCommand { get; }
    public ICommand LoadNtfsCommand { get; }
    public ICommand AddNtfsCommand { get; }
    public ICommand EditNtfsCommand { get; }
    public ICommand RemoveNtfsCommand { get; }
    public ICommand AnalyzeCommand { get; }

    public override Task ActivateAsync() => RefreshAsync();

    // ------------------------------------------------------------------ loading

    private async Task RefreshAsync()
    {
        string? keep = SelectedShare?.Name;
        await RunBusyAsync("Loading shares and accounts...", async () =>
        {
            var list = await _shares.GetSharesAsync();
            Shares.Clear();
            foreach (var s in list) Shares.Add(s);

            var principals = await _perm.GetPrincipalsAsync();
            _principalNames = principals.Select(p => p.Name).ToList();
            Principals.Clear();
            foreach (var p in _principalNames) Principals.Add(p);
            if (EffectivePrincipal.Length == 0 && _principalNames.Count > 0) EffectivePrincipal = _principalNames[0];
        });
        SelectedShare = Shares.FirstOrDefault(s => s.Name == keep) ?? Shares.FirstOrDefault(s => !s.IsSpecial);
    }

    private async Task OnShareChangedAsync()
    {
        ShareAccess.Clear();
        NtfsEntries.Clear();
        EffectiveNotes.Clear();
        EffectiveSummary = "";
        var s = SelectedShare;
        if (s == null) { NtfsPath = ""; return; }
        NtfsPath = s.Path;
        await ReloadShareAccessAsync();
        await LoadNtfsAsync();
    }

    private async Task ReloadShareAccessAsync()
    {
        var s = SelectedShare;
        if (s == null) return;
        await RunBusyAsync("Reading share permissions...", async () =>
        {
            var entries = await _perm.GetShareAccessAsync(s.Name);
            ShareAccess.Clear();
            foreach (var e in entries) ShareAccess.Add(e);
        });
    }

    private async Task LoadNtfsAsync()
    {
        string path = NtfsPath.Trim();
        if (path.Length == 0) return;
        NtfsEntries.Clear();
        if (!Directory.Exists(path))
        {
            State.StatusText = "NTFS: folder not found - " + path;
            return;
        }
        await RunBusyAsync("Reading NTFS permissions...", async () =>
        {
            var entries = await Task.Run(() => _perm.GetNtfsAccess(path));
            foreach (var e in entries) NtfsEntries.Add(e);
        });
    }

    private async Task BrowseNtfsAsync()
    {
        var picked = Dialogs.PickFolders("Select a folder", false);
        if (picked.Count == 0) return;
        NtfsPath = picked[0];
        await LoadNtfsAsync();
    }

    // ------------------------------------------------------------------ share permissions

    private static ShareAccessRight ParseShareLevel(string l) => l switch { "Full Control" => ShareAccessRight.Full, "Change" => ShareAccessRight.Change, _ => ShareAccessRight.Read };

    private async Task AddShareAccessAsync()
    {
        var s = SelectedShare;
        if (s == null) return;
        var choice = Dialogs.PromptPrincipal("Add share permission", $"Grant access to share '{s.Name}'. Share permissions apply to network access only.", _principalNames, ShareLevels);
        if (choice != null) await ApplyShareAccessAsync(s, choice.Account, ParseShareLevel(choice.Level));
    }

    private async Task EditShareAccessAsync()
    {
        var s = SelectedShare;
        var e = SelectedShareAccess;
        if (s == null || e == null) return;
        if (e.Type == "Deny")
        {
            Dialogs.ShowInfo("Deny entry", "Deny entries cannot be edited here. Remove the entry and add an Allow entry instead.");
            return;
        }
        var choice = Dialogs.PromptPrincipal("Change share permission", $"Change access of '{e.AccountName}' on share '{s.Name}'.",
            _principalNames, ShareLevels, e.AccountName, e.RightText, lockPrincipal: true);
        if (choice != null) await ApplyShareAccessAsync(s, e.AccountName, ParseShareLevel(choice.Level));
    }

    private async Task ApplyShareAccessAsync(ShareInfo s, string account, ShareAccessRight right)
    {
        string everyone = PermissionService.SidToName("S-1-1-0");
        if (right != ShareAccessRight.Read && account.Equals(everyone, StringComparison.OrdinalIgnoreCase) &&
            !Dialogs.Confirm("Broad access", $"This gives Everyone {right} access to '{s.Name}' over the network. Real protection then depends entirely on NTFS permissions.\n\nContinue?"))
            return;

        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync("Applying share permission...", async () => res = await _perm.SetShareAccessAsync(s.Name, account, right));
        if (ran) Report(res, "Set share permission");
        await ReloadShareAccessAsync();
    }

    private async Task RemoveShareAccessAsync()
    {
        var s = SelectedShare;
        var e = SelectedShareAccess;
        if (s == null || e == null) return;
        string last = ShareAccess.Count <= 1 ? "\n\nThis is the last entry. The share will then be unreachable until you add a new one." : "";
        if (!Dialogs.Confirm("Remove share permission", $"Remove all share permissions for '{e.AccountName}' on '{s.Name}'?" + last)) return;

        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync("Removing share permission...", async () => res = await _perm.RemoveShareAccessAsync(s.Name, e.AccountName));
        if (ran) Report(res, "Remove share permission");
        await ReloadShareAccessAsync();
    }

    // ------------------------------------------------------------------ NTFS permissions

    private static NtfsLevel ParseNtfsLevel(string l) => l switch { "Full Control" => NtfsLevel.FullControl, "Modify" => NtfsLevel.Modify, _ => NtfsLevel.Read };

    private string? NtfsRiskText(string path)
    {
        string root = Path.GetPathRoot(path) ?? "";
        return path.TrimEnd('\\').Equals(root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
            ? "This is a drive root. Permission changes propagate to every child that inherits, which can be slow and affect system files."
            : null;
    }

    private async Task AddNtfsAsync()
    {
        string path = NtfsPath.Trim();
        var choice = Dialogs.PromptPrincipal("Add NTFS permission", $"Grant file-system access on '{path}' (applies to this folder, subfolders and files).", _principalNames, NtfsLevels);
        if (choice != null) await ApplyNtfsAsync(path, choice.Account, ParseNtfsLevel(choice.Level));
    }

    private async Task EditNtfsAsync()
    {
        string path = NtfsPath.Trim();
        var e = SelectedNtfs;
        if (e == null) return;
        if (e.Type == "Deny")
        {
            Dialogs.ShowInfo("Deny entry", "Deny entries cannot be edited here. Remove the entry and add an Allow entry instead.");
            return;
        }
        var choice = Dialogs.PromptPrincipal("Change NTFS permission", $"Change access of '{e.Identity}' on '{path}'.", _principalNames, NtfsLevels,
            e.Identity, e.Level, lockPrincipal: true);
        if (choice != null) await ApplyNtfsAsync(path, e.Identity, ParseNtfsLevel(choice.Level));
    }

    private async Task ApplyNtfsAsync(string path, string account, NtfsLevel level)
    {
        string? risk = NtfsRiskText(path);
        if (!Dialogs.Confirm("Change NTFS permissions", $"Set '{account}' to {level} on:\n{path}" + (risk == null ? "" : "\n\n" + risk) + "\n\nContinue?")) return;

        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync("Applying NTFS permission...", async () => res = await Task.Run(() => _perm.SetNtfsAccess(path, account, level)));
        if (ran) Report(res, "Set NTFS permission");
        await LoadNtfsAsync();
    }

    private async Task RemoveNtfsAsync()
    {
        string path = NtfsPath.Trim();
        var e = SelectedNtfs;
        if (e == null) return;
        if (!Dialogs.Confirm("Remove NTFS permission", $"Remove the explicit NTFS entries for '{e.Identity}' from:\n{path}\n\nInherited entries are not affected. Continue?")) return;

        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync("Removing NTFS permission...", async () => res = await Task.Run(() => _perm.RemoveNtfsAccess(path, e.Identity)));
        if (ran) Report(res, "Remove NTFS permission");
        await LoadNtfsAsync();
    }

    // ------------------------------------------------------------------ effective access

    private async Task AnalyzeAsync()
    {
        var s = SelectedShare;
        if (s == null) return;
        string path = NtfsPath.Trim().Length > 0 ? NtfsPath.Trim() : s.Path;
        await RunBusyAsync("Calculating effective access...", async () =>
        {
            var report = await _perm.AnalyzeAsync(s.Name, path, EffectivePrincipal.Trim());
            EffectiveNotes.Clear();
            foreach (var n in report.Notes) EffectiveNotes.Add(n);
            EffectiveSummary = $"{report.Principal}:  share = {report.ShareLevel},  NTFS = {report.NtfsLevel},  effective over the network = {report.Effective}";
        });
    }
}
