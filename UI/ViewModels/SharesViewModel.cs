using System.Collections.ObjectModel;
using System.Windows.Input;
using SmbForge.UI.Mvvm;
using SmbForge.UI.Services;

namespace SmbForge.UI.ViewModels;

public sealed class SharesViewModel : ViewModelBase
{
    private readonly IShareService _shares;
    private readonly IPermissionService _perm;
    private List<ShareInfo> _all = new();
    private ShareInfo? _selected;
    private bool _showSpecial;
    private string _summary = "";

    public SharesViewModel(IShareService shares, IPermissionService perm, UiState state, IDialogService dialogs, IAppLogger log, RebootTracker reboot)
        : base(state, dialogs, log, reboot)
    {
        _shares = shares;
        _perm = perm;
        RefreshCommand = new AsyncCommand(RefreshAsync);
        ShareFoldersCommand = new AsyncCommand(ShareFoldersAsync);
        ShareDrivesCommand = new AsyncCommand(ShareDrivesAsync);
        EditCommand = new AsyncCommand(EditAsync, () => SelectedShare is { IsSpecial: false });
        RemoveCommand = new AsyncCommand(RemoveAsync, () => SelectedShare is { IsSpecial: false });
        CopyUncCommand = new RelayCommand(CopyUnc, () => SelectedShare != null);
        OpenCommand = new RelayCommand(OpenFolder, () => SelectedShare != null && !string.IsNullOrEmpty(SelectedShare.Path));
    }

    public override string Title => "Share Manager";
    public ObservableCollection<ShareInfo> Shares { get; } = new();
    public ShareInfo? SelectedShare { get => _selected; set => Set(ref _selected, value); }
    public string Summary { get => _summary; private set => Set(ref _summary, value); }

    public bool ShowSpecial
    {
        get => _showSpecial;
        set { if (Set(ref _showSpecial, value)) ApplyFilter(); }
    }

    public ICommand RefreshCommand { get; }
    public ICommand ShareFoldersCommand { get; }
    public ICommand ShareDrivesCommand { get; }
    public ICommand EditCommand { get; }
    public ICommand RemoveCommand { get; }
    public ICommand CopyUncCommand { get; }
    public ICommand OpenCommand { get; }

    public override Task ActivateAsync() => RefreshAsync();

    private async Task RefreshAsync()
    {
        await RunBusyAsync("Loading shares...", async () =>
        {
            _all = (await _shares.GetSharesAsync()).ToList();
            ApplyFilter();
            State.StatusText = "Shares loaded";
        });
    }

    private void ApplyFilter()
    {
        string? keep = SelectedShare?.Name;
        Shares.Clear();
        foreach (var s in _all.Where(s => ShowSpecial || !s.IsSpecial)) Shares.Add(s);
        SelectedShare = Shares.FirstOrDefault(s => s.Name == keep);
        int user = _all.Count(s => !s.IsSpecial);
        Summary = $"{user} shared folder(s), {_all.Count(s => s.IsSpecial)} administrative share(s)";
    }

    private async Task ShareFoldersAsync()
    {
        var paths = Dialogs.PickFolders("Select one or more folders to share", true);
        if (paths.Count > 0) await CreateForPathsAsync(paths);
    }

    private async Task ShareDrivesAsync()
    {
        var paths = Dialogs.PickDrives();
        if (paths.Count > 0) await CreateForPathsAsync(paths);
    }

    private async Task CreateForPathsAsync(IReadOnlyList<string> paths)
    {
        List<string> principals = new();
        await RunBusyAsync("Preparing...", async () =>
        {
            principals = (await _perm.GetPrincipalsAsync()).Select(p => p.Name).ToList();
            _all = (await _shares.GetSharesAsync()).ToList();
        });

        int created = 0;
        foreach (var path in paths)
        {
            if (!Directory.Exists(path)) { Dialogs.ShowError("Share", "The folder does not exist: " + path); continue; }

            var def = new ShareDefinition
            {
                Path = path,
                Name = _shares.SuggestName(path, _all),
                CachingMode = "Manual",
                AccessBasedEnumeration = false
            };
            var result = Dialogs.EditShare(def, true, principals, _all);
            if (result == null) continue; // cancelled: skip this path

            OperationResult res = OperationResult.Fail("Not run");
            bool ran = await RunBusyAsync($"Creating share {result.EffectiveName}...", async () => res = await _shares.CreateShareAsync(result));
            if (ran && Report(res, "Create share " + result.EffectiveName)) created++;
            await RunBusyAsync("Reloading...", async () => _all = (await _shares.GetSharesAsync()).ToList());
        }
        ApplyFilter();
        if (created > 0) State.StatusText = $"{created} share(s) created";
    }

    private async Task EditAsync()
    {
        var s = SelectedShare;
        if (s == null || s.IsSpecial) return;
        var def = new ShareDefinition
        {
            Name = s.Name, Path = s.Path, Description = s.Description, Hidden = s.IsHidden,
            ConcurrentUserLimit = (int)Math.Min(int.MaxValue, s.ConcurrentUserLimit),
            AccessBasedEnumeration = s.FolderEnumerationMode == "AccessBased", CachingMode = s.CachingMode, EncryptData = s.EncryptData
        };
        var edited = Dialogs.EditShare(def, false, new List<string>(), _all);
        if (edited == null) return;

        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync("Updating share...", async () => res = await _shares.UpdateShareAsync(edited));
        if (ran) Report(res, "Edit share " + s.Name);
        await RefreshAsync();
    }

    private async Task RemoveAsync()
    {
        var s = SelectedShare;
        if (s == null || s.IsSpecial) return;
        string users = s.CurrentUsers > 0 ? $"\n\n{s.CurrentUsers} user connection(s) are open and will be disconnected." : "";
        if (!Dialogs.Confirm("Remove share?",
                $"Stop sharing '{s.Name}' ({s.Path})?\n\nThe folder and its files are NOT deleted; they just stop being available over the network." + users)) return;

        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync("Removing share...", async () => res = await _shares.RemoveShareAsync(s.Name));
        if (ran) Report(res, "Remove share " + s.Name);
        await RefreshAsync();
    }

    private void CopyUnc()
    {
        if (SelectedShare == null) return;
        Dialogs.CopyToClipboard(SelectedShare.UncPath);
        State.StatusText = "Copied " + SelectedShare.UncPath;
    }

    private void OpenFolder()
    {
        if (SelectedShare != null) Dialogs.OpenFolder(SelectedShare.Path);
    }
}
