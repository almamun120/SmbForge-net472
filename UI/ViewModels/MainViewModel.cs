using System.Collections.ObjectModel;
using SmbForge.UI.Mvvm;
using SmbForge.UI.Services;

namespace SmbForge.UI.ViewModels;

public sealed class NavItem
{
    public NavItem(string title, string glyph, ViewModelBase viewModel)
    {
        Title = title;
        Glyph = glyph;
        ViewModel = viewModel;
    }

    public string Title { get; }
    public string Glyph { get; }
    public ViewModelBase ViewModel { get; }
}

public sealed class MainViewModel : ObservableObject
{
    private readonly IAppLogger _log;
    private readonly RebootTracker _reboot;
    private NavItem? _selected;
    private ViewModelBase? _current;
    private string _rebootBanner = "";

    public MainViewModel(UiState state, IAppLogger log, RebootTracker reboot, WindowsVersionInfo os,
        DashboardViewModel dashboard, SmbViewModel smb, SharesViewModel shares, PermissionsViewModel permissions,
        AdvancedSharingViewModel advanced, PrintersViewModel printers, RemoteDesktopViewModel remote, MediaFeaturesViewModel media, RepairViewModel repair, BackupViewModel backup, LogViewModel logVm)
    {
        State = state;
        _log = log;
        _reboot = reboot;
        OsBanner = os.IsSupported && string.IsNullOrEmpty(os.SupportNote) ? "" : os.SupportNote;
        OsText = os.Description;

        Items = new ObservableCollection<NavItem>
        {
            new("Dashboard", "\uE80F", dashboard),
            new("SMB Management", "\uE839", smb),
            new("Share Manager", "\uE8B7", shares),
            new("Permissions", "\uE72E", permissions),
            new("Advanced Sharing", "\uE713", advanced),
            new("Printers", "\uE749", printers),
            new("Remote Desktop", "\uE7F4", remote),
            new("UPnP & DLNA", "\uE714", media),
            new("SMB Repair", "\uE90F", repair),
            new("Backup & Restore", "\uE74E", backup),
            new("Activity Log", "\uE7C3", logVm)
        };

        _reboot.Changed += (_, _) => UpdateRebootBanner();
        UpdateRebootBanner();
        Selected = Items[0];
    }

    public UiState State { get; }
    public ObservableCollection<NavItem> Items { get; }
    public string OsBanner { get; }
    public string OsText { get; }
    public bool IsAdmin { get; } = ElevationHelper.IsAdministrator();

    public string RebootBanner { get => _rebootBanner; private set => Set(ref _rebootBanner, value); }

    public ViewModelBase? Current { get => _current; private set => Set(ref _current, value); }

    public NavItem? Selected
    {
        get => _selected;
        set
        {
            if (!Set(ref _selected, value) || value == null) return;
            Current = value.ViewModel;
            _ = ActivateAsync(value.ViewModel);
        }
    }

    private void UpdateRebootBanner()
    {
        var reasons = _reboot.SessionReasons;
        RebootBanner = reasons.Count == 0 ? "" : "Restart required to finish: " + string.Join("; ", reasons);
    }

    private async Task ActivateAsync(ViewModelBase vm)
    {
        try
        {
            await vm.ActivateAsync();
        }
        catch (Exception ex)
        {
            _log.Error("Main", "Page activation failed: " + vm.Title, ex);
        }
    }
}
