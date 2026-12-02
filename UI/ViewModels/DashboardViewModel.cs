using System.Collections.ObjectModel;
using System.Windows.Input;
using SmbForge.UI.Mvvm;
using SmbForge.UI.Services;

namespace SmbForge.UI.ViewModels;

public sealed class DashboardViewModel : ViewModelBase
{
    private readonly IDashboardService _dashboard;
    private string _osText = "";
    private string _updated = "";

    public DashboardViewModel(IDashboardService dashboard, UiState state, IDialogService dialogs, IAppLogger log, RebootTracker reboot)
        : base(state, dialogs, log, reboot)
    {
        _dashboard = dashboard;
        RefreshCommand = new AsyncCommand(RefreshAsync);
    }

    public override string Title => "Dashboard";
    public ObservableCollection<DashboardCard> Cards { get; } = new();
    public ObservableCollection<InfoRow> Attention { get; } = new();
    public string OsText { get => _osText; private set => Set(ref _osText, value); }
    public string Updated { get => _updated; private set => Set(ref _updated, value); }
    public ICommand RefreshCommand { get; }

    public override Task ActivateAsync() => RefreshAsync();

    private async Task RefreshAsync()
    {
        await RunBusyAsync("Refreshing dashboard...", async () =>
        {
            var snap = await _dashboard.GetSnapshotAsync();
            Cards.Clear();
            foreach (var c in snap.Cards) Cards.Add(c);
            Attention.Clear();
            foreach (var a in snap.Attention) Attention.Add(a);
            OsText = snap.OsText;
            Updated = "Updated " + snap.Time.ToString("HH:mm:ss");
            State.StatusText = "Dashboard updated";
        });
    }
}
