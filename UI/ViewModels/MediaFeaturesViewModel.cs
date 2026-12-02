using System.Collections.ObjectModel;
using System.Windows.Input;
using SmbForge.UI.Mvvm;
using SmbForge.UI.Services;

namespace SmbForge.UI.ViewModels;

public sealed class MediaFeaturesViewModel : ViewModelBase
{
    private readonly IMediaFeatureService _media;
    private string _selectedProfile = "Private";
    private bool _loading;

    public MediaFeaturesViewModel(IMediaFeatureService media, UiState state, IDialogService dialogs, IAppLogger log, RebootTracker reboot)
        : base(state, dialogs, log, reboot)
    {
        _media = media;
        RefreshCommand = new AsyncCommand(RefreshAsync);
        ToggleCommand = new AsyncCommand(ToggleAsync);
    }

    public override string Title => "UPnP & DLNA";
    public IReadOnlyList<string> Profiles { get; } = new[] { "Private", "Domain", "Public" };
    public ObservableCollection<FeatureItem> Items { get; } = new();

    public string SelectedProfile
    {
        get => _selectedProfile;
        set { if (Set(ref _selectedProfile, value) && !_loading) _ = RefreshAsync(); }
    }

    public ICommand RefreshCommand { get; }
    public ICommand ToggleCommand { get; }

    public override Task ActivateAsync() => RefreshAsync();

    private async Task RefreshAsync()
    {
        _loading = true;
        try
        {
            await RunBusyAsync("Reading UPnP / DLNA features (this can take a few seconds)...", async () =>
            {
                var items = await _media.GetItemsAsync(SelectedProfile);
                Items.Clear();
                foreach (var i in items) Items.Add(i);
                State.StatusText = "UPnP / DLNA features loaded";
            });
        }
        finally { _loading = false; }
    }

    private async Task ToggleAsync(object? parameter)
    {
        if (parameter is not FeatureItem item) return;
        if (!item.Supported)
        {
            Dialogs.ShowInfo("Not available", item.UnsupportedReason ?? "This feature is not available on this system.");
            return;
        }

        bool enable = !item.IsEnabled;
        string profile = SelectedProfile;
        string verb = enable ? "Turn on" : "Turn off";

        if (enable && item.Id == MediaFeatureIds.WmpFirewall && profile == "Public")
        {
            if (!Dialogs.ConfirmTyped("Open media streaming on Public networks?",
                    "This lets devices on an UNTRUSTED network discover and stream from this PC. Use the Private profile for a trusted home network.", "ALLOW PUBLIC")) return;
        }
        else if (enable && (item.Id == MediaFeatureIds.UpnpHost || item.Id == MediaFeatureIds.WmpNetwork || item.Id == MediaFeatureIds.WmpFirewall))
        {
            if (!Dialogs.Confirm(verb + "?",
                    $"{verb} '{item.Name}'?\n\nUPnP and DLNA are unauthenticated discovery/streaming protocols. Enable them only on a trusted network, and turn them off when you do not need them.")) return;
        }
        else if (!Dialogs.Confirm(verb + "?", $"{verb} '{item.Name}'?" + (item.RequiresReboot ? "\n\nA restart may be required." : ""), false)) return;

        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync($"{verb}: {item.Name}...", async () => res = await _media.SetItemAsync(item.Id, enable, profile));
        if (ran) Report(res, verb + " " + item.Name);
        await RefreshAsync();
    }
}
