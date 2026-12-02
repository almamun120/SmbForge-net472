using System.Collections.ObjectModel;
using System.Windows.Input;
using SmbForge.UI.Mvvm;
using SmbForge.UI.Services;

namespace SmbForge.UI.ViewModels;

public sealed class SmbViewModel : ViewModelBase
{
    private readonly ISmbConfigService _smb;
    private string _osText = "";
    private string _notice = "";

    public SmbViewModel(ISmbConfigService smb, UiState state, IDialogService dialogs, IAppLogger log, RebootTracker reboot)
        : base(state, dialogs, log, reboot)
    {
        _smb = smb;
        RefreshCommand = new AsyncCommand(RefreshAsync);
        ToggleCommand = new AsyncCommand(ToggleAsync);
    }

    public override string Title => "SMB Management";
    public ObservableCollection<SmbComponent> Components { get; } = new();
    public ObservableCollection<InfoRow> ConfigRows { get; } = new();
    public string OsText { get => _osText; private set => Set(ref _osText, value); }
    public string Notice { get => _notice; private set => Set(ref _notice, value); }
    public ICommand RefreshCommand { get; }
    public ICommand ToggleCommand { get; }

    public override Task ActivateAsync() => RefreshAsync();

    private async Task RefreshAsync()
    {
        await RunBusyAsync("Reading SMB configuration (this can take a few seconds)...", async () =>
        {
            var snap = await _smb.GetSnapshotAsync();
            Components.Clear();
            foreach (var c in snap.Components) Components.Add(c);
            ConfigRows.Clear();
            foreach (var r in snap.Config.ToRows()) ConfigRows.Add(r);
            OsText = snap.Os.Description + (snap.Os.IsHome ? " - Home edition" : "");
            Notice = snap.Os.SupportNote;
            State.StatusText = "SMB configuration loaded";
        });
    }

    private async Task ToggleAsync(object? parameter)
    {
        if (parameter is not SmbComponent c) return;
        if (!c.Supported)
        {
            Dialogs.ShowInfo("Not available", c.UnsupportedReason ?? "This component is not available on this system.");
            return;
        }

        bool enable = !c.IsEnabled;
        bool ackSmb1 = false;

        if (enable && c.IsSmb1)
        {
            if (!Dialogs.ConfirmTyped("Enable SMB 1.0?",
                    $"You are about to enable '{c.Name}'.\n\n" +
                    "SMB 1.0 is obsolete and was the entry point of attacks such as WannaCry/EternalBlue. It sends data without modern protections. " +
                    "Only enable it for an old device that cannot use SMB 2/3, on a trusted network, and disable it again afterwards.",
                    "ENABLE SMB1")) return;
            ackSmb1 = true;
        }
        else if (!enable && (c.Id == SmbComponentIds.Smb2ServerProtocol || c.Id == SmbComponentIds.Smb2ClientDriver))
        {
            if (!Dialogs.Confirm("Disable SMB 2/3?",
                    $"Disabling '{c.Name}' stops {(c.Id == SmbComponentIds.Smb2ServerProtocol ? "other computers from reaching this PC's shares" : "this PC from connecting to shares")} " +
                    "over SMB 2 and SMB 3. With SMB 1.0 also off, file sharing will not work at all.\n\nDisable it anyway?")) return;
        }
        else
        {
            if (!Dialogs.Confirm($"{(enable ? "Enable" : "Disable")} component?",
                    $"{(enable ? "Enable" : "Disable")} '{c.Name}'?" + (c.RequiresReboot ? "\n\nA restart will be required." : ""), false)) return;
        }

        OperationResult result = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync($"{(enable ? "Enabling" : "Disabling")} {c.Name}...", async () =>
        {
            result = await _smb.SetComponentAsync(c.Id, enable, ackSmb1);
        });
        if (ran) Report(result, (enable ? "Enable " : "Disable ") + c.Name);
        await RefreshAsync();
    }
}
