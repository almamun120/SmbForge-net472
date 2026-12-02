using System.Collections.ObjectModel;
using System.Windows.Input;
using SmbForge.UI.Mvvm;
using SmbForge.UI.Services;

namespace SmbForge.UI.ViewModels;

public sealed class PrintersViewModel : ViewModelBase
{
    private readonly IPrinterService _printers;
    private PrinterInfo? _selected;
    private string _spoolerText = "";
    private Severity _spoolerLevel = Severity.Info;

    public PrintersViewModel(IPrinterService printers, UiState state, IDialogService dialogs, IAppLogger log, RebootTracker reboot)
        : base(state, dialogs, log, reboot)
    {
        _printers = printers;
        RefreshCommand = new AsyncCommand(RefreshAsync);
        ShareCommand = new AsyncCommand(ShareAsync, () => SelectedPrinter is { Shared: false });
        UnshareCommand = new AsyncCommand(UnshareAsync, () => SelectedPrinter is { Shared: true });
        ClearQueueCommand = new AsyncCommand(ClearQueueAsync);
        StartSpoolerCommand = new AsyncCommand(StartSpoolerAsync);
        CopyUncCommand = new RelayCommand(CopyUnc, () => SelectedPrinter is { Shared: true });
    }

    public override string Title => "Printers";
    public ObservableCollection<PrinterInfo> Printers { get; } = new();
    public ObservableCollection<InfoRow> Hardening { get; } = new();
    public PrinterInfo? SelectedPrinter { get => _selected; set => Set(ref _selected, value); }
    public string SpoolerText { get => _spoolerText; private set => Set(ref _spoolerText, value); }
    public Severity SpoolerLevel { get => _spoolerLevel; private set => Set(ref _spoolerLevel, value); }

    public ICommand RefreshCommand { get; }
    public ICommand ShareCommand { get; }
    public ICommand UnshareCommand { get; }
    public ICommand ClearQueueCommand { get; }
    public ICommand StartSpoolerCommand { get; }
    public ICommand CopyUncCommand { get; }

    public override Task ActivateAsync() => RefreshAsync();

    private async Task RefreshAsync()
    {
        string? keep = SelectedPrinter?.Name;
        await RunBusyAsync("Reading printers...", async () =>
        {
            var sp = _printers.GetSpooler();
            SpoolerText = !sp.Exists ? "Print Spooler service not found"
                : $"Print Spooler: {sp.Status} ({sp.StartText})";
            SpoolerLevel = sp.IsRunning ? Severity.Ok : Severity.Error;

            Hardening.Clear();
            foreach (var r in _printers.GetHardeningRows()) Hardening.Add(r);

            Printers.Clear();
            if (!sp.IsRunning)
            {
                State.StatusText = "The Print Spooler is not running. Start it to manage printers.";
                return;
            }
            foreach (var p in await _printers.GetPrintersAsync()) Printers.Add(p);
            State.StatusText = $"{Printers.Count} printer(s), {Printers.Count(p => p.Shared)} shared";
        });
        SelectedPrinter = Printers.FirstOrDefault(p => p.Name == keep);
    }

    private async Task ShareAsync()
    {
        var p = SelectedPrinter;
        if (p == null) return;
        string? name = Dialogs.PromptText("Share printer", $"Network share name for '{p.Name}':", _printers.SuggestShareName(p.Name));
        if (name == null) return;
        string? error = _printers.ValidateShareName(name);
        if (error != null) { Dialogs.ShowError("Share printer", error); return; }

        if (!Dialogs.Confirm("Share this printer?",
                $"Share '{p.Name}' as '{name}'?\n\nOther computers on the network will be able to print to it. Windows allows the Everyone group to print by default; " +
                "restrict this under Printer Properties > Security if needed. Sharing needs 'File and printer sharing' to be on for your network profile.", false)) return;

        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync("Sharing printer...", async () => res = await _printers.SetSharedAsync(p.Name, true, name));
        if (ran) Report(res, "Share printer " + p.Name);
        await RefreshAsync();
    }

    private async Task UnshareAsync()
    {
        var p = SelectedPrinter;
        if (p == null) return;
        if (!Dialogs.Confirm("Stop sharing printer?", $"Stop sharing '{p.Name}'? Computers that use it over the network will lose access.")) return;
        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync("Stopping printer sharing...", async () => res = await _printers.SetSharedAsync(p.Name, false, null));
        if (ran) Report(res, "Unshare printer " + p.Name);
        await RefreshAsync();
    }

    private async Task ClearQueueAsync()
    {
        if (!Dialogs.Confirm("Clear the print queue?",
                "This stops the Print Spooler, DELETES all pending print jobs of ALL printers, and starts the spooler again.\n\nUse this when a job is stuck. Continue?")) return;
        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync("Clearing the print queue...", async () => res = await _printers.ClearQueueAsync());
        if (ran) Report(res, "Clear print queue");
        await RefreshAsync();
    }

    private async Task StartSpoolerAsync()
    {
        if (!Dialogs.Confirm("Start Print Spooler?", "Set the Print Spooler to Automatic and start it?", false)) return;
        OperationResult res = OperationResult.Fail("Not run");
        bool ran = await RunBusyAsync("Starting the Print Spooler...", async () => res = await _printers.EnsureSpoolerAsync());
        if (ran) Report(res, "Start Print Spooler");
        await RefreshAsync();
    }

    private void CopyUnc()
    {
        if (SelectedPrinter == null || SelectedPrinter.UncPath.Length == 0) return;
        Dialogs.CopyToClipboard(SelectedPrinter.UncPath);
        State.StatusText = "Copied " + SelectedPrinter.UncPath;
    }
}
