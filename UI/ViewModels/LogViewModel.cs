using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Input;
using SmbForge.UI.Mvvm;
using SmbForge.UI.Services;

namespace SmbForge.UI.ViewModels;

public sealed class LogViewModel : ViewModelBase
{
    private const int MaxEntries = 3000;
    private bool _showDebug;

    public LogViewModel(UiState state, IDialogService dialogs, IAppLogger log, RebootTracker reboot)
        : base(state, dialogs, log, reboot)
    {
        log.EntryLogged += OnEntry;
        ClearCommand = new RelayCommand(() => { Entries.Clear(); All.Clear(); });
        OpenFolderCommand = new RelayCommand(() => Dialogs.OpenFolder(Log.LogDirectory));
        CopyCommand = new RelayCommand(() => Dialogs.CopyToClipboard(string.Join(Environment.NewLine, Entries.Select(e => e.ToString()))));
    }

    public override string Title => "Activity Log";
    public ObservableCollection<LogEntry> Entries { get; } = new();
    private List<LogEntry> All { get; } = new();
    public string LogPath => Log.LogFilePath;

    public bool ShowDebug
    {
        get => _showDebug;
        set
        {
            if (!Set(ref _showDebug, value)) return;
            Entries.Clear();
            foreach (var e in All.Where(Visible)) Entries.Add(e);
        }
    }

    public ICommand ClearCommand { get; }
    public ICommand OpenFolderCommand { get; }
    public ICommand CopyCommand { get; }

    private bool Visible(LogEntry e) => ShowDebug || e.Level != LogLevel.Debug;

    private void OnEntry(object? sender, LogEntry e)
    {
        var dispatcher = Application.Current?.Dispatcher;
        if (dispatcher == null) return;
        dispatcher.BeginInvoke(new Action(() =>
        {
            All.Add(e);
            if (All.Count > MaxEntries) All.RemoveAt(0);
            if (!Visible(e)) return;
            Entries.Add(e);
            if (Entries.Count > MaxEntries) Entries.RemoveAt(0);
        }));
    }
}
