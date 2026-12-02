using SmbForge.UI.Mvvm;

namespace SmbForge.UI.Services;

/// <summary>Shared busy indicator and status-bar text.</summary>
public sealed class UiState : ObservableObject
{
    private int _busyCount;
    private string _statusText = "Ready";

    public bool IsBusy => _busyCount > 0;

    public string StatusText
    {
        get => _statusText;
        set => Set(ref _statusText, value);
    }

    public void Begin(string status)
    {
        _busyCount++;
        StatusText = status;
        Raise(nameof(IsBusy));
    }

    public void End()
    {
        if (_busyCount > 0) _busyCount--;
        Raise(nameof(IsBusy));
        if (_busyCount == 0) System.Windows.Input.CommandManager.InvalidateRequerySuggested();
    }
}
