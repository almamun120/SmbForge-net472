using SmbForge.UI.Mvvm;
using SmbForge.UI.Services;

namespace SmbForge.UI.ViewModels;

public abstract class ViewModelBase : ObservableObject
{
    protected UiState State { get; }
    protected IDialogService Dialogs { get; }
    protected IAppLogger Log { get; }
    protected RebootTracker Reboot { get; }

    protected ViewModelBase(UiState state, IDialogService dialogs, IAppLogger log, RebootTracker reboot)
    {
        State = state;
        Dialogs = dialogs;
        Log = log;
        Reboot = reboot;
    }

    public abstract string Title { get; }

    /// <summary>Called each time the page is shown.</summary>
    public virtual Task ActivateAsync() => Task.CompletedTask;

    /// <summary>Runs work with the busy indicator. Unhandled exceptions are logged and shown; returns false in that case.</summary>
    protected async Task<bool> RunBusyAsync(string status, Func<Task> work)
    {
        State.Begin(status);
        try
        {
            await work();
            return true;
        }
        catch (OperationCanceledException)
        {
            return false;
        }
        catch (Exception ex)
        {
            Log.Error(GetType().Name, status + " failed", ex);
            Dialogs.ShowError("Operation failed", status + "\n\n" + ex.Message);
            return false;
        }
        finally
        {
            State.End();
        }
    }

    /// <summary>
    /// Logs and displays an operation result. A success message is only shown when the service verified the change.
    /// </summary>
    protected bool Report(OperationResult r, string action)
    {
        if (r.Success)
        {
            Log.Info(GetType().Name, action + ": " + r.Message);
            State.StatusText = r.Message;
            if (r.RequiresReboot)
            {
                Reboot.Mark(action);
                Dialogs.ShowInfo("Restart required", r.Message + "\n\nThe change takes full effect after Windows restarts.");
            }
            return true;
        }

        Log.Error(GetType().Name, action + " failed: " + r);
        State.StatusText = "Failed: " + r.Message;
        Dialogs.ShowError(action + " failed", r.Message + (string.IsNullOrWhiteSpace(r.Details) ? "" : "\n\n" + r.Details));
        return false;
    }
}
