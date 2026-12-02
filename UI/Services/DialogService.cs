using System.Windows;
using Microsoft.Win32;
using SmbForge.UI.Dialogs;

namespace SmbForge.UI.Services;

public interface IDialogService
{
    bool Confirm(string title, string message, bool warning = true);
    bool ConfirmTyped(string title, string message, string requiredText);
    string? PromptText(string title, string prompt, string defaultValue = "");
    void ShowInfo(string title, string message);
    void ShowError(string title, string message);
    string? PromptSaveFile(string title, string filter, string defaultName, string? initialDirectory = null);
    string? PromptOpenFile(string title, string filter, string? initialDirectory = null);
    IReadOnlyList<string> PickFolders(string title, bool multiple);
    IReadOnlyList<string> PickDrives();
    ShareDefinition? EditShare(ShareDefinition initial, bool isNew, IReadOnlyList<string> principals, IReadOnlyList<ShareInfo> existing);
    PrincipalChoice? PromptPrincipal(string title, string prompt, IReadOnlyList<string> principals, IReadOnlyList<string> levels,
        string? selectedPrincipal = null, string? selectedLevel = null, bool lockPrincipal = false);
    void CopyToClipboard(string text);
    void OpenFolder(string path);
}

public sealed class DialogService : IDialogService
{
    private readonly IShareService _shares;

    public DialogService(IShareService shares) => _shares = shares;

    private static Window? Owner => Application.Current?.Windows.OfType<Window>().FirstOrDefault(w => w.IsActive) ?? Application.Current?.MainWindow;

    public bool Confirm(string title, string message, bool warning = true) =>
        MessageBox.Show(Owner!, message, title, MessageBoxButton.YesNo,
            warning ? MessageBoxImage.Warning : MessageBoxImage.Question, MessageBoxResult.No) == MessageBoxResult.Yes;

    public bool ConfirmTyped(string title, string message, string requiredText) =>
        TypedConfirmDialog.Show(Owner, title, message, requiredText);

    public string? PromptText(string title, string prompt, string defaultValue = "") =>
        TextPromptDialog.Show(Owner, title, prompt, defaultValue);

    public void ShowInfo(string title, string message) =>
        MessageBox.Show(Owner!, message, title, MessageBoxButton.OK, MessageBoxImage.Information);

    public void ShowError(string title, string message) =>
        MessageBox.Show(Owner!, message, title, MessageBoxButton.OK, MessageBoxImage.Error);

    public string? PromptSaveFile(string title, string filter, string defaultName, string? initialDirectory = null)
    {
        var dlg = new SaveFileDialog { Title = title, Filter = filter, FileName = defaultName, OverwritePrompt = true };
        if (initialDirectory != null && Directory.Exists(initialDirectory)) dlg.InitialDirectory = initialDirectory;
        return dlg.ShowDialog(Owner) == true ? dlg.FileName : null;
    }

    public string? PromptOpenFile(string title, string filter, string? initialDirectory = null)
    {
        var dlg = new OpenFileDialog { Title = title, Filter = filter, CheckFileExists = true };
        if (initialDirectory != null && Directory.Exists(initialDirectory)) dlg.InitialDirectory = initialDirectory;
        return dlg.ShowDialog(Owner) == true ? dlg.FileName : null;
    }

    public IReadOnlyList<string> PickFolders(string title, bool multiple)
    {
        try
        {
            return FolderPicker.Pick(Owner, title, multiple);
        }
        catch (Exception ex)
        {
            ShowError("Select folder", "The folder dialog could not be opened: " + ex.Message);
            return new List<string>();
        }
    }

    public IReadOnlyList<string> PickDrives()
    {
        var items = new List<(string, string)>();
        foreach (var d in DriveInfo.GetDrives())
        {
            try
            {
                if (!d.IsReady || d.DriveType is not (DriveType.Fixed or DriveType.Removable)) continue;
                string label = string.IsNullOrWhiteSpace(d.VolumeLabel) ? "Local Disk" : d.VolumeLabel;
                items.Add(($"{d.Name}  {label}  ({d.TotalSize / (1024L * 1024 * 1024)} GB, {d.DriveFormat}, {d.DriveType})", d.RootDirectory.FullName));
            }
            catch { /* skip drives that cannot be inspected */ }
        }
        if (items.Count == 0)
        {
            ShowInfo("Share drives", "No local drives are available to share.");
            return new List<string>();
        }
        return SelectionDialog.Show(Owner, "Share drives", "Select the drives to share. Sharing a whole drive exposes everything on it to anyone you grant access.", items)
               ?? new List<string>();
    }

    public ShareDefinition? EditShare(ShareDefinition initial, bool isNew, IReadOnlyList<string> principals, IReadOnlyList<ShareInfo> existing)
    {
        var w = new ShareEditorWindow(Owner, initial, isNew, principals, _shares, existing);
        return w.ShowDialog() == true ? w.Result : null;
    }

    public PrincipalChoice? PromptPrincipal(string title, string prompt, IReadOnlyList<string> principals, IReadOnlyList<string> levels,
        string? selectedPrincipal = null, string? selectedLevel = null, bool lockPrincipal = false) =>
        PrincipalDialog.Show(Owner, title, prompt, principals, levels, selectedPrincipal, selectedLevel, lockPrincipal);

    public void CopyToClipboard(string text)
    {
        try { Clipboard.SetText(text); }
        catch (Exception ex) { ShowError("Clipboard", "The clipboard is busy: " + ex.Message); }
    }

    public void OpenFolder(string path)
    {
        try { System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe", "\"" + path + "\"") { UseShellExecute = true }); }
        catch (Exception ex) { ShowError("Open folder", ex.Message); }
    }
}
