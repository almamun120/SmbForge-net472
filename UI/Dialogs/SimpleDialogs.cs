using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace SmbForge.UI.Dialogs;

public sealed record PrincipalChoice(string Account, string Level);

internal static class DialogKit
{
    public static Brush Res(string key, Brush fallback) =>
        Application.Current?.TryFindResource(key) as Brush ?? fallback;

    public static Window Create(string title, Window? owner, double width)
    {
        return new Window
        {
            Title = title,
            Width = width,
            SizeToContent = SizeToContent.Height,
            Owner = owner,
            WindowStartupLocation = owner == null ? WindowStartupLocation.CenterScreen : WindowStartupLocation.CenterOwner,
            ResizeMode = ResizeMode.NoResize,
            ShowInTaskbar = false,
            Background = Res("WindowBackgroundBrush", Brushes.WhiteSmoke),
            FontFamily = new FontFamily("Segoe UI Variable Text, Segoe UI"),
            FontSize = 13
        };
    }

    public static TextBlock Text(string text, bool secondary = false) => new()
    {
        Text = text,
        TextWrapping = TextWrapping.Wrap,
        Margin = new Thickness(0, 0, 0, 10),
        Foreground = secondary ? Res("TextSecondaryBrush", Brushes.Gray) : Res("TextPrimaryBrush", Brushes.Black)
    };

    public static (StackPanel Row, Button Ok, Button Cancel) Buttons(string okText = "OK")
    {
        var ok = new Button { Content = okText, MinWidth = 90, IsDefault = true, Margin = new Thickness(0, 0, 8, 0) };
        if (Application.Current?.TryFindResource("AccentButton") is Style accent) ok.Style = accent;
        var cancel = new Button { Content = "Cancel", MinWidth = 90, IsCancel = true, Margin = new Thickness(0) };
        var row = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 12, 0, 0) };
        row.Children.Add(ok);
        row.Children.Add(cancel);
        return (row, ok, cancel);
    }
}

/// <summary>Requires the user to type an exact phrase before a high-risk action proceeds.</summary>
public static class TypedConfirmDialog
{
    public static bool Show(Window? owner, string title, string message, string requiredText)
    {
        var w = DialogKit.Create(title, owner, 520);
        var panel = new StackPanel { Margin = new Thickness(20) };
        panel.Children.Add(DialogKit.Text(message));
        panel.Children.Add(DialogKit.Text("Type  " + requiredText + "  to continue:", true));
        var box = new TextBox { Padding = new Thickness(6, 4, 6, 4) };
        panel.Children.Add(box);
        var (row, ok, cancel) = DialogKit.Buttons("Continue");
        ok.IsEnabled = false;
        box.TextChanged += (_, _) => ok.IsEnabled = box.Text == requiredText;
        ok.Click += (_, _) => w.DialogResult = true;
        cancel.Click += (_, _) => w.DialogResult = false;
        panel.Children.Add(row);
        w.Content = panel;
        w.Loaded += (_, _) => box.Focus();
        return w.ShowDialog() == true;
    }
}

/// <summary>Multi-select checklist (used for choosing drives).</summary>
public static class SelectionDialog
{
    public static IReadOnlyList<string>? Show(Window? owner, string title, string prompt, IReadOnlyList<(string Display, string Value)> items)
    {
        var w = DialogKit.Create(title, owner, 480);
        var panel = new StackPanel { Margin = new Thickness(20) };
        panel.Children.Add(DialogKit.Text(prompt));
        var boxes = new List<(CheckBox Box, string Value)>();
        var list = new StackPanel();
        foreach (var (display, value) in items)
        {
            var cb = new CheckBox { Content = display, Margin = new Thickness(0, 3, 0, 3) };
            boxes.Add((cb, value));
            list.Children.Add(cb);
        }
        panel.Children.Add(new ScrollViewer { Content = list, MaxHeight = 260, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        var (row, ok, cancel) = DialogKit.Buttons("Select");
        ok.Click += (_, _) => w.DialogResult = true;
        cancel.Click += (_, _) => w.DialogResult = false;
        panel.Children.Add(row);
        w.Content = panel;
        if (w.ShowDialog() != true) return null;
        return boxes.Where(b => b.Box.IsChecked == true).Select(b => b.Value).ToList();
    }
}

/// <summary>Pick an account (editable: local, domain or SID) and an access level.</summary>
public static class PrincipalDialog
{
    public static PrincipalChoice? Show(Window? owner, string title, string prompt, IReadOnlyList<string> principals,
        IReadOnlyList<string> levels, string? selectedPrincipal = null, string? selectedLevel = null, bool lockPrincipal = false)
    {
        var w = DialogKit.Create(title, owner, 480);
        var panel = new StackPanel { Margin = new Thickness(20) };
        panel.Children.Add(DialogKit.Text(prompt));

        panel.Children.Add(DialogKit.Text("Account (pick from the list or type DOMAIN\\name):", true));
        var acct = new ComboBox { IsEditable = true, ItemsSource = principals, Text = selectedPrincipal ?? "", Margin = new Thickness(0, 0, 0, 10), IsEnabled = !lockPrincipal };
        panel.Children.Add(acct);

        panel.Children.Add(DialogKit.Text("Access level:", true));
        var level = new ComboBox { ItemsSource = levels, SelectedItem = selectedLevel ?? levels.FirstOrDefault() };
        panel.Children.Add(level);

        var (row, ok, cancel) = DialogKit.Buttons();
        PrincipalChoice? result = null;
        ok.Click += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(acct.Text) || level.SelectedItem is not string lv)
            {
                MessageBox.Show(w, "Choose an account and an access level.", title, MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            result = new PrincipalChoice(acct.Text.Trim(), lv);
            w.DialogResult = true;
        };
        cancel.Click += (_, _) => w.DialogResult = false;
        panel.Children.Add(row);
        w.Content = panel;
        return w.ShowDialog() == true ? result : null;
    }
}

/// <summary>Single-line text prompt.</summary>
public static class TextPromptDialog
{
    public static string? Show(Window? owner, string title, string prompt, string defaultValue)
    {
        var w = DialogKit.Create(title, owner, 480);
        var panel = new StackPanel { Margin = new Thickness(20) };
        panel.Children.Add(DialogKit.Text(prompt));
        var box = new TextBox { Text = defaultValue, Padding = new Thickness(6, 4, 6, 4) };
        panel.Children.Add(box);
        var (row, ok, cancel) = DialogKit.Buttons();
        ok.Click += (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(box.Text)) return;
            w.DialogResult = true;
        };
        cancel.Click += (_, _) => w.DialogResult = false;
        panel.Children.Add(row);
        w.Content = panel;
        w.Loaded += (_, _) => { box.Focus(); box.SelectAll(); };
        return w.ShowDialog() == true ? box.Text.Trim() : null;
    }
}
