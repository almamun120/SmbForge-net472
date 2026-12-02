using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace SmbForge.UI.Dialogs;

/// <summary>Create/edit dialog for one SMB share. Built in code to keep the dialog self-contained.</summary>
public sealed class ShareEditorWindow : Window
{
    private static readonly string[] Levels = { "Read", "Change", "Full Control" };
    private static readonly string[] Caching = { "None", "Manual", "Documents", "Programs", "BranchCache" };

    private readonly IShareService _shares;
    private readonly IReadOnlyList<ShareInfo> _existing;
    private readonly bool _isNew;
    private readonly ShareDefinition _initial;
    private readonly IReadOnlyList<string> _principals;

    private readonly TextBox _name = new() { Padding = new Thickness(6, 4, 6, 4) };
    private readonly CheckBox _hidden = new() { Content = "Hidden share (name ends with $, not shown when browsing the network)", Margin = new Thickness(0, 6, 0, 10) };
    private readonly TextBox _description = new() { Padding = new Thickness(6, 4, 6, 4) };
    private readonly TextBox _limit = new() { Padding = new Thickness(6, 4, 6, 4), Width = 80, HorizontalAlignment = HorizontalAlignment.Left, Text = "0" };
    private readonly CheckBox _abe = new() { Content = "Access-based enumeration (users only see files they can access)", Margin = new Thickness(0, 10, 0, 4) };
    private readonly CheckBox _encrypt = new() { Content = "Require SMB encryption for this share", Margin = new Thickness(0, 0, 0, 4) };
    private readonly ComboBox _caching = new() { ItemsSource = Caching, Width = 160, HorizontalAlignment = HorizontalAlignment.Left };
    private readonly StackPanel _permRows = new();
    private readonly List<(ComboBox Account, ComboBox Level)> _perms = new();

    public ShareDefinition? Result { get; private set; }

    public ShareEditorWindow(Window? owner, ShareDefinition initial, bool isNew, IReadOnlyList<string> principals,
        IShareService shares, IReadOnlyList<ShareInfo> existing)
    {
        _initial = initial;
        _isNew = isNew;
        _principals = principals;
        _shares = shares;
        _existing = existing;

        Title = isNew ? "Create share" : "Edit share";
        Owner = owner;
        Width = 600;
        SizeToContent = SizeToContent.Height;
        MaxHeight = 800;
        WindowStartupLocation = owner == null ? WindowStartupLocation.CenterScreen : WindowStartupLocation.CenterOwner;
        ResizeMode = ResizeMode.NoResize;
        ShowInTaskbar = false;
        Background = DialogKit.Res("WindowBackgroundBrush", Brushes.WhiteSmoke);
        FontFamily = new FontFamily("Segoe UI Variable Text, Segoe UI");
        FontSize = 13;

        Content = new ScrollViewer { Content = BuildUi(), VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
    }

    private UIElement BuildUi()
    {
        var root = new StackPanel { Margin = new Thickness(20) };

        root.Children.Add(Label("Folder or drive"));
        root.Children.Add(new TextBox { Text = _initial.Path, IsReadOnly = true, Padding = new Thickness(6, 4, 6, 4), Background = Brushes.Transparent });

        var warnings = _shares.GetPathWarnings(_initial.Path);
        if (_isNew && warnings.Count > 0)
            root.Children.Add(new TextBlock
            {
                Text = string.Join("\n", warnings.Select(w => "⚠ " + w)),
                TextWrapping = TextWrapping.Wrap,
                Foreground = new SolidColorBrush(Color.FromRgb(0xB3, 0x5C, 0x00)),
                Margin = new Thickness(0, 6, 0, 0)
            });

        root.Children.Add(Label("Share name", 12));
        _name.Text = _initial.Name.TrimEnd('$');
        _name.IsReadOnly = !_isNew;
        root.Children.Add(_name);

        _hidden.IsChecked = _initial.Name.EndsWith("$") || _initial.Hidden;
        _hidden.IsEnabled = _isNew;
        root.Children.Add(_hidden);

        root.Children.Add(Label("Description"));
        _description.Text = _initial.Description;
        root.Children.Add(_description);

        root.Children.Add(Label("Maximum simultaneous users (0 = unlimited)", 10));
        _limit.Text = _initial.ConcurrentUserLimit.ToString();
        root.Children.Add(_limit);

        _abe.IsChecked = _initial.AccessBasedEnumeration;
        _encrypt.IsChecked = _initial.EncryptData;
        root.Children.Add(_abe);
        root.Children.Add(_encrypt);

        root.Children.Add(Label("Offline files / caching", 8));
        _caching.SelectedItem = Caching.Contains(_initial.CachingMode) ? _initial.CachingMode : "Manual";
        root.Children.Add(_caching);

        if (_isNew)
        {
            root.Children.Add(Label("Share permissions", 16));
            root.Children.Add(new TextBlock
            {
                Text = "These control network access to the share. NTFS permissions are managed separately and the more restrictive of the two applies.",
                TextWrapping = TextWrapping.Wrap,
                Foreground = DialogKit.Res("TextSecondaryBrush", Brushes.Gray),
                Margin = new Thickness(0, 0, 0, 6)
            });
            root.Children.Add(_permRows);
            foreach (var p in _initial.Permissions.Where(p => p.Type == "Allow"))
                AddPermissionRow(p.AccountName, p.Right switch { ShareAccessRight.Full => "Full Control", ShareAccessRight.Change => "Change", _ => "Read" });
            if (_perms.Count == 0) AddPermissionRow(PermissionService.SidToName("S-1-5-11"), "Read");

            var add = new Button { Content = "Add account…", HorizontalAlignment = HorizontalAlignment.Left, Margin = new Thickness(0, 6, 0, 0) };
            add.Click += (_, _) => AddPermissionRow("", "Read");
            root.Children.Add(add);
        }
        else
        {
            root.Children.Add(new TextBlock
            {
                Text = "Share permissions are edited on the Permissions page. The share name and folder cannot be changed; remove and re-create the share to change them.",
                TextWrapping = TextWrapping.Wrap,
                Foreground = DialogKit.Res("TextSecondaryBrush", Brushes.Gray),
                Margin = new Thickness(0, 14, 0, 0)
            });
        }

        var (row, ok, cancel) = DialogKit.Buttons(_isNew ? "Create share" : "Save");
        ok.Click += OnOk;
        cancel.Click += (_, _) => DialogResult = false;
        root.Children.Add(row);
        return root;
    }

    private static TextBlock Label(string text, double top = 12) => new()
    {
        Text = text,
        Margin = new Thickness(0, top, 0, 4),
        FontWeight = FontWeights.SemiBold
    };

    private void AddPermissionRow(string account, string level)
    {
        var grid = new Grid { Margin = new Thickness(0, 0, 0, 6) };
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        grid.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

        var acct = new ComboBox { IsEditable = true, ItemsSource = _principals, Text = account, Margin = new Thickness(0, 0, 8, 0) };
        var lvl = new ComboBox { ItemsSource = Levels, SelectedItem = level, Width = 130, Margin = new Thickness(0, 0, 8, 0) };
        var remove = new Button { Content = "Remove", Margin = new Thickness(0), Padding = new Thickness(10, 4, 10, 4) };
        Grid.SetColumn(lvl, 1);
        Grid.SetColumn(remove, 2);
        grid.Children.Add(acct);
        grid.Children.Add(lvl);
        grid.Children.Add(remove);

        var entry = (acct, lvl);
        _perms.Add(entry);
        _permRows.Children.Add(grid);
        remove.Click += (_, _) =>
        {
            _perms.Remove(entry);
            _permRows.Children.Remove(grid);
        };
    }

    private void OnOk(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(_limit.Text.Trim(), out int limit) || limit < 0)
        {
            MessageBox.Show(this, "The user limit must be a whole number, 0 or greater.", Title, MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        var def = new ShareDefinition
        {
            Name = _name.Text.Trim(),
            Path = _initial.Path,
            Description = _description.Text.Trim(),
            Hidden = _hidden.IsChecked == true,
            ConcurrentUserLimit = limit,
            AccessBasedEnumeration = _abe.IsChecked == true,
            EncryptData = _encrypt.IsChecked == true,
            CachingMode = _caching.SelectedItem as string ?? "Manual"
        };

        if (_isNew)
        {
            foreach (var (acct, lvl) in _perms)
            {
                string account = acct.Text.Trim();
                if (account.Length == 0) continue;
                if (PermissionService.TryResolveSid(account) == null)
                {
                    MessageBox.Show(this, $"The account '{account}' could not be found on this computer.", Title, MessageBoxButton.OK, MessageBoxImage.Warning);
                    return;
                }
                def.Permissions.Add(new ShareAccessEntry
                {
                    AccountName = account,
                    Type = "Allow",
                    Right = (lvl.SelectedItem as string) switch { "Full Control" => ShareAccessRight.Full, "Change" => ShareAccessRight.Change, _ => ShareAccessRight.Read }
                });
            }
        }

        string? error = _shares.ValidateDefinition(def, _isNew, _existing);
        if (error != null)
        {
            MessageBox.Show(this, error, Title, MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        // Warn about broad write access.
        string everyone = PermissionService.SidToName("S-1-1-0");
        var broad = def.Permissions.Where(p => p.Right != ShareAccessRight.Read &&
            (p.AccountName.Equals(everyone, StringComparison.OrdinalIgnoreCase) || p.AccountName.Equals("Everyone", StringComparison.OrdinalIgnoreCase))).ToList();
        if (broad.Count > 0 &&
            MessageBox.Show(this, "Everyone (including anonymous/guest sessions where allowed) would get Change or Full Control on this share.\n\nContinue?",
                Title, MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No) != MessageBoxResult.Yes)
            return;

        Result = def;
        DialogResult = true;
    }
}
