using System.Globalization;
using System.Windows.Data;
using System.Windows.Media;

namespace SmbForge.UI.Converters;

/// <summary>Maps a <see cref="Severity"/> (or its name) to a status brush.</summary>
public sealed class SeverityBrushConverter : IValueConverter
{
    private static readonly Brush OkBrush = Freeze(0x10, 0x7C, 0x10);
    private static readonly Brush InfoBrush = Freeze(0x0F, 0x6C, 0xBD);
    private static readonly Brush WarnBrush = Freeze(0xB3, 0x5C, 0x00);
    private static readonly Brush ErrorBrush = Freeze(0xC4, 0x2B, 0x1C);

    private static Brush Freeze(byte r, byte g, byte b)
    {
        var br = new SolidColorBrush(Color.FromRgb(r, g, b));
        br.Freeze();
        return br;
    }

    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        Severity s = value switch
        {
            Severity sev => sev,
            string str when Enum.TryParse<Severity>(str, true, out var parsed) => parsed,
            _ => Severity.Info
        };
        return s switch
        {
            Severity.Ok => OkBrush,
            Severity.Warning => WarnBrush,
            Severity.Error => ErrorBrush,
            _ => InfoBrush
        };
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}

/// <summary>Shows an element only when the bound count/collection/string is non-empty.</summary>
public sealed class NotEmptyToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        bool has = value switch
        {
            null => false,
            int i => i > 0,
            string s => s.Length > 0,
            System.Collections.ICollection c => c.Count > 0,
            _ => true
        };
        return has ? System.Windows.Visibility.Visible : System.Windows.Visibility.Collapsed;
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture) =>
        throw new NotSupportedException();
}
