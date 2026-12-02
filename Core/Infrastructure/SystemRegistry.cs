using Microsoft.Win32;

namespace SmbForge.Core.Infrastructure;

/// <summary>Thin wrapper over the 64-bit HKLM registry view.</summary>
public static class SystemRegistry
{
    private static RegistryKey Hklm => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);

    public static bool KeyExists(string subKey)
    {
        using var b = Hklm;
        using var k = b.OpenSubKey(subKey);
        return k != null;
    }

    public static bool ValueExists(string subKey, string name)
    {
        using var b = Hklm;
        using var k = b.OpenSubKey(subKey);
        return k?.GetValue(name) != null;
    }

    public static int? GetDword(string subKey, string name)
    {
        using var b = Hklm;
        using var k = b.OpenSubKey(subKey);
        object? v = k?.GetValue(name);
        if (v == null) return null;
        try { return Convert.ToInt32(v); } catch { return null; }
    }

    public static string? GetString(string subKey, string name)
    {
        using var b = Hklm;
        using var k = b.OpenSubKey(subKey);
        return k?.GetValue(name) as string;
    }

    public static string[]? GetMultiString(string subKey, string name)
    {
        using var b = Hklm;
        using var k = b.OpenSubKey(subKey);
        return k?.GetValue(name) as string[];
    }

    public static void SetDword(string subKey, string name, int value)
    {
        using var b = Hklm;
        using var k = b.CreateSubKey(subKey, true) ?? throw new InvalidOperationException("Cannot open registry key " + subKey);
        k.SetValue(name, value, RegistryValueKind.DWord);
    }

    public static void SetMultiString(string subKey, string name, string[] values)
    {
        using var b = Hklm;
        using var k = b.OpenSubKey(subKey, true) ?? throw new InvalidOperationException("Registry key not found: " + subKey);
        k.SetValue(name, values, RegistryValueKind.MultiString);
    }

    public static string[] GetSubKeyNames(string subKey)
    {
        using var b = Hklm;
        using var k = b.OpenSubKey(subKey);
        return k?.GetSubKeyNames() ?? Array.Empty<string>();
    }

    public static void DeleteValue(string subKey, string name)
    {
        using var b = Hklm;
        using var k = b.OpenSubKey(subKey, true);
        k?.DeleteValue(name, false);
    }
}
