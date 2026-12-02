using System.Text;

namespace SmbForge.Core.Infrastructure;

/// <summary>Helpers for building safe PowerShell scripts.</summary>
public static class PsHelpers
{
    /// <summary>
    /// Quotes a value as a PowerShell single-quoted literal. PowerShell also treats the typographic
    /// quotes U+2018..U+201B as single quotes, so those are doubled as well to prevent injection.
    /// </summary>
    public static string Q(string? value)
    {
        var sb = new StringBuilder("'");
        foreach (char c in value ?? "")
        {
            sb.Append(c);
            if (c == '\'' || c == '\u2018' || c == '\u2019' || c == '\u201A' || c == '\u201B')
                sb.Append(c);
        }
        return sb.Append('\'').ToString();
    }

    public static string Bool(bool v) => v ? "$true" : "$false";

    public static string QList(IEnumerable<string> items) => string.Join(",", items.Select(Q));
}

/// <summary>Convenience readers for JsonElement objects produced by ConvertTo-Json.</summary>
public static class JsonExt
{
    public static bool TryGet(this JsonElement e, string name, out JsonElement value)
    {
        value = default;
        if (e.ValueKind != JsonValueKind.Object) return false;
        foreach (var p in e.EnumerateObject())
        {
            if (p.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            {
                value = p.Value;
                return true;
            }
        }
        return false;
    }

    public static string Str(this JsonElement e, string name, string def = "")
    {
        if (!e.TryGet(name, out var v)) return def;
        return v.ValueKind switch
        {
            JsonValueKind.Null => def,
            JsonValueKind.Undefined => def,
            JsonValueKind.String => v.GetString() ?? def,
            _ => v.ToString()
        };
    }

    public static bool? BoolN(this JsonElement e, string name)
    {
        if (!e.TryGet(name, out var v)) return null;
        switch (v.ValueKind)
        {
            case JsonValueKind.True: return true;
            case JsonValueKind.False: return false;
            case JsonValueKind.Number: return v.TryGetInt64(out var n) ? n != 0 : null;
            case JsonValueKind.String: return bool.TryParse(v.GetString(), out var b) ? b : null;
            default: return null;
        }
    }

    public static bool Bool(this JsonElement e, string name, bool def = false) => e.BoolN(name) ?? def;

    public static long Long(this JsonElement e, string name, long def = 0)
    {
        if (!e.TryGet(name, out var v)) return def;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n)) return n;
        if (v.ValueKind == JsonValueKind.String && long.TryParse(v.GetString(), out var s)) return s;
        return def;
    }

    public static int Int(this JsonElement e, string name, int def = 0) => (int)e.Long(name, def);

    /// <summary>Returns array items (a lone object is treated as a one-item array).</summary>
    public static IEnumerable<JsonElement> Arr(this JsonElement e, string name)
    {
        if (!e.TryGet(name, out var v)) return Enumerable.Empty<JsonElement>();
        if (v.ValueKind == JsonValueKind.Array) return v.EnumerateArray().ToList();
        if (v.ValueKind == JsonValueKind.Object) return new[] { v };
        return Enumerable.Empty<JsonElement>();
    }
}
