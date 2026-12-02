namespace SmbForge.Core.Infrastructure;

/// <summary>
/// Outcome of a system-changing operation. A result is only "Success" when the change was
/// applied AND verified by reading the state back.
/// </summary>
public sealed class OperationResult
{
    public bool Success { get; private init; }
    public string Message { get; private init; } = "";
    public string? Details { get; private init; }
    public bool RequiresReboot { get; private init; }

    public static OperationResult Ok(string message, string? details = null, bool requiresReboot = false) =>
        new() { Success = true, Message = message, Details = details, RequiresReboot = requiresReboot };

    public static OperationResult Fail(string message, string? details = null) =>
        new() { Success = false, Message = message, Details = details };

    public override string ToString() =>
        (Success ? "OK: " : "FAILED: ") + Message + (string.IsNullOrWhiteSpace(Details) ? "" : " | " + Details);
}
