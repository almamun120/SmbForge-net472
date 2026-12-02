// Polyfills for APIs that exist in .NET (Core) 5+ but not in .NET Framework 4.7.2.
using System.Diagnostics;

namespace System.Runtime.CompilerServices
{
    /// <summary>Lets C# 9+ 'init' accessors and records compile on .NET Framework.</summary>
    internal static class IsExternalInit { }
}

namespace SmbForge.Core.Infrastructure
{
    internal static class Compat
    {
        /// <summary>string.Contains(string, StringComparison) for .NET Framework.</summary>
        public static bool Contains(this string source, string value, StringComparison comparison) =>
            source.IndexOf(value, comparison) >= 0;

        /// <summary>Process.WaitForExitAsync for .NET Framework.</summary>
        public static Task WaitForExitAsync(this Process process, CancellationToken cancellationToken = default)
        {
            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            try
            {
                process.EnableRaisingEvents = true;
            }
            catch (InvalidOperationException)
            {
                // Process already exited.
                tcs.TrySetResult(true);
                return tcs.Task;
            }

            process.Exited += (_, _) => tcs.TrySetResult(true);
            if (process.HasExited) tcs.TrySetResult(true);
            if (cancellationToken.CanBeCanceled)
                cancellationToken.Register(() => tcs.TrySetCanceled(cancellationToken));
            return tcs.Task;
        }

        /// <summary>Process.Kill(entireProcessTree: true) for .NET Framework (uses taskkill /T).</summary>
        public static void KillTree(this Process process)
        {
            try
            {
                using var killer = Process.Start(new ProcessStartInfo("taskkill.exe", "/PID " + process.Id + " /T /F")
                {
                    CreateNoWindow = true,
                    UseShellExecute = false
                });
                killer?.WaitForExit(5000);
            }
            catch
            {
                // fall through to a plain kill
            }
            try { if (!process.HasExited) process.Kill(); } catch { /* already exited */ }
        }
    }
}
