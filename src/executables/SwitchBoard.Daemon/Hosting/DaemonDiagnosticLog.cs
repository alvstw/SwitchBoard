using System.Runtime.InteropServices;
using System.Text;

namespace SwitchBoard.Daemon.Hosting;

/// <summary>
/// Emits bounded, secret-free startup diagnostics to stderr and (for installed launchd runs)
/// macOS unified logging via POSIX syslog without creating unbounded log files on disk.
/// </summary>
internal static partial class DaemonDiagnosticLog
{
    private const string LibSystem = "/usr/lib/libSystem.B.dylib";
    private const int LogDaemon = 3 << 3;
    private const int LogErr = 3;
    private const int MaxDiagnosticLength = 240;

    // syslog(int priority, const char *format, ...) takes priority and format as fixed named parameters
    // on both arm64 and x86_64. SanitizeForSyslog excludes '%' so syslog never reads variadic arguments.
    [LibraryImport(LibSystem, EntryPoint = "syslog", StringMarshalling = StringMarshalling.Utf8)]
    private static partial void Syslog(int priority, string message);

    internal static void ReportStartupFailure(string message, bool emitToSystemLog)
    {
        var sanitized = SanitizeForSyslog(message);
        Console.Error.WriteLine(sanitized);
        if (emitToSystemLog)
        {
            Syslog(LogDaemon | LogErr, "switchboard-daemon: " + sanitized);
        }
    }

    internal static string SanitizeForSyslog(string? message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return "Daemon startup failed.";
        }

        var builder = new StringBuilder(Math.Min(message.Length, MaxDiagnosticLength));
        foreach (var ch in message)
        {
            if (builder.Length >= MaxDiagnosticLength)
            {
                break;
            }

            // Strict printable ASCII allowlist excluding '%' (format specifier) and control characters.
            if (char.IsAsciiLetterOrDigit(ch) || ch is ' ' or '.' or ',' or ':' or ';' or '-' or '_' or '(' or ')' or '\'' or '/')
            {
                builder.Append(ch);
            }
            else if (ch is '\r' or '\n' or '\t')
            {
                builder.Append(' ');
            }
        }

        var result = builder.ToString().Trim();
        return result.Length == 0 ? "Daemon startup failed." : result;
    }
}
