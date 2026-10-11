using System.Collections.Concurrent;
using System.Globalization;
using Serilog.Core;
using Serilog.Events;
using Serilog.Formatting.Display;

namespace SwitchBoard.Daemon.Tests;

/// <summary>One line the daemon wrote to its log, as it was written: its level, who wrote it, and its text.</summary>
internal sealed record LoggedLine(LogEventLevel Level, string Source, string Text);

/// <summary>
/// Reads the log the daemon really writes. It is added to the daemon's own logger beside the console, so it
/// sees what the daemon's levels let through and nothing they hold back.
/// </summary>
internal sealed class LogCapture : ILogEventSink
{
    // The message and the exception as the daemon's own template puts them on the console: text as it is, unquoted.
    private static readonly MessageTemplateTextFormatter AsTheDaemonWritesIt = new("{Message:lj}{Exception}", CultureInfo.InvariantCulture);

    private readonly ConcurrentQueue<LoggedLine> _lines = [];

    public IReadOnlyList<LoggedLine> Lines => [.. _lines];

    public void Emit(LogEvent logEvent)
    {
        var source = logEvent.Properties.TryGetValue(Constants.SourceContextPropertyName, out var context) && context is ScalarValue { Value: string name }
            ? name
            : string.Empty;

        using var text = new StringWriter(CultureInfo.InvariantCulture);
        AsTheDaemonWritesIt.Format(logEvent, text);
        _lines.Enqueue(new LoggedLine(logEvent.Level, source, text.ToString()));
    }
}
