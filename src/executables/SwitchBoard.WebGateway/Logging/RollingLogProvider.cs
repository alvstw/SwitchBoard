using System.Buffers;
using System.Globalization;
using System.Text;
using System.Threading.Channels;

namespace SwitchBoard.WebGateway.Logging;

/// <summary>
/// The gateway's own log, written to files it rolls and caps itself: <see cref="RollingLogFile"/>.
/// </summary>
/// <remarks>
/// A log is not critical, so it is written as seldom as it can be. Lines wait in memory and go to the file in
/// one write: at once when one of them is a warning or worse, and otherwise after <see cref="WrittenAfter"/>.
/// A gateway that is killed loses at most that much of what it had to say, and nothing that was a warning.
/// What it could not log it counts, and says.
/// </remarks>
internal sealed class RollingLogProvider : ILoggerProvider
{
    /// <summary>How long a line that is no warning may wait in memory. It is what a kill can lose.</summary>
    public static readonly TimeSpan WrittenAfter = TimeSpan.FromSeconds(2);

    /// <summary>How many lines may wait to be written. More than that are dropped, and counted.</summary>
    public const int MostWaiting = 2048;

    /// <summary>How long a line may be. A longer one is cut, and says so.</summary>
    public const int LongestLine = 4096;

    /// <summary>How much may wait before it is written whatever its kind.</summary>
    public const int WrittenAtBytes = 64 * 1024;

    private const string Self = "SwitchBoard.WebGateway.Logging";
    private const string Cut = " [cut]";

    private readonly Channel<Line> _waiting;
    private readonly ArrayBufferWriter<byte> _pending = new();
    private readonly Lock _gate = new();
    private readonly RollingLogFile _file;
    private readonly TimeProvider _time;
    private readonly Action<string> _complain;
    private long _dropped;
    private long _unwritten;
    private bool _closed;
    private bool _saidItCannotWrite;

    /// <param name="directory">The directory of the gateway's own that the log is kept in.</param>
    /// <param name="name">The log's name, which its files begin with.</param>
    /// <param name="limits">How much of it is kept.</param>
    /// <param name="time">The clock its lines and its files' ages go by.</param>
    /// <param name="complain">
    /// Where it says that the log itself cannot be written. The program's own output, unless a test gives another.
    /// </param>
    public RollingLogProvider(string directory, string name, LogLimits limits, TimeProvider time, Action<string>? complain = null)
    {
        _complain = complain ?? Console.Error.WriteLine;
        // A line that finds no room is the one dropped: what is already waiting is older and comes first.
        _waiting = Channel.CreateBounded<Line>(
            new BoundedChannelOptions(MostWaiting) { FullMode = BoundedChannelFullMode.DropWrite, SingleReader = true },
            _ => Interlocked.Increment(ref _dropped));
        _time = time;
        _file = new RollingLogFile(directory, name, limits, time);
        _ = PumpAsync();
    }

    public ILogger CreateLogger(string categoryName) => new Logger(this, categoryName);

    /// <summary>Writes what is waiting and closes the file. Nothing logged afterwards is kept.</summary>
    public void Dispose()
    {
        _waiting.Writer.TryComplete();
        lock (_gate)
        {
            Take();
            Write();
            _closed = true;
            _file.Dispose();
        }
    }

    // What waits is already cut to what a line may be, so that what waits has a size as well as a count.
    private void Accept(LogLevel level, string category, string message, Exception? exception) =>
        _waiting.Writer.TryWrite(new Line(_time.GetUtcNow(), level, Shortened(category), Shortened(message), exception is null ? null : Shortened(exception.ToString())));

    private static string Shortened(string text) => text.Length <= LongestLine ? text : text[..LongestLine];

    private async Task PumpAsync()
    {
        var reader = _waiting.Reader;
        var more = reader.WaitToReadAsync().AsTask();
        Task? due = null;
        while (true)
        {
            try
            {
                // Nothing turns here while nothing is logged: it waits for a line, or for the instant what is
                // waiting has to be written, and for nothing else.
                if (due is not null && await Task.WhenAny(more, due).ConfigureAwait(false) == due)
                {
                    lock (_gate)
                    {
                        Write();
                    }

                    due = null;
                    continue;
                }

                if (!await more.ConfigureAwait(false))
                {
                    return;
                }

                lock (_gate)
                {
                    if (Take())
                    {
                        Write();
                    }

                    due = _pending.WrittenCount == 0 ? null : due ?? Task.Delay(WrittenAfter, _time);
                }
            }
            catch (Exception unexpected) when (!_closed)
            {
                // SECURITY INVARIANT: nothing ends the log for good. Whatever went wrong with one batch, the
                // next is still taken: a gateway that went on running without a log would hide what follows.
                Complain($"The gateway's log met something it did not expect and goes on: {unexpected.GetType().Name}: {unexpected.Message}");
                due = null;
            }

            more = reader.WaitToReadAsync().AsTask();
        }
    }

    /// <summary>
    /// Moves lines that are waiting into what is written next, a bounded number at a time, and writes whenever
    /// that much is waiting to be written. Says whether what is left cannot wait.
    /// </summary>
    private bool Take()
    {
        var urgent = false;
        for (var taken = 0; taken < MostWaiting && _waiting.Reader.TryRead(out var line); taken++)
        {
            Put(line);
            urgent |= line.Level >= LogLevel.Warning;
            if (_pending.WrittenCount >= WrittenAtBytes)
            {
                Write();
            }
        }

        if (Interlocked.Exchange(ref _dropped, 0) is > 0 and var dropped)
        {
            Put(new Line(_time.GetUtcNow(), LogLevel.Warning, Self, string.Create(CultureInfo.InvariantCulture, $"{dropped} line(s) were not logged: more arrived at once than are kept waiting."), null));
            urgent = true;
        }

        return urgent;
    }

    private void Write()
    {
        if (_closed || _pending.WrittenCount == 0)
        {
            return;
        }

        try
        {
            if (_unwritten > 0)
            {
                Put(new Line(_time.GetUtcNow(), LogLevel.Warning, Self, string.Create(CultureInfo.InvariantCulture, $"{_unwritten} byte(s) of the log could not be written and are lost."), null));
                _unwritten = 0;
            }

            _file.Append(_pending.WrittenSpan);
            _saidItCannotWrite = false;
        }
        catch (Exception failed) when (failed is IOException or UnauthorizedAccessException)
        {
            // A log that cannot be written must not stop what it is the log of. What was lost is counted and
            // said in the log once it can be written again. It is said now on the one place that is always
            // there, and once, until a write succeeds: that place has no cap of its own.
            _unwritten += _pending.WrittenCount;
            _file.Close();
            if (!_saidItCannotWrite)
            {
                _saidItCannotWrite = true;
                Complain($"The gateway's log cannot be written, and what it would hold is lost until it can: {failed.Message}");
            }
        }
        finally
        {
            _pending.Clear();
        }
    }

    // The place this is said may itself be full, or closed. That, too, stops nothing.
    private void Complain(string what)
    {
        try
        {
            _complain(what);
        }
        catch (Exception unsaid) when (unsaid is IOException or ObjectDisposedException or UnauthorizedAccessException or InvalidOperationException)
        {
        }
    }

    private void Put(Line line)
    {
        var text = new StringBuilder(128)
            .Append('[').Append(line.At.UtcDateTime.ToString("yyyy-MM-dd HH:mm:ss.fff", CultureInfo.InvariantCulture)).Append("Z ").Append(Named(line.Level)).Append("] ")
            .Append(line.Category).Append(": ").Append(line.Message);
        if (line.Exception is not null)
        {
            text.Append(" | ").Append(line.Exception);
        }

        if (text.Length > LongestLine)
        {
            text.Length = LongestLine;
            text.Append(Cut);
        }

        // SECURITY INVARIANT: one thing logged is one line. Whatever a request put into a message, a line
        // break or any other control character, cannot begin a line that the gateway did not write.
        for (var index = 0; index < text.Length; index++)
        {
            if (char.IsControl(text[index]) || text[index] is '\u2028' or '\u2029')
            {
                text[index] = ' ';
            }
        }

        text.Append('\n');
        foreach (var chunk in text.GetChunks())
        {
            Encoding.UTF8.GetBytes(chunk.Span, _pending);
        }
    }

    // The same three letters the daemon's log uses, so that the two read alike.
    private static string Named(LogLevel level) => level switch
    {
        LogLevel.Trace => "VRB",
        LogLevel.Debug => "DBG",
        LogLevel.Information => "INF",
        LogLevel.Warning => "WRN",
        LogLevel.Error => "ERR",
        _ => "FTL",
    };

    private readonly record struct Line(DateTimeOffset At, LogLevel Level, string Category, string Message, string? Exception);

    private sealed class Logger(RollingLogProvider provider, string category) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => logLevel != LogLevel.None;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (logLevel != LogLevel.None)
            {
                provider.Accept(logLevel, category, formatter(state, exception), exception);
            }
        }
    }
}
