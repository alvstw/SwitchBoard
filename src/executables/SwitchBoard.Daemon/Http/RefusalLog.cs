using System.Globalization;
using System.Text;

namespace SwitchBoard.Daemon.Http;

internal enum RefusalReason
{
    InvalidHost,
    MixedAuth,
    ForbiddenOrigin,
    BodyTooLarge,
    Unauthorized,
    InvalidCsrf,
    InsufficientPermission,
    InvalidRequest,
    RouteNotFound,
}

// SECURITY INVARIANT: PRES-LISTENER-BOUNDS
// Aggregates refused HTTP requests into a bounded in-memory table and emits at most one compact summary per interval
// via a periodic TimeProvider timer so isolated refusals are never stranded indefinitely.
// Never logs invalid tokens, raw headers, query strings, or secrets; names actor ID and declared route template only
// for authenticated valid tokens that lacked a required permission.
internal sealed class RefusalLog : IDisposable
{
    internal const int MaxBuckets = 64;
    private readonly TimeProvider _clock;
    private readonly TimeSpan _interval;
    private readonly Action<string> _sink;
    private readonly Lock _gate = new();
    private readonly Dictionary<BucketKey, long> _counts = new();
    private readonly ITimer _timer;
    private long _overflowCount;
    private long _windowStart;
    private int _disposed;

    internal RefusalLog(TimeProvider clock, TimeSpan? interval = null, Action<string>? sink = null)
    {
        _clock = clock;
        _interval = interval ?? TimeSpan.FromSeconds(60);
        _sink = sink ?? Console.Error.WriteLine;
        _windowStart = _clock.GetTimestamp();
        _timer = _clock.CreateTimer(static state => ((RefusalLog)state!).Flush(), this, _interval, _interval);
    }

    internal void Record(RefusalReason reason, string? validActorIdentifier = null, string? declaredRoute = null)
    {
        var actor = reason == RefusalReason.InsufficientPermission ? Sanitize(validActorIdentifier, 64) : null;
        var route = reason == RefusalReason.InsufficientPermission ? Sanitize(declaredRoute, 96) : null;
        var key = new BucketKey(reason, actor, route);

        string? summary = null;
        lock (_gate)
        {
            if (_counts.TryGetValue(key, out var existing))
            {
                _counts[key] = existing + 1;
            }
            else if (_counts.Count < MaxBuckets)
            {
                _counts[key] = 1;
            }
            else
            {
                _overflowCount++;
            }

            if (Volatile.Read(ref _disposed) != 0 || _clock.GetElapsedTime(_windowStart) >= _interval)
            {
                summary = BuildAndResetLocked();
            }
        }

        if (summary is not null)
        {
            _sink(summary);
        }
    }

    internal void Flush()
    {
        string? summary;
        lock (_gate)
        {
            summary = BuildAndResetLocked();
        }

        if (summary is not null)
        {
            _sink(summary);
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _timer.Dispose();
            Flush();
        }
    }

    private string? BuildAndResetLocked()
    {
        if (_counts.Count == 0 && _overflowCount == 0)
        {
            _windowStart = _clock.GetTimestamp();
            return null;
        }

        var builder = new StringBuilder();
        builder.Append(CultureInfo.InvariantCulture, $"RefusalLog [{_clock.GetUtcNow():O}]:");
        foreach (var (key, count) in _counts.OrderBy(static pair => pair.Key.Reason)
            .ThenBy(static pair => pair.Key.Actor, StringComparer.Ordinal)
            .ThenBy(static pair => pair.Key.Route, StringComparer.Ordinal))
        {
            builder.Append(' ');
            builder.Append(key.Reason);
            if (key.Actor is not null && key.Route is not null)
            {
                builder.Append('(');
                builder.Append(key.Actor);
                builder.Append('@');
                builder.Append(key.Route);
                builder.Append(')');
            }

            builder.Append('=');
            builder.Append(count.ToString(CultureInfo.InvariantCulture));
        }

        if (_overflowCount > 0)
        {
            builder.Append(CultureInfo.InvariantCulture, $" Overflow={_overflowCount}");
        }

        _counts.Clear();
        _overflowCount = 0;
        _windowStart = _clock.GetTimestamp();
        return builder.ToString();
    }

    private static string? Sanitize(string? value, int limit)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > limit || value.Any(char.IsControl)
            || value.Contains("sb_", StringComparison.Ordinal))
        {
            return null;
        }

        return value;
    }

    private readonly record struct BucketKey(RefusalReason Reason, string? Actor, string? Route);
}
