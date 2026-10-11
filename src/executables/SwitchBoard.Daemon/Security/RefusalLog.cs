using System.Globalization;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Daemon.Security;

/// <summary>
/// Counts what the daemon refused, the requests without a token or without the permission and the connections
/// that came when a listener was full, and says them in the log in summary: once for each interval in which
/// there were any, however many there were.
/// </summary>
// SECURITY INVARIANT: nothing that is refused writes a line of its own. Anyone on this Mac can send requests
// without a token, or open connections, as fast as the daemon turns them down, and the log is a file nothing
// shortens, so a line for each would fill the disk. Refusals are counted, and an interval costs a fixed number
// of lines at most. A token that is not valid is counted and nothing of it is kept. A valid token that lacks a
// permission is named, by its name and id, with what it lacked and the route it asked for, because that is
// someone trying what they may not do. The audit trail is not written here: it records commands, and a refused
// request never became one.
internal sealed class RefusalLog(TimeProvider timeProvider, ILogger<RefusalLog> logger) : IDisposable
{
    /// <summary>
    /// How long refusals are gathered before they are said. Long enough that a flood costs a few lines a
    /// minute, short enough that the line is still about what is happening.
    /// </summary>
    public static readonly TimeSpan Interval = TimeSpan.FromMinutes(1);

    /// <summary>
    /// How many different refusals of valid tokens one summary names: a token, what it lacked, and the route.
    /// One person's Mac has a handful of tokens. The rest are counted together, so that neither the memory
    /// held nor the lines written grow with what a caller sends.
    /// </summary>
    public const int MaxNamedRefusals = 8;

    /// <summary>
    /// The most lines one interval can write: the requests, the connections, each named refusal, and the count
    /// of those that were not named.
    /// </summary>
    public const int MaxLinesPerInterval = 2 + MaxNamedRefusals + 1;

    private readonly Lock _gate = new();
    private Tally _tally = new();
    private ITimer? _due;
    private bool _disposed;

    /// <summary>A request that presented no token, or something that is not one.</summary>
    public void WithoutToken()
    {
        lock (_gate)
        {
            if (Counting())
            {
                _tally.WithoutToken++;
            }
        }
    }

    /// <summary>A request whose token is not valid. Nothing of the token is taken.</summary>
    public void WithInvalidToken()
    {
        lock (_gate)
        {
            if (Counting())
            {
                _tally.WithInvalidToken++;
            }
        }
    }

    /// <summary>Connections that were closed as they arrived, because a listener had as many open as it takes.</summary>
    public void ConnectionsTurnedAway(long count)
    {
        lock (_gate)
        {
            if (count > 0 && Counting())
            {
                _tally.ConnectionsTurnedAway += count;
            }
        }
    }

    /// <summary>A request whose token is valid and does not carry what the route demands.</summary>
    /// <param name="tokenId">The token's id.</param>
    /// <param name="tokenName">The name the token was issued under.</param>
    /// <param name="lacked">What the route demands and the token does not carry.</param>
    /// <param name="route">The route as the daemon declares it, never the address the caller sent.</param>
    public void LackingPermission(Guid tokenId, string tokenName, AccessPermissions lacked, string route)
    {
        lock (_gate)
        {
            if (!Counting())
            {
                return;
            }

            _tally.LackingPermission++;

            var refusal = new NamedRefusal(tokenId, lacked, route);
            if (_tally.Named.TryGetValue(refusal, out var seen))
            {
                _tally.Named[refusal] = seen with { Count = seen.Count + 1 };
            }
            else if (_tally.Named.Count < MaxNamedRefusals)
            {
                _tally.Named[refusal] = (tokenName, 1);
            }
        }
    }

    public void Dispose()
    {
        Tally last;
        lock (_gate)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _due?.Dispose();
            _due = null;
            last = _tally;
            _tally = new Tally();
        }

        // What was refused since the last summary is said before the daemon stops.
        Say(last);
    }

    // Called with the gate held. Nothing turns while nothing is refused: the first refusal of an interval is what
    // starts its clock.
    private bool Counting()
    {
        if (_disposed)
        {
            return false;
        }

        _due ??= timeProvider.CreateTimer(_ => Summarise(), state: null, Interval, Timeout.InfiniteTimeSpan);
        return true;
    }

    private void Summarise()
    {
        Tally finished;
        lock (_gate)
        {
            _due?.Dispose();
            _due = null;
            finished = _tally;
            _tally = new Tally();
        }

        Say(finished);
    }

    private void Say(Tally tally)
    {
        if (tally.Requests > 0)
        {
            logger.LogWarning(
                "Requests refused in {Seconds} s: {Total}. Without a token: {WithoutToken}. With a token that is not valid: {WithInvalidToken}. With a token that lacks the permission: {LackingPermission}.",
                (long)Interval.TotalSeconds,
                tally.Requests,
                tally.WithoutToken,
                tally.WithInvalidToken,
                tally.LackingPermission);
        }

        if (tally.ConnectionsTurnedAway > 0)
        {
            logger.LogWarning(
                "Connections turned away in {Seconds} s, because a listener had as many open as it takes: {Count}.",
                (long)Interval.TotalSeconds,
                tally.ConnectionsTurnedAway);
        }

        var named = 0L;
        foreach (var (refusal, (tokenName, count)) in tally.Named)
        {
            named += count;
            logger.LogWarning(
                "Access token {TokenId} ({Name}) lacks {Permissions} for {Route}. Requests refused: {Count}.",
                refusal.TokenId.ToString("N"),
                Printable(tokenName),
                refusal.Lacked,
                refusal.Route,
                count);
        }

        if (tally.LackingPermission > named)
        {
            logger.LogWarning(
                "Requests that lacked a permission and are not named above: {Count}. A summary names at most {MaxNamedRefusals} tokens and routes.",
                tally.LackingPermission - named,
                MaxNamedRefusals);
        }
    }

    // A token's name is text someone chose, and it is read back from the store. It goes into a line of the log
    // only as something that cannot end the line or pass for another one.
    private static string Printable(string name)
    {
        var bounded = name.Length > AccessTokenConsts.MaxNameLength ? name[..AccessTokenConsts.MaxNameLength] : name;
        return string.Create(bounded.Length, bounded, static (text, source) =>
        {
            for (var index = 0; index < source.Length; index++)
            {
                var character = source[index];
                text[index] = char.IsControl(character) || char.GetUnicodeCategory(character) is UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
                    ? '?'
                    : character;
            }
        });
    }

    private readonly record struct NamedRefusal(Guid TokenId, AccessPermissions Lacked, string Route);

    private sealed class Tally
    {
        public long WithoutToken { get; set; }

        public long WithInvalidToken { get; set; }

        public long LackingPermission { get; set; }

        public long ConnectionsTurnedAway { get; set; }

        public Dictionary<NamedRefusal, (string TokenName, long Count)> Named { get; } = [];

        public long Requests => WithoutToken + WithInvalidToken + LackingPermission;
    }
}
