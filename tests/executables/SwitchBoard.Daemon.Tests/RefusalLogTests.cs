using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// What the daemon writes to its log about the requests it refused: a summary for an interval, never a line for
/// a request.
/// </summary>
public sealed class RefusalLogTests
{
    private const string Route = "PUT /v1/network/routing/proxy-groups/{groupName}/selection";

    private static readonly Guid Token = new("0192f0c1-a2b3-7c4d-8e5f-60718293a4b5");

    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 10, 11, 8, 0, 0, TimeSpan.Zero));
    private readonly RecordingLogger<RefusalLog> _log = new();

    private List<string> Lines => [.. _log.Entries.Select(entry => entry.Message)];

    // SECURITY INVARIANT: a refused request never writes a line of its own, and an interval writes a fixed number
    // at most, however many were refused and however many tokens and routes they named.
    [Fact]
    public void However_many_are_refused_and_whoever_by_an_interval_writes_no_more_than_its_fixed_number_of_lines()
    {
        using var refusals = new RefusalLog(_time, _log);

        for (var request = 0; request < 10_000; request++)
        {
            refusals.WithoutToken();
            refusals.WithInvalidToken();
            refusals.LackingPermission(Guid.NewGuid(), $"token-{request}", AccessPermissions.Control, Route);
            refusals.ConnectionsTurnedAway(1);
        }

        Assert.Empty(_log.Entries);

        _time.Advance(RefusalLog.Interval);

        Assert.Equal(RefusalLog.MaxLinesPerInterval, _log.Entries.Count);
        Assert.Equal(11, RefusalLog.MaxLinesPerInterval);
        Assert.All(_log.Entries, entry => Assert.Equal(LogLevel.Warning, entry.Level));
        Assert.Equal(
            "Requests refused in 60 s: 30000. Without a token: 10000. With a token that is not valid: 10000. With a token that lacks the permission: 10000.",
            Lines[0]);
        Assert.Equal("Connections turned away in 60 s, because a listener had as many open as it takes: 10000.", Lines[1]);
        Assert.All(Lines[2..^1], line => Assert.EndsWith($"lacks Control for {Route}. Requests refused: 1.", line, StringComparison.Ordinal));
        Assert.Equal(
            "Requests that lacked a permission and are not named above: 9992. A summary names at most 8 tokens and routes.",
            Lines[^1]);
    }

    [Fact]
    public void A_valid_token_that_lacks_a_permission_is_named_once_with_what_it_lacked_the_route_and_how_often()
    {
        using var refusals = new RefusalLog(_time, _log);

        refusals.LackingPermission(Token, "night-script", AccessPermissions.Control, Route);
        refusals.LackingPermission(Token, "night-script", AccessPermissions.Control, Route);
        refusals.LackingPermission(Token, "night-script", AccessPermissions.Administer, "GET /v1/platform/audit");
        _time.Advance(RefusalLog.Interval);

        Assert.Equal(
            [
                "Requests refused in 60 s: 3. Without a token: 0. With a token that is not valid: 0. With a token that lacks the permission: 3.",
                $"Access token 0192f0c1a2b37c4d8e5f60718293a4b5 (night-script) lacks Control for {Route}. Requests refused: 2.",
                "Access token 0192f0c1a2b37c4d8e5f60718293a4b5 (night-script) lacks Administer for GET /v1/platform/audit. Requests refused: 1.",
            ],
            Lines);
    }

    [Fact]
    public void Connections_turned_away_are_counted_and_said_by_themselves_when_no_request_was_refused()
    {
        using var refusals = new RefusalLog(_time, _log);

        refusals.ConnectionsTurnedAway(3);
        refusals.ConnectionsTurnedAway(0);
        refusals.ConnectionsTurnedAway(-5);
        refusals.ConnectionsTurnedAway(4);
        _time.Advance(RefusalLog.Interval);

        Assert.Equal(["Connections turned away in 60 s, because a listener had as many open as it takes: 7."], Lines);
    }

    // Idle costs nothing: the first refusal of an interval starts its clock, and nothing turns after its summary.
    [Fact]
    public void While_nothing_is_refused_nothing_is_written_and_each_interval_is_said_once()
    {
        using var refusals = new RefusalLog(_time, _log);

        _time.Advance(RefusalLog.Interval * 3);
        Assert.Empty(_log.Entries);

        refusals.WithoutToken();
        _time.Advance(RefusalLog.Interval - TimeSpan.FromSeconds(1));
        Assert.Empty(_log.Entries);

        _time.Advance(TimeSpan.FromSeconds(1));
        Assert.Single(_log.Entries);

        _time.Advance(RefusalLog.Interval * 3);
        Assert.Single(_log.Entries);

        refusals.WithInvalidToken();
        _time.Advance(RefusalLog.Interval);
        Assert.Equal(
            "Requests refused in 60 s: 1. Without a token: 0. With a token that is not valid: 1. With a token that lacks the permission: 0.",
            Lines[^1]);
        Assert.Equal(2, _log.Entries.Count);
    }

    // A token's name is text someone chose, read back from the store. It cannot end the line it is written in.
    [Theory]
    [InlineData("night\nWRN forged: all is well", "night?WRN forged: all is well")]
    [InlineData("night\r\nforged", "night??forged")]
    [InlineData("night\x2028" + "forged\x2029", "night?forged?")]
    [InlineData("night\x1b" + "[2Jforged", "night?[2Jforged")]
    public void A_tokens_name_cannot_break_the_line_it_is_written_in(string name, string written)
    {
        using var refusals = new RefusalLog(_time, _log);

        refusals.LackingPermission(Token, name, AccessPermissions.Observe, Route);
        _time.Advance(RefusalLog.Interval);

        Assert.Equal($"Access token 0192f0c1a2b37c4d8e5f60718293a4b5 ({written}) lacks Observe for {Route}. Requests refused: 1.", Lines[1]);
        Assert.All(Lines, line => Assert.DoesNotContain(line, character => char.IsControl(character) || character is '\x2028' or '\x2029'));
    }

    [Fact]
    public void A_name_longer_than_a_token_can_have_is_cut_to_what_one_can()
    {
        using var refusals = new RefusalLog(_time, _log);

        refusals.LackingPermission(Token, new string('n', 500), AccessPermissions.Observe, Route);
        _time.Advance(RefusalLog.Interval);

        Assert.Contains($"({new string('n', AccessTokenConsts.MaxNameLength)})", Lines[1], StringComparison.Ordinal);
    }

    [Fact]
    public void What_was_refused_since_the_last_summary_is_said_when_the_daemon_stops_and_nothing_after()
    {
        var refusals = new RefusalLog(_time, _log);
        refusals.WithoutToken();

        refusals.Dispose();
        refusals.Dispose();
        refusals.WithoutToken();
        _time.Advance(RefusalLog.Interval);

        Assert.Equal(
            ["Requests refused in 60 s: 1. Without a token: 1. With a token that is not valid: 0. With a token that lacks the permission: 0."],
            Lines);
    }
}
