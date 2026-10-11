using System.Net;
using Microsoft.Extensions.DependencyInjection;
using Serilog.Core;
using Serilog.Events;
using SwitchBoard.Daemon.Endpoints.Platform.Audit;
using SwitchBoard.Daemon.Security;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// What refused requests cost the daemon's log, read from the log the daemon really writes: its own levels, in
/// the environment it ships in.
/// </summary>
[Collection(DaemonLogCollection.Name)]
public sealed class RefusedRequestLogTests : IDisposable
{
    private const int Flood = 150;
    private const string SelectionRoute = "PUT /v1/network/routing/proxy-groups/{groupName}/selection";
    private const string NeverIssuedId = "0192f0c1a2b37c4d8e5f60718293a4b5";
    private const string NeverIssuedSecret = "NeverIssuedNeverIssuedNeverIssuedNeverIssue";

    private readonly LogCapture _log = new();
    private readonly DaemonFactory _factory = new();

    public RefusedRequestLogTests() => _factory.Watchers.Add(services => services.AddSingleton<ILogEventSink>(_log));

    public void Dispose() => _factory.Dispose();

    private static HttpRequestMessage Select(string group = "Exit") =>
        new(HttpMethod.Put, $"/v1/network/routing/proxy-groups/{group}/selection") { Content = Json.Body(new { proxy = "seattle" }) };

    private static string SecretOf(IssuedAccessTokenDto issued)
    {
        var secret = issued.BearerToken.Split('_', 3)[2];
        Assert.True(secret.Length >= 43, "The token is not written the way this test takes it apart.");
        return secret;
    }

    /// <summary>A client whose token may only observe, once the daemon has finished saying that it issued it.</summary>
    private async Task<(HttpClient Client, IssuedAccessTokenDto Token)> ObserverAsync()
    {
        var issued = await _factory.IssueTokenAsync(AccessPermissions.Observe);

        // The line about a token being issued is written from a queue, a moment after the token exists.
        var id = issued.Token.Id.ToString("N");
        for (var attempt = 0; attempt < 200 && !_log.Lines.Any(line => line.Text.Contains(id, StringComparison.Ordinal)); attempt++)
        {
            await Task.Delay(25);
        }

        return (_factory.CreateClientWithToken(issued.BearerToken), issued);
    }

    /// <summary>
    /// Lets the interval end and gives back what the daemon then said about refusals. The test turns the clock,
    /// but the daemon's own threads use the same clock: what it wakes may run on one of them, and a turn made
    /// while one of them is looking can wake nothing. So the lines are waited for, and the clock is told again.
    /// </summary>
    private async Task<IReadOnlyList<LoggedLine>> SummaryAsync(int linesBefore, int expected)
    {
        _factory.Time.Advance(RefusalLog.Interval);

        var said = new List<LoggedLine>();
        for (var attempt = 0; attempt < 200; attempt++)
        {
            said = [.. _log.Lines.Skip(linesBefore).Where(line => line.Source == typeof(RefusalLog).FullName)];
            if (said.Count >= expected)
            {
                break;
            }

            await Task.Delay(25);
            _factory.Time.Advance(TimeSpan.Zero);
        }

        return said;
    }

    // SECURITY INVARIANT: a refused request never writes a line of its own. Without it, anyone on this Mac fills
    // the disk through a log that nothing shortens.
    [Fact]
    public async Task However_many_requests_are_refused_none_writes_a_line_and_the_interval_is_said_once()
    {
        using var nobody = _factory.CreateClient();
        using var stranger = _factory.CreateClientWithToken($"sb_{NeverIssuedId}_{NeverIssuedSecret}");
        var (observer, issued) = await ObserverAsync();
        using var _ = observer;
        var before = _log.Lines.Count;

        for (var request = 0; request < Flood; request++)
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await nobody.GetAsync("/v1/network/engine")).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await stranger.GetAsync("/v1/network/engine")).StatusCode);
            Assert.Equal(HttpStatusCode.Forbidden, (await observer.SendAsync(Select())).StatusCode);
        }

        // Four hundred and fifty requests were refused, and the log is where it was.
        Assert.Empty(_log.Lines.Skip(before));

        var said = await SummaryAsync(before, expected: 2);

        Assert.Equal(
            [
                new LoggedLine(
                    LogEventLevel.Warning,
                    typeof(RefusalLog).FullName!,
                    $"Requests refused in 60 s: {Flood * 3}. Without a token: {Flood}. With a token that is not valid: {Flood}. With a token that lacks the permission: {Flood}."),
                new LoggedLine(
                    LogEventLevel.Warning,
                    typeof(RefusalLog).FullName!,
                    $"Access token {issued.Token.Id:N} (test-Observe) lacks \"Control\" for {SelectionRoute}. Requests refused: {Flood}."),
            ],
            said);
        Assert.Equal(said, _log.Lines.Skip(before));
    }

    // SECURITY INVARIANT: a token that is not valid is never in the log in any form, and no token's secret is.
    [Fact]
    public async Task Neither_a_token_that_is_not_valid_nor_the_secret_of_one_that_is_reaches_the_log()
    {
        using var stranger = _factory.CreateClientWithToken($"sb_{NeverIssuedId}_{NeverIssuedSecret}");
        using var malformed = _factory.CreateClientWithToken("not-a-token-at-all");
        var (observer, issued) = await ObserverAsync();
        using var _ = observer;
        var revoked = await _factory.IssueTokenAsync(AccessPermissions.Control);
        using var once = _factory.CreateClientWithToken(revoked.BearerToken);
        await _factory.RevokeTokenAsync(revoked.Token.Id);
        var before = _log.Lines.Count;

        Assert.Equal(HttpStatusCode.Unauthorized, (await stranger.GetAsync("/v1/network/engine")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await malformed.GetAsync("/v1/network/engine")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await once.SendAsync(Select())).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await observer.SendAsync(Select())).StatusCode);
        var said = string.Join('\n', (await SummaryAsync(before, expected: 2)).Select(line => line.Text));
        var everything = string.Join('\n', _log.Lines.Select(line => line.Text));

        Assert.Contains("With a token that is not valid: 3.", said, StringComparison.Ordinal);
        Assert.DoesNotContain(NeverIssuedId, everything, StringComparison.Ordinal);
        Assert.DoesNotContain(NeverIssuedSecret, everything, StringComparison.Ordinal);
        Assert.DoesNotContain("not-a-token-at-all", everything, StringComparison.Ordinal);

        // A revoked token is one that is not valid. Its refusal is counted and not named, though its name is known.
        Assert.DoesNotContain(revoked.Token.Id.ToString("N"), said, StringComparison.Ordinal);
        Assert.DoesNotContain("test-Control", said, StringComparison.Ordinal);

        // A token is "sb", its id, and its secret, with a line between them. The id is no secret; the rest is.
        Assert.DoesNotContain(issued.BearerToken, everything, StringComparison.Ordinal);
        Assert.DoesNotContain(SecretOf(issued), everything, StringComparison.Ordinal);
        Assert.DoesNotContain(SecretOf(revoked), everything, StringComparison.Ordinal);
    }

    // The route is the one the daemon declares. What the caller put in the address is theirs to choose, and none
    // of it is written.
    [Fact]
    public async Task A_valid_tokens_refusal_names_the_route_as_declared_and_nothing_the_caller_sent()
    {
        var (observer, issued) = await ObserverAsync();
        using var _ = observer;
        var before = _log.Lines.Count;

        using var first = Select("callers-own-words");
        using var second = Select("more%0Aof-them");
        second.RequestUri = new Uri(second.RequestUri!.OriginalString + "?said=in-the-query", UriKind.Relative);
        Assert.Equal(HttpStatusCode.Forbidden, (await observer.SendAsync(first)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await observer.SendAsync(second)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await observer.GetAsync("/v1/platform/audit?limit=5")).StatusCode);

        Assert.Equal(
            [
                "Requests refused in 60 s: 3. Without a token: 0. With a token that is not valid: 0. With a token that lacks the permission: 3.",
                $"Access token {issued.Token.Id:N} (test-Observe) lacks \"Control\" for {SelectionRoute}. Requests refused: 2.",
                $"Access token {issued.Token.Id:N} (test-Observe) lacks \"Administer\" for GET /v1/platform/audit. Requests refused: 1.",
            ],
            (await SummaryAsync(before, expected: 3)).Select(line => line.Text));
    }

    [Fact]
    public async Task What_is_refused_leaves_the_audit_trail_as_it_was()
    {
        using var administrator = await _factory.CreateClientAsync(AccessPermissions.Administer);
        var (observer, _) = await ObserverAsync();
        using var __ = observer;
        using var nobody = _factory.CreateClient();
        var before = await (await administrator.GetAsync("/v1/platform/audit?limit=200")).ReadAsync<ListControlAuditResponse>();

        Assert.Equal(HttpStatusCode.Forbidden, (await observer.SendAsync(Select())).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await nobody.SendAsync(Select())).StatusCode);
        Assert.Equal(2, (await SummaryAsync(linesBefore: 0, expected: 2)).Count);

        var after = await (await administrator.GetAsync("/v1/platform/audit?limit=200")).ReadAsync<ListControlAuditResponse>();
        Assert.Equal(before.Entries.Select(entry => entry.Id), after.Entries.Select(entry => entry.Id));
    }
}
