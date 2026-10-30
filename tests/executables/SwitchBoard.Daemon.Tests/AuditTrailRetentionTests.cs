using System.Net;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using SwitchBoard.Daemon.Endpoints.Platform.Audit;
using SwitchBoard.Platform.Abstractions.Messaging;
using SwitchBoard.Platform.Abstractions.Storage;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;
using SwitchBoard.Platform.Persistence;
using Wolverine;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// The audit trail's window and cap as a caller of the daemon meets them: what the trail's answer says, and
/// that the daemon is the program that trims, as it starts and once a day by its own clock.
/// </summary>
public sealed class AuditTrailRetentionTests : IDisposable
{
    private const AccessPermissions All = AccessPermissions.Observe | AccessPermissions.Control | AccessPermissions.Administer;

    // A factory per test: each moves the daemon's clock, or starts it with its own settings or its own store.
    private readonly DaemonFactory _factory = new();

    public void Dispose() => _factory.Dispose();

    private static Task<HttpResponseMessage> SelectAsync(HttpClient client, string proxy) =>
        client.PutAsync("/v1/network/routing/proxy-groups/Exit/selection", Json.Body(new { proxy }));

    private static async Task<ListControlAuditResponse> TrailAsync(HttpClient client)
    {
        var response = await client.GetAsync("/v1/platform/audit");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.ReadAsync<ListControlAuditResponse>();
    }

    // The clock is the test's, and the trim it sets off runs in the daemon by itself: it is waited for. The
    // daemon begins its next day's wait when a trim ends, on a thread of its own, so a test that moved the
    // clock before that wait had begun would wait for ever; where a day more changes nothing, the clock is
    // moved on by one now and then.
    private async Task<ListControlAuditResponse> UntilAsync(HttpClient client, Func<ListControlAuditResponse, bool> holds, bool movingTheClock = true)
    {
        for (var step = 1; step <= 1000; step++)
        {
            var trail = await TrailAsync(client);
            if (holds(trail))
            {
                return trail;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(20));
            if (movingTheClock && step % 50 == 0)
            {
                _factory.Time.Advance(TimeSpan.FromDays(1));
            }
        }

        throw new Xunit.Sdk.XunitException("The daemon never trimmed the trail.");
    }

    private async Task<IReadOnlyList<AccessTokenDto>> TokensAsync()
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        return (await scope.ServiceProvider.GetRequiredService<IMessageBus>().RequestAsync(new ListAccessTokens())).Value;
    }

    // The dashboard reads `entries`, including explicit nullable operation correlation and chain encoding.
    // The trail also says how far back it reaches and what the last verification of its chain found.
    [Fact]
    public async Task The_trail_answers_with_its_entries_as_before_and_says_how_far_back_it_reaches()
    {
        var issued = await _factory.IssueTokenAsync(All);
        using var client = _factory.CreateClientWithToken(issued.BearerToken);
        _factory.Time.Advance(TimeSpan.FromSeconds(1));
        await SelectAsync(client, "seattle");

        var response = await client.GetAsync("/v1/platform/audit");
        using var answer = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var trail = await response.ReadAsync<ListControlAuditResponse>();

        Assert.Equal(["entries", "dropped", "oldestKeptAt", "integrity"], answer.RootElement.EnumerateObject().Select(property => property.Name));
        var newest = answer.RootElement.GetProperty("entries")[0];
        Assert.Equal(
            ["id", "occurredAt", "actor", "action", "target", "previousValue", "requestedValue", "outcome", "reason", "requestId", "operationId", "encodingVersion"],
            newest.EnumerateObject().Select(property => property.Name));
        Assert.Equal(["kind", "tokenId", "name"], newest.GetProperty("actor").EnumerateObject().Select(property => property.Name));
        Assert.Equal(JsonValueKind.Null, newest.GetProperty("requestId").ValueKind);
        Assert.Equal(JsonValueKind.Null, newest.GetProperty("operationId").ValueKind);
        Assert.Equal(2, newest.GetProperty("encodingVersion").GetInt32());
        Assert.Equal(
            ("SelectProxy", "Exit", "tokyo", "seattle", "Succeeded", JsonValueKind.Null, "AccessToken", issued.Token.Id),
            (
                newest.GetProperty("action").GetString(),
                newest.GetProperty("target").GetString(),
                newest.GetProperty("previousValue").GetString(),
                newest.GetProperty("requestedValue").GetString(),
                newest.GetProperty("outcome").GetString(),
                newest.GetProperty("reason").ValueKind,
                newest.GetProperty("actor").GetProperty("kind").GetString(),
                newest.GetProperty("actor").GetProperty("tokenId").GetGuid()));

        // Nothing was dropped, and the oldest entry it holds is the one that recorded the token being issued.
        Assert.Equal(0, answer.RootElement.GetProperty("dropped").GetInt64());
        Assert.Equal(0, trail.Dropped);
        Assert.Equal([ControlActionKind.SelectProxy, ControlActionKind.IssueAccessToken], trail.Entries.Select(entry => entry.Action));
        Assert.Equal(trail.Entries[^1].OccurredAt, trail.OldestKeptAt);
        Assert.Equal(trail.Entries[^1].OccurredAt, answer.RootElement.GetProperty("oldestKeptAt").GetDateTimeOffset());
    }

    // The limit asked for decides how many entries come back, and never what the trail says of itself.
    [Fact]
    public async Task How_far_back_the_trail_reaches_does_not_depend_on_how_many_entries_were_asked_for()
    {
        using var client = await _factory.CreateClientAsync(All);
        foreach (var proxy in new[] { "seattle", "DIRECT", "tokyo" })
        {
            _factory.Time.Advance(TimeSpan.FromSeconds(1));
            await SelectAsync(client, proxy);
        }

        var all = await TrailAsync(client);
        var one = await (await client.GetAsync("/v1/platform/audit?limit=1")).ReadAsync<ListControlAuditResponse>();

        Assert.Equal(4, all.Entries.Count);
        Assert.Single(one.Entries);
        Assert.Equal((all.Dropped, all.OldestKeptAt), (one.Dropped, one.OldestKeptAt));
        Assert.Equal(all.Entries[^1].OccurredAt, one.OldestKeptAt);
    }

    // The daemon hosts the trimmer, on the daemon's clock. A day on, nothing is old enough. A year and a day on,
    // everything recorded at the beginning is, and the trail says that it dropped it: with nothing held, the
    // oldest kept is null and the count stays.
    [Fact]
    public async Task A_year_on_the_daemon_has_dropped_what_is_older_and_the_trail_says_so()
    {
        var keeps = await _factory.IssueTokenAsync(All);
        var dies = await _factory.IssueTokenAsync(AccessPermissions.Observe, lifetime: TimeSpan.FromDays(1));
        using var client = _factory.CreateClientWithToken(keeps.BearerToken);
        await SelectAsync(client, "seattle");
        Assert.Equal(3, (await TrailAsync(client)).Entries.Count);

        _factory.Time.Advance(TimeSpan.FromDays(1));
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        var aDayOn = await TrailAsync(client);
        Assert.Equal((0L, 3), (aDayOn.Dropped, aDayOn.Entries.Count));
        Assert.Equal(2, (await TokensAsync()).Count);

        _factory.Time.Advance(TimeSpan.FromDays(365));
        var aYearOn = await UntilAsync(client, trail => trail.Dropped == 3);

        Assert.Empty(aYearOn.Entries);
        Assert.Null(aYearOn.OldestKeptAt);
        using var answer = JsonDocument.Parse(await (await client.GetAsync("/v1/platform/audit")).Content.ReadAsStringAsync());
        Assert.Equal(JsonValueKind.Null, answer.RootElement.GetProperty("oldestKeptAt").ValueKind);
        Assert.Equal(3, answer.RootElement.GetProperty("dropped").GetInt64());

        // The token that expired a year ago is gone with it. The one that never expires still opens the door.
        Assert.Equal([keeps.Token.Id], (await TokensAsync()).Select(token => token.Id));
        Assert.DoesNotContain(await TokensAsync(), token => token.Id == dies.Token.Id);

        // What is recorded next begins the trail again, and what was dropped is still said.
        _factory.Time.Advance(TimeSpan.FromSeconds(1));
        await SelectAsync(client, "DIRECT");
        var after = await TrailAsync(client);

        var entry = Assert.Single(after.Entries);
        Assert.Equal(("DIRECT", 3L, entry.OccurredAt), (entry.RequestedValue, after.Dropped, after.OldestKeptAt!.Value));
    }

    // The daemon trims as it starts, before a day has gone by: here it is started on a store that already holds
    // entries from long ago, as a daemon that was stopped for a long time and started again does.
    [Fact]
    public async Task The_daemon_trims_as_it_starts()
    {
        var longAgo = _factory.Time.GetUtcNow().AddDays(-400).ToUnixTimeMilliseconds();
        var options = new DbContextOptionsBuilder<SwitchBoardDbContext>()
            .UseSqlite($"Data Source={_factory.DatabasePath}")
            .Options;
        await using (var store = new SwitchBoardDbContext(options))
        {
            await store.Database.MigrateAsync();

            // Written by hand, a row as the store keeps one: its number, and a link of the right size. The
            // links are nobody's: the trim does not read what they are made of, and they go with the entries.
            // The row that keeps the last number given is written with them, as the step that appends does.
            for (var number = 1; number <= 3; number++)
            {
                await store.Database.ExecuteSqlAsync(
                    $"""
                    INSERT INTO control_audit_entries (sequence, occurred_at, actor_kind, actor_name, action, target, requested_value, outcome, id, link)
                    VALUES ({number}, {longAgo + number}, 2, 'operator', 1, 'Exit', {"proxy-" + number}, 1, {Guid.CreateVersion7().ToString().ToUpperInvariant()}, randomblob(32))
                    """);
            }

            await store.Database.ExecuteSqlAsync($"INSERT INTO control_audit_chain_end (id, sequence) VALUES (1, 3)");
        }

        StorePools.CloseFor(_factory.DatabasePath);

        using var client = await _factory.CreateClientAsync(AccessPermissions.Administer);
        var trail = await UntilAsync(client, trail => trail.Dropped == 3, movingTheClock: false);

        var entry = Assert.Single(trail.Entries);
        Assert.Equal(ControlActionKind.IssueAccessToken, entry.Action);
        Assert.Equal(entry.OccurredAt, trail.OldestKeptAt);
    }

    // The settings are the daemon's to read. A shorter window, within its range, is the one that is kept to.
    [Fact]
    public async Task The_daemon_keeps_to_the_window_it_was_given()
    {
        _factory.Settings["Platform:Retention:AuditDays"] = "30";
        _factory.Settings["Platform:Retention:DeadTokenDays"] = "1";
        using var client = await _factory.CreateClientAsync(All);
        await _factory.IssueTokenAsync(AccessPermissions.Observe, lifetime: TimeSpan.FromHours(1));
        var read = _factory.Services.GetRequiredService<IOptions<RetentionOptions>>().Value;
        Assert.Equal((30, 100_000, 1), (read.AuditDays, read.AuditEntries, read.DeadTokenDays));

        // Thirty days on, to the day, nothing is older than the window. A day later, both entries are.
        for (var day = 1; day <= 30; day++)
        {
            _factory.Time.Advance(TimeSpan.FromDays(1));
        }

        await Task.Delay(TimeSpan.FromMilliseconds(200));
        Assert.Equal(0, (await TrailAsync(client)).Dropped);

        _factory.Time.Advance(TimeSpan.FromDays(1));
        var trail = await UntilAsync(client, trail => trail.Dropped == 2);

        Assert.Empty(trail.Entries);
        Assert.Single(await TokensAsync());
    }

    // SECURITY INVARIANT: the audit trail cannot be made to forget by a setting. A value outside its range is
    // refused before the daemon serves anything or trims anything, not when the first trim is due.
    [Theory]
    [InlineData("Platform:Retention:AuditDays", "29")]
    [InlineData("Platform:Retention:AuditDays", "0")]
    [InlineData("Platform:Retention:AuditDays", "3651")]
    [InlineData("Platform:Retention:AuditEntries", "999")]
    [InlineData("Platform:Retention:AuditEntries", "1000001")]
    [InlineData("Platform:Retention:DeadTokenDays", "0")]
    [InlineData("Platform:Retention:DeadTokenDays", "366")]
    public void Settings_outside_their_range_stop_the_daemon_from_starting(string key, string value)
    {
        _factory.Settings[key] = value;

        var refused = Assert.ThrowsAny<Exception>(() => _factory.CreateClient());

        Assert.Contains(key, refused.ToString(), StringComparison.Ordinal);
        Assert.Contains($"{value} was given", refused.ToString(), StringComparison.Ordinal);
    }

    // The same refusal on a machine that is slow at the wrong moment: whoever waits for the daemon to start is
    // held up, so the daemon has refused, and let its host go, before the waiting begins. What comes back is
    // still why it refused. Without the factory holding the daemon's start until it is waited for, this is
    // "cannot access a disposed object", which is how these tests failed on a small machine and never here.
    [Fact]
    public void A_setting_outside_its_range_is_told_as_that_however_slow_the_one_that_waits_is()
    {
        using var slow = new DaemonFactory { HeldUpBeforeWaiting = TimeSpan.FromMilliseconds(300) };
        slow.Settings["Platform:Retention:AuditDays"] = "0";

        var refused = Assert.ThrowsAny<Exception>(() => slow.CreateClient());

        Assert.Contains("Platform:Retention:AuditDays", refused.ToString(), StringComparison.Ordinal);
        Assert.Contains("0 was given", refused.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Platform:Retention:AuditDays", "30")]
    [InlineData("Platform:Retention:AuditDays", "3650")]
    [InlineData("Platform:Retention:AuditEntries", "1000")]
    [InlineData("Platform:Retention:AuditEntries", "1000000")]
    [InlineData("Platform:Retention:DeadTokenDays", "1")]
    [InlineData("Platform:Retention:DeadTokenDays", "365")]
    public async Task Settings_at_the_ends_of_their_range_are_taken(string key, string value)
    {
        _factory.Settings[key] = value;

        using var client = _factory.CreateClient();

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health")).StatusCode);
    }
}
