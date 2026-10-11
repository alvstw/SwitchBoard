using System.Net;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using SwitchBoard.Daemon.Endpoints.Platform.Audit;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// The audit trail's chain as a caller of the daemon meets it: the `integrity` the trail answers with, which is
/// what the daemon's own verification found, as it started and then once a day by its own clock; and that a
/// trail which does not verify is answered as such and stops nothing.
/// </summary>
public sealed class AuditTrailIntegrityTests : IDisposable
{
    private const AccessPermissions All = AccessPermissions.Observe | AccessPermissions.Control | AccessPermissions.Administer;

    // A factory per test: each moves the daemon's clock, and some write its store around it.
    private readonly DaemonFactory _factory = new();

    public void Dispose() => _factory.Dispose();

    private static Task<HttpResponseMessage> SelectAsync(HttpClient client, string proxy) =>
        client.PutAsync("/v1/network/routing/proxy-groups/Exit/selection", Json.Body(new { proxy }));

    private static async Task<(ListControlAuditResponse Trail, JsonElement Answer)> TrailAsync(HttpClient client, string query = "")
    {
        var response = await client.GetAsync($"/v1/platform/audit{query}");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var answer = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        return (await response.ReadAsync<ListControlAuditResponse>(), answer.RootElement.Clone());
    }

    // The daemon verifies in the step that trims, on a thread of its own, a day after the step before ended. The
    // clock is the test's; a test that moved it before the daemon had begun to wait would wait for ever, so
    // where a day more changes nothing the clock is moved on by one now and then.
    private async Task<(ListControlAuditResponse Trail, JsonElement Answer)> UntilAsync(HttpClient client, Func<AuditIntegrityDto, bool> holds)
    {
        for (var step = 1; step <= 1000; step++)
        {
            var answered = await TrailAsync(client);
            if (answered.Trail.Integrity is { } found && holds(found))
            {
                return answered;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(20));
            if (step % 50 == 0)
            {
                _factory.Time.Advance(TimeSpan.FromDays(1));
            }
        }

        throw new Xunit.Sdk.XunitException("The daemon never verified the trail again.");
    }

    /// <summary>The next verification after now: a day on, by the daemon's clock.</summary>
    private Task<(ListControlAuditResponse Trail, JsonElement Answer)> ADayOnAsync(HttpClient client)
    {
        var now = _factory.Time.GetUtcNow();
        _factory.Time.Advance(TimeSpan.FromDays(1));
        return UntilAsync(client, found => found.AsOf > now);
    }

    private async Task ByHandAsync(string sql)
    {
        await using var connection = new SqliteConnection($"Data Source={_factory.DatabasePath}");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        Assert.Equal(1, await command.ExecuteNonQueryAsync());
    }

    // What a dashboard, or a script, reads: an object beside the three values the trail answered with before,
    // with these names and these kinds of value.
    [Fact]
    public async Task The_trail_answers_with_what_the_daemons_last_verification_found()
    {
        using var client = await _factory.CreateClientAsync(All);
        await SelectAsync(client, "seattle");
        var started = _factory.Time.GetUtcNow();

        // The daemon verified as it started; whether before or after these two entries were recorded is its
        // own timing. A day on, it verifies again, and both are there.
        var (trail, answer) = await ADayOnAsync(client);

        Assert.Equal(["entries", "dropped", "oldestKeptAt", "integrity"], answer.EnumerateObject().Select(property => property.Name));
        var integrity = answer.GetProperty("integrity");
        Assert.Equal(["intact", "asOf", "entriesChecked", "firstBreak"], integrity.EnumerateObject().Select(property => property.Name));
        Assert.Equal(
            (JsonValueKind.True, 2L, JsonValueKind.Null),
            (integrity.GetProperty("intact").ValueKind, integrity.GetProperty("entriesChecked").GetInt64(), integrity.GetProperty("firstBreak").ValueKind));

        // It is as of the daemon's clock when it verified: a whole number of days after it started.
        var asOf = integrity.GetProperty("asOf").GetDateTimeOffset();
        Assert.True(asOf > started && (asOf - started).Ticks % TimeSpan.TicksPerDay == 0, $"{started:O} then {asOf:O}");
        Assert.Equal(new AuditIntegrityDto(Intact: true, asOf, EntriesChecked: 2, FirstBreak: null), trail.Integrity);

        // The three values the trail answered with before are as they were.
        Assert.Equal((2, 0L, trail.Entries[^1].OccurredAt), (trail.Entries.Count, trail.Dropped, trail.OldestKeptAt!.Value));
    }

    // The trail is asked for every few seconds, and a walk reads every entry it holds. So the daemon answers
    // from its last verification, as old as that says, and does not verify for an answer.
    [Fact]
    public async Task The_daemon_answers_from_its_last_verification_and_does_not_verify_for_an_answer()
    {
        using var client = await _factory.CreateClientAsync(All);
        await SelectAsync(client, "seattle");
        var verified = (await ADayOnAsync(client)).Trail.Integrity!;
        Assert.Equal(2, verified.EntriesChecked);

        foreach (var proxy in new[] { "DIRECT", "tokyo", "seattle" })
        {
            await SelectAsync(client, proxy);
        }

        var first = (await TrailAsync(client)).Trail;
        var second = (await TrailAsync(client, "?limit=1")).Trail;

        Assert.Equal((5, 1), (first.Entries.Count, second.Entries.Count));
        Assert.Equal(verified, first.Integrity);
        Assert.Equal(verified, second.Integrity);

        // A day on it has verified again, and says so.
        var next = (await ADayOnAsync(client)).Trail.Integrity!;
        Assert.Equal((true, 5L), (next.Intact, next.EntriesChecked));
        Assert.True(next.AsOf > verified.AsOf);
    }

    public static TheoryData<string, long, long, string> Breaks => new()
    {
        { "UPDATE control_audit_entries SET requested_value = 'paris' WHERE sequence = 3", 2, 3, "Altered" },
        { "UPDATE control_audit_entries SET outcome = 2 WHERE sequence = 5", 4, 5, "Altered" },
        { "DELETE FROM control_audit_entries WHERE sequence = 2", 1, 2, "Removed" },
        { "DELETE FROM control_audit_entries WHERE sequence = 5", 4, 5, "Removed" },
        { "UPDATE control_audit_entries SET link = (SELECT link FROM control_audit_entries WHERE sequence = 2) WHERE sequence = 4", 3, 4, "ReorderedOrReplaced" },
        { "UPDATE control_audit_entries SET link = randomblob(32) WHERE sequence = 1", 0, 1, "ReorderedOrReplaced" },
    };

    // SECURITY INVARIANT: a trail that does not verify is evidence, not an outage. The daemon says where the
    // first break is and of what kind, and goes on serving, recording, and answering with the trail.
    [Theory]
    [MemberData(nameof(Breaks))]
    public async Task A_trail_that_does_not_verify_is_answered_with_the_place_and_the_kind_and_stops_nothing(string writtenAroundTheDaemon, long entriesChecked, long sequence, string kind)
    {
        using var client = await _factory.CreateClientAsync(All);
        foreach (var proxy in new[] { "seattle", "DIRECT", "tokyo", "seattle" })
        {
            await SelectAsync(client, proxy);
        }

        Assert.Equal((true, 5L), ((await ADayOnAsync(client)).Trail.Integrity!.Intact, (await TrailAsync(client)).Trail.Integrity!.EntriesChecked));

        await ByHandAsync(writtenAroundTheDaemon);
        var (trail, answer) = await ADayOnAsync(client);

        var integrity = answer.GetProperty("integrity");
        Assert.Equal(["intact", "asOf", "entriesChecked", "firstBreak"], integrity.EnumerateObject().Select(property => property.Name));
        Assert.Equal(["sequence", "kind"], integrity.GetProperty("firstBreak").EnumerateObject().Select(property => property.Name));
        Assert.Equal(
            (JsonValueKind.False, entriesChecked, sequence, kind),
            (
                integrity.GetProperty("intact").ValueKind,
                integrity.GetProperty("entriesChecked").GetInt64(),
                integrity.GetProperty("firstBreak").GetProperty("sequence").GetInt64(),
                integrity.GetProperty("firstBreak").GetProperty("kind").GetString()));
        Assert.Equal(new AuditBreakDto(sequence, Enum.Parse<AuditBreakKind>(kind)), trail.Integrity!.FirstBreak);

        // Nothing is stopped by it: the daemon is up, a control action is taken and is recorded, and the trail
        // is read.
        var before = trail.Entries.Count;
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SelectAsync(client, "DIRECT")).StatusCode);
        var after = (await TrailAsync(client)).Trail;
        Assert.Equal(before + 1, after.Entries.Count);
        Assert.Equal(("DIRECT", ControlOutcome.Succeeded), (after.Entries[0].RequestedValue, after.Entries[0].Outcome));
        Assert.Equal(trail.Integrity, after.Integrity);
    }
}
