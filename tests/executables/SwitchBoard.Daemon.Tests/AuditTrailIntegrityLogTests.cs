using System.Net;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.DependencyInjection;
using Serilog.Core;
using Serilog.Events;
using SwitchBoard.Daemon.Endpoints.Platform.Audit;
using SwitchBoard.Platform.Contracts.Access;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// What a trail that does not verify costs the daemon's log, read from the log the daemon really writes: one
/// line, an error, with the place and the kind, and no more until what is found changes.
/// </summary>
[Collection(DaemonLogCollection.Name)]
public sealed class AuditTrailIntegrityLogTests : IDisposable
{
    private const AccessPermissions All = AccessPermissions.Observe | AccessPermissions.Control | AccessPermissions.Administer;
    private const string Verification = "SwitchBoard.Platform.Application.Audit.RefreshAuditIntegrity";

    private readonly LogCapture _log = new();
    private readonly DaemonFactory _factory = new();

    public AuditTrailIntegrityLogTests() => _factory.Watchers.Add(services => services.AddSingleton<ILogEventSink>(_log));

    public void Dispose() => _factory.Dispose();

    private static Task<HttpResponseMessage> SelectAsync(HttpClient client, string proxy) =>
        client.PutAsync("/v1/network/routing/proxy-groups/Exit/selection", Json.Body(new { proxy }));

    private IReadOnlyList<LoggedLine> SaidOfTheTrail => [.. _log.Lines.Where(line => line.Source == Verification)];

    /// <summary>Lets a day go by on the daemon's clock, and waits until the daemon has verified the trail again.</summary>
    private async Task<ListControlAuditResponse> ADayOnAsync(HttpClient client)
    {
        var now = _factory.Time.GetUtcNow();
        _factory.Time.Advance(TimeSpan.FromDays(1));
        for (var step = 1; step <= 1000; step++)
        {
            var trail = await (await client.GetAsync("/v1/platform/audit")).ReadAsync<ListControlAuditResponse>();
            if (trail.Integrity is { } found && found.AsOf > now)
            {
                // A moment more, for a line that should not come.
                await Task.Delay(TimeSpan.FromMilliseconds(200));
                return trail;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(20));
            if (step % 50 == 0)
            {
                _factory.Time.Advance(TimeSpan.FromDays(1));
            }
        }

        throw new Xunit.Sdk.XunitException("The daemon never verified the trail again.");
    }

    private async Task ByHandAsync(string sql)
    {
        await using var connection = new SqliteConnection($"Data Source={_factory.DatabasePath}");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        Assert.Equal(1, await command.ExecuteNonQueryAsync());
    }

    // SECURITY INVARIANT: a trail that does not verify is logged once as an error, with the place and the kind,
    // and again only when what is found changes. The daemon verifies every day; a line a day would bury the
    // first, and no line would leave it to whoever happens to read the trail.
    [Fact]
    public async Task A_trail_that_does_not_verify_is_in_the_log_once_as_an_error_and_again_only_when_it_changes()
    {
        using var client = await _factory.CreateClientAsync(All);
        foreach (var proxy in new[] { "seattle", "DIRECT", "tokyo", "seattle" })
        {
            await SelectAsync(client, proxy);
        }

        // Intact, as it started and a day on: nothing is said of the trail.
        Assert.True((await ADayOnAsync(client)).Integrity!.Intact);
        Assert.Empty(SaidOfTheTrail);

        await ByHandAsync("UPDATE control_audit_entries SET requested_value = 'paris' WHERE sequence = 4");
        Assert.False((await ADayOnAsync(client)).Integrity!.Intact);

        Assert.Equal(
            new LoggedLine(
                LogEventLevel.Error,
                Verification,
                "The audit trail does not verify. The first break is at entry 4, and is of the kind Altered: what the entry says does not match the link it carries. "
                + "The 3 entries before it follow from each other; what the trail holds from that entry on is not vouched for. Entries go on being recorded."),
            Assert.Single(SaidOfTheTrail));

        // Two more days, with more recorded meanwhile: the same finding, and not another line.
        await SelectAsync(client, "DIRECT");
        await ADayOnAsync(client);
        Assert.False((await ADayOnAsync(client)).Integrity!.Intact);
        Assert.Single(SaidOfTheTrail);

        // An earlier entry taken out: what is found has changed, and is said, once.
        await ByHandAsync("DELETE FROM control_audit_entries WHERE sequence = 2");
        await ADayOnAsync(client);
        await ADayOnAsync(client);

        Assert.Equal(2, SaidOfTheTrail.Count);
        Assert.Equal(LogEventLevel.Error, SaidOfTheTrail[1].Level);
        Assert.StartsWith("The audit trail does not verify. The first break is at entry 2, and is of the kind Removed: the number is missing from the trail.", SaidOfTheTrail[1].Text, StringComparison.Ordinal);

        // And the daemon is up, as it was all along.
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health")).StatusCode);
    }
}
