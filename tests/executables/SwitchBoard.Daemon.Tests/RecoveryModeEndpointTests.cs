using System.Net;
using System.Text;
using Microsoft.Data.Sqlite;
using SwitchBoard.Daemon.Endpoints.Platform.Audit;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// The recovery mode switch as the daemon serves it: who may read it and who may set it, what is accepted as a
/// mode, and that the monitor in the same daemon takes a change up.
/// </summary>
public sealed class RecoveryModeEndpointTests : IDisposable
{
    private const string Route = "/v1/network/recovery/mode";

    private readonly DaemonFactory _factory = new();

    public void Dispose() => _factory.Dispose();

    private static HttpContent Mode(string mode) => Json.Body(new { mode });

    private static StringContent Raw(string body) => new(body, Encoding.UTF8, "application/json");

    private static async Task<RecoveryModeDto> ReadModeAsync(HttpClient client) =>
        await (await client.GetAsync(Route)).ReadAsync<RecoveryModeDto>();

    private static async Task<NetworkWatchDto> ReadWatchAsync(HttpClient client) =>
        await (await client.GetAsync("/v1/network")).ReadAsync<NetworkWatchDto>();

    // ---- who may -------------------------------------------------------------------------------------------------

    // SECURITY INVARIANT: under any mode but Off the daemon sends requests of its own. Switching it takes the
    // highest permission, and a permission to steer the engine is not a permission to do this.
    [Fact]
    public async Task The_mode_is_read_by_those_who_may_observe_and_set_only_by_those_who_administer()
    {
        using var nobody = _factory.CreateClient();
        using var observes = await _factory.CreateClientAsync(AccessPermissions.Observe);
        using var controls = await _factory.CreateClientAsync(AccessPermissions.Control);
        using var both = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Control);
        using var administers = await _factory.CreateClientAsync(AccessPermissions.Administer);

        Assert.Equal(HttpStatusCode.Unauthorized, (await nobody.GetAsync(Route)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await observes.GetAsync(Route)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await controls.GetAsync(Route)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await administers.GetAsync(Route)).StatusCode);

        Assert.Equal(HttpStatusCode.Unauthorized, (await nobody.PutAsync(Route, Mode("Watch"))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await observes.PutAsync(Route, Mode("Watch"))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await controls.PutAsync(Route, Mode("Watch"))).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await both.PutAsync(Route, Mode("Watch"))).StatusCode);

        // Nothing that was refused changed anything, or is in the audit trail as something that was asked: it
        // never got as far as the command.
        Assert.Equal(new RecoveryModeDto(RecoveryMode.Off, null), await ReadModeAsync(observes));
        var trail = await (await administers.GetAsync("/v1/platform/audit")).ReadAsync<ListControlAuditResponse>();
        Assert.DoesNotContain(trail.Entries, entry => entry.Action == ControlActionKind.SetRecoveryMode);

        Assert.Equal(HttpStatusCode.OK, (await administers.PutAsync(Route, Mode("Watch"))).StatusCode);
        Assert.Equal(RecoveryMode.Watch, (await ReadModeAsync(observes)).Mode);
    }

    // ---- what it says --------------------------------------------------------------------------------------------

    [Fact]
    public async Task As_it_is_installed_the_mode_is_off_and_was_never_changed()
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);

        var response = await client.GetAsync(Route);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("""{"mode":"Off","changedAt":null}""", await response.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Setting_the_mode_stores_it_and_leaves_an_audit_entry_naming_the_token()
    {
        var issued = await _factory.IssueTokenAsync(AccessPermissions.Observe | AccessPermissions.Administer);
        using var client = _factory.CreateClientWithToken(issued.BearerToken);

        var response = await client.PutAsync(Route, Mode("Watch"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var set = await response.ReadAsync<RecoveryModeDto>();
        Assert.Equal(RecoveryMode.Watch, set.Mode);
        Assert.NotNull(set.ChangedAt);
        Assert.InRange(_factory.Time.GetUtcNow() - set.ChangedAt.Value, TimeSpan.Zero, TimeSpan.FromMilliseconds(1));
        Assert.Contains("\"mode\":\"Watch\"", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);

        // The answer is what is stored, so the next reading says the same.
        Assert.Equal(set, await ReadModeAsync(client));

        var audit = await (await client.GetAsync("/v1/platform/audit")).ReadAsync<ListControlAuditResponse>();
        var entry = audit.Entries[0];
        Assert.Equal(ControlActionKind.SetRecoveryMode, entry.Action);
        Assert.Equal(ControlOutcome.Succeeded, entry.Outcome);
        Assert.Equal(ActorKind.AccessToken, entry.Actor.Kind);
        Assert.Equal(issued.Token.Id, entry.Actor.TokenId);
        Assert.Equal("recovery mode", entry.Target);
        Assert.Equal("Off", entry.PreviousValue);
        Assert.Equal("Watch", entry.RequestedValue);
    }

    [Fact]
    public async Task Setting_the_mode_it_has_changes_nothing_and_is_still_in_the_audit_trail()
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);
        var first = await (await client.PutAsync(Route, Mode("Watch"))).ReadAsync<RecoveryModeDto>();
        _factory.Time.Advance(TimeSpan.FromMinutes(3));

        var again = await client.PutAsync(Route, Mode("Watch"));

        Assert.Equal(HttpStatusCode.OK, again.StatusCode);
        Assert.Equal(first, await again.ReadAsync<RecoveryModeDto>());
        var audit = await (await client.GetAsync("/v1/platform/audit")).ReadAsync<ListControlAuditResponse>();
        Assert.Equal(
            [("Watch", "Watch"), ("Off", "Watch")],
            audit.Entries.Where(entry => entry.Action == ControlActionKind.SetRecoveryMode).Select(entry => (entry.PreviousValue!, entry.RequestedValue!)));
    }

    // SECURITY INVARIANT: a mode is set by its name, exactly as it is written, and by nothing else. Everything
    // here is something a lenient reading would take for a mode.
    [Theory]
    [InlineData("""{"mode":"Automatic"}""")]
    [InlineData("""{"mode":"watch"}""")]
    [InlineData("""{"mode":"WATCH"}""")]
    [InlineData("""{"mode":" Watch"}""")]
    [InlineData("""{"mode":"Off, Watch"}""")]
    [InlineData("""{"mode":"Off,Watch"}""")]
    [InlineData("""{"mode":"1"}""")]
    [InlineData("""{"mode":1}""")]
    [InlineData("""{"mode":7}""")]
    [InlineData("""{"mode":true}""")]
    [InlineData("""{"mode":""}""")]
    [InlineData("""{"mode":null}""")]
    [InlineData("""{"mode":["Watch"]}""")]
    [InlineData("""{}""")]
    [InlineData("""{"Mode":"Nothing"}""")]
    [InlineData("""{"mode":"Off","mode":"Watch"}""")]
    [InlineData("""{"mode":"Watch","mode":"Watch"}""")]
    [InlineData("""{"mode":"Watch","Mode":"Watch"}""")]
    public async Task What_is_not_the_name_of_a_mode_is_refused_and_changes_nothing(string body)
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);
        using var content = Raw(body);

        var response = await client.PutAsync(Route, content);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(new RecoveryModeDto(RecoveryMode.Off, null), await ReadModeAsync(client));
        Assert.Equal(RecoveryMode.Off, (await ReadWatchAsync(client)).RecoveryMode);
    }

    // SECURITY INVARIANT: what a request's body says is taken from the body alone. A mode in the address
    // neither replaces the one in the body nor stands in for one that is not there: a request then cannot say
    // one thing where it is read and do another.
    [Theory]
    [InlineData("?mode=Watch", """{"mode":"Off"}""", HttpStatusCode.OK)]
    [InlineData("?Mode=Watch", """{"mode":"Off"}""", HttpStatusCode.OK)]
    [InlineData("?mode=Watch&mode=Watch", """{"mode":"Off"}""", HttpStatusCode.OK)]
    [InlineData("?mode=Watch", """{}""", HttpStatusCode.BadRequest)]
    [InlineData("?mode=Watch", """{"mode":"Automatic"}""", HttpStatusCode.BadRequest)]
    [InlineData("?mode=Watch", """{"mode":null}""", HttpStatusCode.BadRequest)]
    public async Task A_mode_in_the_address_is_not_the_mode_that_is_set(string query, string body, HttpStatusCode expected)
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);
        using var content = Raw(body);

        var response = await client.PutAsync(Route + query, content);

        Assert.Equal(expected, response.StatusCode);
        Assert.Equal(RecoveryMode.Off, (await ReadModeAsync(client)).Mode);
        Assert.Equal(RecoveryMode.Off, (await ReadWatchAsync(client)).RecoveryMode);
    }

    [Fact]
    public async Task A_mode_sent_as_a_form_is_not_a_mode()
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);
        using var form = new FormUrlEncodedContent([KeyValuePair.Create("mode", "Watch")]);

        var response = await client.PutAsync(Route, form);

        Assert.NotEqual(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(RecoveryMode.Off, (await ReadModeAsync(client)).Mode);
    }

    [Theory]
    [InlineData("Off")]
    [InlineData("Watch")]
    public async Task Every_mode_there_is_can_be_set_by_its_name(string name)
    {
        Assert.Equal(["Off", "Watch"], Enum.GetNames<RecoveryMode>());
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);

        var response = await client.PutAsync(Route, Mode(name));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(name, (await response.ReadAsync<RecoveryModeDto>()).Mode.ToString());
    }

    // ---- the monitor takes it up ---------------------------------------------------------------------------------

    [Fact]
    public async Task Set_by_the_call_the_monitor_in_the_same_daemon_takes_it_up_without_waiting()
    {
        var probe = new Probe(ProbeKind.EngineController);
        _factory.Probes.Add(probe);
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);
        Assert.Equal(RecoveryMode.Off, (await ReadWatchAsync(client)).RecoveryMode);

        // The clock does not move: the monitor is told, and does not wait until it next reads the store.
        await client.PutAsync(Route, Mode("Watch"));
        await SoonAsync(async () => (await ReadWatchAsync(client)).RecoveryMode == RecoveryMode.Watch, "the monitor watches");
        await UntilAsync(async () => probe.Asked > 0 && (await ReadWatchAsync(client)).Diagnosis is not null, "it asks and comes to a diagnosis");

        // Switched off, again without the clock moving, it asks nothing more, and what it knew is gone.
        await client.PutAsync(Route, Mode("Off"));
        await SoonAsync(async () => (await ReadWatchAsync(client)).RecoveryMode == RecoveryMode.Off, "the monitor is off");
        var asked = probe.Asked;
        for (var step = 0; step < 30; step++)
        {
            _factory.Time.Advance(TimeSpan.FromSeconds(1));
            await Task.Delay(TimeSpan.FromMilliseconds(2));
        }

        var off = await ReadWatchAsync(client);
        Assert.Equal(asked, probe.Asked);
        Assert.Null(off.Diagnosis);
        Assert.Empty(off.Recent);
        Assert.All(off.Signals, signal => Assert.Equal(SignalReading.NotAsked, signal.Reading));
    }

    // The command runs as another program: it writes the store, and nothing tells the daemon. The row is
    // written here as the command writes it. The daemon finds it when it next reads the store, and not before.
    [Fact]
    public async Task Set_by_another_program_the_daemon_finds_it_when_it_reads_the_store_again()
    {
        var probe = new Probe(ProbeKind.EngineController);
        _factory.Probes.Add(probe);
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        Assert.Equal(RecoveryMode.Off, (await ReadWatchAsync(client)).RecoveryMode);

        await WriteStoreAsync((int)RecoveryMode.Watch);
        await Task.Delay(TimeSpan.FromMilliseconds(200));
        Assert.Equal(RecoveryMode.Off, (await ReadWatchAsync(client)).RecoveryMode);
        Assert.Equal(RecoveryMode.Watch, (await ReadModeAsync(client)).Mode);

        // Within the five seconds it reads the store by, and a second for the turn in which it does.
        var steps = await UntilAsync(async () => (await ReadWatchAsync(client)).RecoveryMode == RecoveryMode.Watch, "the daemon reads the store again");
        Assert.InRange(steps, 1, 6);
        await UntilAsync(() => Task.FromResult(probe.Asked > 0), "it asks");

        // SECURITY INVARIANT: what is stored is input. A number that is no mode, written around the command,
        // switches the monitor off.
        await WriteStoreAsync(7);
        steps = await UntilAsync(async () => (await ReadWatchAsync(client)).RecoveryMode == RecoveryMode.Off, "the daemon reads the store again");
        Assert.InRange(steps, 1, 6);
        Assert.Equal(RecoveryMode.Off, (await ReadModeAsync(client)).Mode);
    }

    private async Task WriteStoreAsync(int mode)
    {
        await using var connection = new SqliteConnection($"Data Source={_factory.DatabasePath}");
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO network_recovery_policy (id, mode, changed_at) VALUES (1, $mode, NULL) ON CONFLICT (id) DO UPDATE SET mode = excluded.mode";
        command.Parameters.AddWithValue("$mode", mode);
        Assert.Equal(1, await command.ExecuteNonQueryAsync());
    }

    // Waits for something that happens without the clock moving.
    private static async Task SoonAsync(Func<Task<bool>> holds, string what)
    {
        for (var attempt = 0; attempt < 2000; attempt++)
        {
            if (await holds())
            {
                return;
            }

            await Task.Delay(TimeSpan.FromMilliseconds(5));
        }

        throw new Xunit.Sdk.XunitException($"It never came about that {what}.");
    }

    // The clock is the test's, so what waits on it only gets on when the test moves it. Answers with how many
    // seconds it was moved. After each second the daemon is given a moment of real time to act on it, and is
    // asked more than once, so that a second of the clock is not counted for what the daemon had not got to yet.
    private async Task<int> UntilAsync(Func<Task<bool>> holds, string what)
    {
        for (var step = 1; step <= 600; step++)
        {
            _factory.Time.Advance(TimeSpan.FromSeconds(1));
            for (var look = 0; look < 40; look++)
            {
                if (await holds())
                {
                    return step;
                }

                await Task.Delay(TimeSpan.FromMilliseconds(5));
            }
        }

        throw new Xunit.Sdk.XunitException($"It never came about that {what}.");
    }

    private sealed class Probe(ProbeKind kind) : INetworkProbe
    {
        private int _asked;

        public int Asked => Volatile.Read(ref _asked);

        public ProbeKind Kind => kind;

        public Task<ProbeReply> AskAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _asked);
            return Task.FromResult(ProbeReply.Yes);
        }
    }
}
