using System.Net;
using SwitchBoard.Daemon.Endpoints.Platform.Audit;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Daemon.Tests;

public sealed class NetworkWatchEndpointTests : IDisposable
{
    // A factory per test: each starts the daemon with its own settings and probes.
    private readonly DaemonFactory _factory = new();

    public void Dispose() => _factory.Dispose();

    [Fact]
    public async Task What_the_monitor_knows_is_for_those_who_may_observe()
    {
        using var nobody = _factory.CreateClient();
        using var controls = await _factory.CreateClientAsync(AccessPermissions.Control);
        using var administers = await _factory.CreateClientAsync(AccessPermissions.Administer);
        using var observes = await _factory.CreateClientAsync(AccessPermissions.Observe);

        Assert.Equal(HttpStatusCode.Unauthorized, (await nobody.GetAsync("/v1/network")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await controls.GetAsync("/v1/network")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await administers.GetAsync("/v1/network")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await observes.GetAsync("/v1/network")).StatusCode);
    }

    // Nothing is asked by being installed. Until someone switches the monitor on, the daemon says that it is
    // off, and no probe is ever asked.
    [Fact]
    public async Task As_it_is_installed_the_monitor_is_off_and_says_so()
    {
        var probe = new Probe(ProbeKind.EngineController, () => ProbeReply.Yes);
        _factory.Probes.Add(probe);
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);

        _factory.Time.Advance(TimeSpan.FromMinutes(5));
        var response = await client.GetAsync("/v1/network");

        var watch = await response.ReadAsync<NetworkWatchDto>();
        Assert.Equal(RecoveryMode.Off, watch.RecoveryMode);
        Assert.Null(watch.Diagnosis);
        Assert.Null(watch.WouldFollow);
        Assert.Empty(watch.Recent);
        Assert.Equal(Enum.GetValues<ProbeKind>().Order(), watch.Signals.Select(signal => signal.Probe));
        Assert.All(watch.Signals, signal => Assert.Equal(SignalReading.NotAsked, signal.Reading));
        Assert.Contains("\"recoveryMode\":\"Off\"", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.Equal(0, probe.Asked);
    }

    // SECURITY INVARIANT: whether the monitor asks anything is not a setting. A value left in the daemon's
    // environment from when it was one switches nothing on, and does not stop the daemon from starting.
    [Theory]
    [InlineData("Watch")]
    [InlineData("Act")]
    public async Task A_setting_left_from_when_the_mode_was_one_switches_nothing_on(string left)
    {
        _factory.Settings["Network:Monitor:RecoveryMode"] = left;
        var probe = new Probe(ProbeKind.EngineController, () => ProbeReply.Yes);
        _factory.Probes.Add(probe);
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);

        for (var step = 0; step < 30; step++)
        {
            _factory.Time.Advance(TimeSpan.FromSeconds(1));
            await Task.Delay(TimeSpan.FromMilliseconds(2));
        }

        Assert.Equal(RecoveryMode.Off, (await (await client.GetAsync("/v1/network")).ReadAsync<NetworkWatchDto>()).RecoveryMode);
        Assert.Equal(RecoveryMode.Off, (await (await client.GetAsync("/v1/network/recovery/mode")).ReadAsync<RecoveryModeDto>()).Mode);
        Assert.Equal(0, probe.Asked);
    }

    [Fact]
    public async Task Switched_on_it_watches_with_the_daemon_and_answers_with_the_diagnosis_and_what_it_was_made_from()
    {
        var probes = new[] { ProbeKind.EngineController, ProbeKind.EngineTunnel, ProbeKind.ExitSelected, ProbeKind.ClientProxy }
            .Select(kind => new Probe(kind, () => ProbeReply.Yes))
            .ToList();
        _factory.Probes.AddRange(probes);
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        using var administers = await _factory.CreateClientAsync(AccessPermissions.Administer);
        await SwitchOnAsync(administers);

        var (watch, body) = await UntilAsync(client, answer => answer.Diagnosis == Diagnosis.Online);

        Assert.Equal(RecoveryMode.Watch, watch.RecoveryMode);
        Assert.Equal(FollowUp.Nothing, watch.WouldFollow);
        Assert.Equal(NetworkState.NotAsked, watch.Network);
        Assert.NotNull(watch.Since);
        Assert.All(probes, probe => Assert.Equal(SignalReading.Up, watch.Signals.Single(signal => signal.Probe == probe.Kind).Reading));
        Assert.Equal(SignalReading.NotAsked, watch.Signals.Single(signal => signal.Probe == ProbeKind.GuardEffect).Reading);

        // Newest first, and each change carries the signals it was made from.
        Assert.Equal(Diagnosis.Online, watch.Recent[0].Diagnosis);
        Assert.Equal(Diagnosis.Unclear, watch.Recent[^1].Diagnosis);
        Assert.Null(watch.Recent[^1].Previous);
        Assert.All(watch.Recent, change => Assert.Equal(Enum.GetValues<ProbeKind>().Length, change.Signals.Count));

        // Names, not numbers: a person and a program read the same answer.
        Assert.Contains("\"recoveryMode\":\"Watch\"", body, StringComparison.Ordinal);
        Assert.Contains("\"diagnosis\":\"Online\"", body, StringComparison.Ordinal);
        Assert.Contains("\"wouldFollow\":\"Nothing\"", body, StringComparison.Ordinal);
        Assert.Contains("{\"probe\":\"EngineController\",\"reading\":\"Up\"", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_fault_is_shown_with_what_it_would_call_for_and_nothing_is_done_to_the_engine()
    {
        _factory.Probes.Add(new Probe(ProbeKind.EngineController, () => ProbeReply.No));
        _factory.Probes.Add(new Probe(ProbeKind.ExitSelected, () => ProbeReply.Yes));
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);
        await SwitchOnAsync(client);

        var (watch, _) = await UntilAsync(client, answer => answer.Diagnosis == Diagnosis.EngineDown);

        Assert.Equal(FollowUp.Recovery, watch.WouldFollow);
        var controller = watch.Signals.Single(signal => signal.Probe == ProbeKind.EngineController);
        Assert.Equal(SignalReading.Down, controller.Reading);
        Assert.True(controller.FailingForSeconds >= 10);

        // Watch before acting: the engine was sent nothing, and the audit trail holds what this test did, its
        // token and its switching the monitor on, and nothing the monitor did.
        Assert.Empty(_factory.Engine.Applied);
        var audit = await (await client.GetAsync("/v1/platform/audit")).ReadAsync<ListControlAuditResponse>();
        Assert.Equal([ControlActionKind.SetRecoveryMode, ControlActionKind.IssueAccessToken], audit.Entries.Select(entry => entry.Action));
    }

    // SECURITY INVARIANT: a probe never sends a request in the clear to another machine. A page that would be
    // is refused before the daemon serves anything, not when the first probe is due.
    [Theory]
    [InlineData("Network:Monitor:Pages:0", "http://example.test/generate_204")]
    [InlineData("Network:Monitor:Pages:0", "https://user:secret@example.test/")]
    [InlineData("Network:Monitor:PageDeadlineSeconds", "0")]
    public void Settings_the_monitor_refuses_stop_the_daemon_from_starting(string key, string value)
    {
        _factory.Settings[key] = value;

        var refused = Assert.ThrowsAny<Exception>(() => _factory.CreateClient());

        Assert.Contains("Network:Monitor", refused.ToString(), StringComparison.Ordinal);
    }

    // Switched on as an administrator does it, by the call.
    private static async Task SwitchOnAsync(HttpClient administers)
    {
        var response = await administers.PutAsync("/v1/network/recovery/mode", Json.Body(new { mode = "Watch" }));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    // The clock is the test's, so the monitor only gets on when the test moves it.
    private async Task<(NetworkWatchDto Watch, string Body)> UntilAsync(HttpClient client, Func<NetworkWatchDto, bool> holds)
    {
        for (var step = 0; step < 600; step++)
        {
            _factory.Time.Advance(TimeSpan.FromSeconds(1));
            var response = await client.GetAsync("/v1/network");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var watch = await response.ReadAsync<NetworkWatchDto>();
            if (holds(watch))
            {
                return (watch, await response.Content.ReadAsStringAsync());
            }

            await Task.Delay(TimeSpan.FromMilliseconds(2));
        }

        throw new Xunit.Sdk.XunitException("The monitor never got there.");
    }

    private sealed class Probe(ProbeKind kind, Func<ProbeReply> reply) : INetworkProbe
    {
        private int _asked;

        public int Asked => Volatile.Read(ref _asked);

        public ProbeKind Kind => kind;

        public Task<ProbeReply> AskAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _asked);
            return Task.FromResult(reply());
        }
    }
}
