using System.Globalization;
using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Serilog.Core;
using SwitchBoard.Daemon.Endpoints.Platform.Audit;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Platform.Contracts.Access;
using SwitchBoard.Platform.Contracts.Audit;

namespace SwitchBoard.Daemon.Tests;

/// <summary>
/// <c>GET /v1/network/routes</c> on the real daemon, with a made-up Mac behind it: who may ask, what the answer
/// looks like, when the daemon reads, and what of it reaches the daemon's log, which is read from the log the
/// daemon really writes.
/// </summary>
[Collection(DaemonLogCollection.Name)]
public sealed class RoutesEndpointTests : IDisposable
{
    private const string Route = "/v1/network/routes";
    private const string Record = "SwitchBoard.Network.Application.Connectivity.RouteRecord";

    /// <summary>What only the made-up Mac's routes hold, which must be in no line of the daemon's log, whoever wrote it.</summary>
    private static readonly string[] WhatWasRead = ["192.168.20", "203.0.113", "198.51.100", "198.18.0", "02:11:22", "33:44", "en0", "utun8"];

    /// <summary>What a route can hold besides, which must be in no line this feature writes.</summary>
    private static readonly string[] WhatARouteHolds = [.. WhatWasRead, "192.168", "127.0.0", "0.0.0.0", "utun", "lo0", "/24", "/8"];

    private static readonly TimeSpan HalfAMinute = TimeSpan.FromSeconds(RouteConsts.ReadEverySeconds);

    // A factory per test: each starts the daemon with its own Mac, and with a clock that can be asked what
    // waits on it.
    private readonly LogCapture _log = new();
    private readonly WatchedClock _clock = new(DateTimeOffset.UtcNow);
    private readonly DaemonFactory _factory;

    public RoutesEndpointTests()
    {
        _factory = new DaemonFactory { Time = _clock };
        _factory.Watchers.Add(services => services.AddSingleton<ILogEventSink>(_log));
    }

    public void Dispose() => _factory.Dispose();

    private FakeRoutes Routes => _factory.Routes;

    // The daemon reads as it starts, on its own thread. What a test waits for is something the daemon does,
    // never some real time going by: the limit is only there to end a test that would otherwise never end.
    private static async Task UntilAsync(Func<bool> holds)
    {
        for (var waited = 0; !holds() && waited < 60_000; waited += 2)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(2));
        }

        Assert.True(holds(), "What was waited for did not happen.");
    }

    private static async Task<RoutesDto> AskAsync(HttpClient client) => await (await client.GetAsync(Route)).ReadAsync<RoutesDto>();

    // The daemon's clock is the test's, and the reader waits on it. The reader starts its wait of half a minute
    // once a reading is kept and said, and nothing else in this daemon waits that long: it asks no probe. The
    // clock is moved only once that wait is on it, which the clock is asked. A test that let a moment of real
    // time go by and then moved the clock failed on a busy machine: the wait began after the move, and ended
    // half a minute later than the test meant.
    private Task TheReaderWaitsAsync() => UntilAsync(() => _clock.Waiting(HalfAMinute) == 1);

    /// <summary>
    /// Lets half a minute go by on the daemon's clock, and waits for the reading that follows: until it is
    /// kept, said, and the reader waits for the next.
    /// </summary>
    private async Task<RoutesDto> HalfAMinuteOnAsync(HttpClient client)
    {
        await TheReaderWaitsAsync();
        var asked = Routes.Asked;
        var before = (await AskAsync(client)).AsOf;

        // The move ends the wait that is on the clock, within this call. A wait of half a minute that is on
        // the clock after it is therefore the next one, which the reader starts when the reading is done.
        _clock.Advance(HalfAMinute);
        await TheReaderWaitsAsync();

        var answer = await AskAsync(client);
        Assert.Equal(asked + 1, Routes.Asked);
        Assert.NotEqual(before, answer.AsOf);
        return answer;
    }

    // SECURITY INVARIANT: no test of the daemon reads the Mac it runs on by accident. The daemon under test has
    // the made-up source and no other, the made-up word of the engine on its tunnel, and is told which macOS it
    // runs on: the real ones are taken out before it starts.
    [Fact]
    public void The_daemon_under_test_reads_a_made_up_mac_and_no_other()
    {
        var services = _factory.Services;

        Assert.Same(Routes, Assert.Single(services.GetServices<IRouteSource>()));
        Assert.Same(Routes, Assert.Single(services.GetServices<IRunningSystem>()));
        Assert.Same(Routes, Assert.Single(services.GetServices<IEngineFacts>()));
    }

    [Fact]
    public async Task Routes_are_for_those_who_may_observe()
    {
        using var nobody = _factory.CreateClient();
        using var controls = await _factory.CreateClientAsync(AccessPermissions.Control);
        using var administers = await _factory.CreateClientAsync(AccessPermissions.Administer);
        using var observes = await _factory.CreateClientAsync(AccessPermissions.Observe);
        using var all = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Control | AccessPermissions.Administer);

        Assert.Equal(HttpStatusCode.Unauthorized, (await nobody.GetAsync(Route)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await controls.GetAsync(Route)).StatusCode);

        // Permissions are independent: the highest one alone does not include reading.
        Assert.Equal(HttpStatusCode.Forbidden, (await administers.GetAsync(Route)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await observes.GetAsync(Route)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await all.GetAsync(Route)).StatusCode);
    }

    // It is evidence only. Nothing can be done through it: there is nothing to send it but a question.
    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    [InlineData("PATCH")]
    [InlineData("DELETE")]
    public async Task Routes_are_only_read(string method)
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Control | AccessPermissions.Administer);

        var response = await client.SendAsync(new HttpRequestMessage(new HttpMethod(method), Route) { Content = Json.Body(new { destination = "203.0.113.0", remove = true }) });

        Assert.Contains(response.StatusCode, new[] { HttpStatusCode.MethodNotAllowed, HttpStatusCode.NotFound });
        Assert.Contains((await client.GetAsync($"{Route}/203.0.113.0")).StatusCode, new[] { HttpStatusCode.MethodNotAllowed, HttpStatusCode.NotFound });
    }

    // SECURITY INVARIANT: before the first reading the answer says so. Every check is in it, as not told, and it
    // is never three empty lists, which a page would show as nothing found.
    [Fact]
    public async Task Before_the_first_reading_the_answer_says_so_and_is_not_an_empty_one()
    {
        using var release = new ManualResetEventSlim();
        Routes.Answer = () =>
        {
            release.Wait(TimeSpan.FromSeconds(60));
            return Routes.Reading;
        };
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        await UntilAsync(() => Routes.Asked == 1);

        var response = await client.GetAsync(Route);
        var answer = await response.ReadAsync<RoutesDto>();
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Null(answer.AsOf);
        Assert.Empty(answer.Findings);
        Assert.Empty(answer.InOrder);
        Assert.Equal(Enum.GetValues<RouteCheck>(), answer.CannotBeTold.Select(notTold => notTold.Check));
        Assert.All(answer.CannotBeTold, notTold => Assert.Equal(
            (RouteNotToldReason.NotReadYet, "This Mac's routes have not been read yet. The daemon reads them as it starts and then every 30 seconds."),
            (notTold.Reason, notTold.Because)));
        Assert.Null(answer.Gateway);
        Assert.Empty(answer.Changes);

        // Nothing was read, so it was read on no version, checked or not: only what the source lists is said.
        Assert.Equal((null, "macOS 27.0.1"), (answer.Verified, answer.VerifiedOn));
        Assert.StartsWith(
            "{\"asOf\":null,\"verified\":null,\"verifiedOn\":\"macOS 27.0.1\",\"findings\":[],\"inOrder\":[],\"cannotBeTold\":[{\"check\":\"TunnelHoldsDefault\",\"reason\":\"NotReadYet\",\"because\":\"",
            body,
            StringComparison.Ordinal);
        Assert.EndsWith("\"gateway\":null,\"changes\":[]}", body, StringComparison.Ordinal);

        release.Set();
        await UntilAsync(() => client.GetAsync(Route).GetAwaiter().GetResult().ReadAsync<RoutesDto>().GetAwaiter().GetResult().AsOf is not null);
    }

    [Fact]
    public async Task It_answers_every_check_in_one_of_three_lists_with_the_gateway_and_when()
    {
        Routes.Reading = FakeRoutes.Read(FakeRoutes.BehindTheTunnel());
        Routes.Engine = FakeRoutes.TunnelOn;
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        await UntilAsync(() => Routes.Asked == 1);
        await UntilAsync(() => AskAsync(client).GetAwaiter().GetResult().AsOf is not null);

        var first = await AskAsync(client);

        Assert.Equal(_clock.GetUtcNow(), first.AsOf);
        Assert.Equal((true, "macOS 27.0.1"), (first.Verified, first.VerifiedOn));
        Assert.Empty(first.Findings);
        Assert.Equal(
            [RouteCheck.TunnelHoldsDefault, RouteCheck.AroundTunnel, RouteCheck.PushedByNetwork, RouteCheck.OwnRange],
            first.InOrder.Select(inOrder => inOrder.Check));
        Assert.Equal([(RouteCheck.Gateway, RouteNotToldReason.FirstSeenNow)], first.CannotBeTold.Select(notTold => (notTold.Check, notTold.Reason)));
        Assert.Equal(new GatewayDto("192.168.20.1", "en0", "192.168.20.0/24", "02:11:22:33:44:01", "02:11:22:33:44:01", first.AsOf, HardwareAddressSource.KernelNeighbourEntry), first.Gateway);
        Assert.Empty(first.Changes);

        // Half a minute on the network has been seen before, and the gateway is where it was.
        var second = await HalfAMinuteOnAsync(client);

        Assert.Equal(first.AsOf + TimeSpan.FromSeconds(30), second.AsOf);
        Assert.Equal(Enum.GetValues<RouteCheck>(), second.InOrder.Select(inOrder => inOrder.Check));
        Assert.Empty(second.CannotBeTold);
        Assert.Equal(first.AsOf, second.Gateway!.FirstSeenAt);
    }

    // Names, not numbers, and the same words a page shows: a person and a program read the same answer.
    [Fact]
    public async Task A_finding_says_which_route_and_which_gateway_in_the_answers_own_words()
    {
        Routes.Reading = FakeRoutes.Read(FakeRoutes.BehindTheTunnel());
        Routes.Engine = FakeRoutes.TunnelOn;
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        await UntilAsync(() => AskAsync(client).GetAwaiter().GetResult().AsOf is not null);

        Routes.Reading = FakeRoutes.Read(
            FakeRoutes.BehindTheTunnel("02:11:22:33:44:99", FakeRoutes.Through("203.0.113.0/24", FakeRoutes.Router, FakeRoutes.Link), FakeRoutes.DirectlyOn("198.51.100.0/24", FakeRoutes.Link)),
            FakeRoutes.LeaseWith(("203.0.113.0/24", FakeRoutes.Router)));
        await HalfAMinuteOnAsync(client);

        var response = await client.GetAsync(Route);
        var answer = await response.ReadAsync<RoutesDto>();
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal([RouteCheck.AroundTunnel, RouteCheck.PushedByNetwork, RouteCheck.OwnRange, RouteCheck.Gateway], answer.Findings.Select(finding => finding.Check));
        Assert.Equal([RouteCheck.TunnelHoldsDefault], answer.InOrder.Select(inOrder => inOrder.Check));
        Assert.Empty(answer.CannotBeTold);
        var around = answer.Findings[0];
        Assert.Equal(
            "1 route narrower than the tunnel's leaves by another interface than utun8: 203.0.113.0/24 by en0 through 192.168.20.1. It is for addresses of the Internet, by a link that is no tunnel.",
            around.Seen);
        Assert.Equal(RouteSeverity.Now, around.Severity);
        Assert.Equal(RouteRules.Means(RouteCheck.AroundTunnel, RouteSeverity.Now), around.Means);
        Assert.Equal([new RouteDto("203.0.113.0", 24, "en0", "192.168.20.1")], around.Routes);
        Assert.Equal((0, null), (around.RoutesNotListed, around.Gateway));
        Assert.Equal([new RouteDto("198.51.100.0", 24, "en0", null)], answer.Findings[2].Routes);
        Assert.Equal(new GatewayChangeDto("192.168.20.1", "02:11:22:33:44:99", "02:11:22:33:44:01"), answer.Findings[3].Gateway);
        Assert.Equal("02:11:22:33:44:99", answer.Gateway!.HardwareAddress);
        Assert.Equal("02:11:22:33:44:01", answer.Gateway.HardwareAddressFirstSeen);
        Assert.Equal(
            [
                (RouteChangeKind.FindingAppeared, RouteCheck.AroundTunnel), (RouteChangeKind.FindingAppeared, RouteCheck.PushedByNetwork),
                (RouteChangeKind.FindingAppeared, RouteCheck.OwnRange), (RouteChangeKind.FindingAppeared, RouteCheck.Gateway),
                (RouteChangeKind.GatewayChanged, RouteCheck.Gateway),
            ],
            answer.Changes.Select(change => (change.Kind, change.Check)));

        using var document = JsonDocument.Parse(body);
        Assert.Equal(
            ["asOf", "verified", "verifiedOn", "findings", "inOrder", "cannotBeTold", "gateway", "changes"],
            document.RootElement.EnumerateObject().Select(property => property.Name));
        Assert.Contains("\"verified\":true,\"verifiedOn\":\"macOS 27.0.1\",", body, StringComparison.Ordinal);
        Assert.Equal(
            ["check", "severity", "seen", "means", "routes", "routesNotListed", "gateway"],
            document.RootElement.GetProperty("findings")[0].EnumerateObject().Select(property => property.Name));
        Assert.Equal(["check", "seen"], document.RootElement.GetProperty("inOrder")[0].EnumerateObject().Select(property => property.Name));
        Assert.Equal(
            ["address", "interface", "range", "hardwareAddress", "hardwareAddressFirstSeen", "firstSeenAt", "hardwareAddressSource"],
            document.RootElement.GetProperty("gateway").EnumerateObject().Select(property => property.Name));
        Assert.Contains("\"hardwareAddressSource\":\"KernelNeighbourEntry\"}", body, StringComparison.Ordinal);
        Assert.Equal(["at", "kind", "check", "route", "gateway"], document.RootElement.GetProperty("changes")[0].EnumerateObject().Select(property => property.Name));
        Assert.Contains("\"routes\":[{\"destination\":\"203.0.113.0\",\"prefixLength\":24,\"interface\":\"en0\",\"gateway\":\"192.168.20.1\"}],\"routesNotListed\":0,\"gateway\":null}", body, StringComparison.Ordinal);
        Assert.Contains("{\"check\":\"Gateway\",\"severity\":\"Now\",\"seen\":\"The gateway 192.168.20.1 on en0 answers at 02:11:22:33:44:99.", body, StringComparison.Ordinal);
        Assert.Contains("\"gateway\":{\"address\":\"192.168.20.1\",\"hardwareAddress\":\"02:11:22:33:44:99\",\"hardwareAddressBefore\":\"02:11:22:33:44:01\"}", body, StringComparison.Ordinal);
        Assert.Contains("\"kind\":\"GatewayChanged\",\"check\":\"Gateway\",\"route\":null,", body, StringComparison.Ordinal);
        Assert.Contains("\"kind\":\"FindingAppeared\",\"check\":\"OwnRange\",\"route\":{\"destination\":\"198.51.100.0\",\"prefixLength\":24,\"interface\":\"en0\",\"gateway\":null},\"gateway\":null}", body, StringComparison.Ordinal);
    }

    // The daemon reads as it starts, by itself, and a question is answered from what it keeps: asking costs no
    // reading of this Mac, however often it is asked.
    [Fact]
    public async Task The_daemon_reads_as_it_starts_and_answers_from_what_it_keeps()
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        await UntilAsync(() => Routes.Asked == 1);

        for (var asked = 0; asked < 20; asked++)
        {
            Assert.Equal(HttpStatusCode.OK, (await client.GetAsync(Route)).StatusCode);
        }

        Assert.Equal(1, Routes.Asked);
    }

    // Every thirty seconds after that, and not in between, with the recovery mode off: the monitor asks nothing
    // then, and this is not the monitor's.
    [Fact]
    public async Task The_daemon_reads_again_thirty_seconds_later_whatever_the_recovery_mode()
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        await TheReaderWaitsAsync();
        var first = await AskAsync(client);
        Assert.Equal(1, Routes.Asked);
        Assert.Equal(_clock.GetUtcNow(), first.AsOf);
        Assert.Equal(RecoveryMode.Off, (await (await client.GetAsync("/v1/network")).ReadAsync<NetworkWatchDto>()).RecoveryMode);

        // To the last second of the half minute the reader's wait is still on the clock: it has not woken, and
        // nothing was read.
        _clock.Advance(TimeSpan.FromSeconds(29));
        Assert.Equal((1, 1), (_clock.Waiting(HalfAMinute), Routes.Asked));
        Assert.Equal(first.AsOf, (await AskAsync(client)).AsOf);

        _clock.Advance(TimeSpan.FromSeconds(1));
        await TheReaderWaitsAsync();
        Assert.Equal(2, Routes.Asked);
        Assert.Equal(first.AsOf + TimeSpan.FromSeconds(30), (await AskAsync(client)).AsOf);

        var second = await HalfAMinuteOnAsync(client);
        Assert.Equal(3, Routes.Asked);
        Assert.Equal(first.AsOf + TimeSpan.FromSeconds(60), second.AsOf);
    }

    // SECURITY INVARIANT: a source that fails never stops the daemon. Nothing is told, nothing is in order, and
    // the daemon goes on serving and reads again when the next reading is due.
    [Fact]
    public async Task A_source_that_fails_leaves_the_daemon_serving_and_every_check_not_told()
    {
        Routes.Answer = () => throw new InvalidOperationException("A defect in the made-up source.");
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);
        await UntilAsync(() => Routes.Asked == 1);
        await UntilAsync(() => AskAsync(client).GetAwaiter().GetResult().AsOf is not null);

        var answer = await AskAsync(client);

        Assert.Empty(answer.Findings);
        Assert.Empty(answer.InOrder);
        Assert.Equal(5, answer.CannotBeTold.Count);
        Assert.All(answer.CannotBeTold, notTold => Assert.Equal(RouteNotToldReason.Failed, notTold.Reason));
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/v1/platform/audit")).StatusCode);

        Routes.Answer = null;
        var next = await HalfAMinuteOnAsync(client);
        Assert.Equal(2, Routes.Asked);
        Assert.Equal([RouteCheck.PushedByNetwork, RouteCheck.OwnRange], next.InOrder.Select(inOrder => inOrder.Check));
    }

    // SECURITY INVARIANT: on a version of macOS the source was not verified on, the daemon reads all the same and
    // the answer says at its top that the reading is unverified. A finding stands, with that said in its
    // words, and nothing is in order: what would be cannot be told, for a reason of its own.
    [Theory]
    [InlineData("27.1", "This was read on macOS 27.1, which the source of this Mac's routes was not verified on: it was verified on macOS 27.0.1.")]
    [InlineData(null, "This was read on a version of macOS that could not be told, and the source of this Mac's routes was verified on macOS 27.0.1.")]
    public async Task On_a_version_of_macOS_the_source_was_not_verified_on_it_is_read_and_the_answer_says_unverified(string? running, string readOn)
    {
        Routes.RunningVersion = running;
        Routes.Engine = FakeRoutes.TunnelOn;
        Routes.Reading = FakeRoutes.Read(FakeRoutes.BehindTheTunnel(FakeRoutes.RouterAt, FakeRoutes.Through("203.0.113.0/24", FakeRoutes.Router, FakeRoutes.Link)));
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        await UntilAsync(() => AskAsync(client).GetAwaiter().GetResult().AsOf is not null);

        var response = await client.GetAsync(Route);
        var answer = await response.ReadAsync<RoutesDto>();
        var body = await response.Content.ReadAsStringAsync();

        Assert.Equal(1, Routes.Asked);
        Assert.Equal((false, "macOS 27.0.1"), (answer.Verified, answer.VerifiedOn));
        Assert.Contains("\"verified\":false,\"verifiedOn\":\"macOS 27.0.1\",\"findings\":[{\"check\":\"AroundTunnel\",", body, StringComparison.Ordinal);
        Assert.Empty(answer.InOrder);
        Assert.Contains("\"inOrder\":[],", body, StringComparison.Ordinal);

        var finding = Assert.Single(answer.Findings);
        Assert.Equal([new RouteDto("203.0.113.0", 24, "en0", "192.168.20.1")], finding.Routes);
        Assert.EndsWith($"203.0.113.0/24 by en0 through 192.168.20.1. It is for addresses of the Internet, by a link that is no tunnel. {readOn}", finding.Seen, StringComparison.Ordinal);

        Assert.Equal(
            [
                (RouteCheck.TunnelHoldsDefault, RouteNotToldReason.UnverifiedVersion), (RouteCheck.PushedByNetwork, RouteNotToldReason.UnverifiedVersion),
                (RouteCheck.OwnRange, RouteNotToldReason.UnverifiedVersion), (RouteCheck.Gateway, RouteNotToldReason.FirstSeenNow),
            ],
            answer.CannotBeTold.Select(notTold => (notTold.Check, notTold.Reason)));
        Assert.All(answer.CannotBeTold.Take(3), notTold => Assert.StartsWith($"{readOn} What was read looked in order and is not counted as that: ", notTold.Because, StringComparison.Ordinal));
        Assert.DoesNotContain("OutsideVerifiedBuilds", body, StringComparison.Ordinal);

        // Half a minute on it is read again, and is still not in order.
        var next = await HalfAMinuteOnAsync(client);
        Assert.Equal(2, Routes.Asked);
        Assert.Empty(next.InOrder);
        Assert.Equal(false, next.Verified);
    }

    // Where the kernel hands the daemon no neighbour's entry for the gateway, as macOS does for an account it does
    // not tell them to, the answer's gateway holds the hardware address the system itself resolved, and says
    // where it came from; a gateway neither tells has none, and no source.
    [Fact]
    public async Task A_gateway_the_kernel_does_not_tell_is_answered_by_what_the_system_resolved_and_says_so()
    {
        Routes.Engine = FakeRoutes.TunnelOn;
        Routes.Reading = FakeRoutes.Read(FakeRoutes.BehindTheTunnelUntold(), resolved: FakeRoutes.ResolvedAt(FakeRoutes.RouterAt));
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        await TheReaderWaitsAsync();

        var first = await AskAsync(client);

        Assert.Equal(new GatewayDto("192.168.20.1", "en0", "192.168.20.0/24", "02:11:22:33:44:01", "02:11:22:33:44:01", first.AsOf, HardwareAddressSource.SystemConfiguration), first.Gateway);
        Assert.Equal([(RouteCheck.Gateway, RouteNotToldReason.FirstSeenNow)], first.CannotBeTold.Select(notTold => (notTold.Check, notTold.Reason)));

        // Half a minute on the system has resolved another machine for the same router.
        Routes.Reading = FakeRoutes.Read(FakeRoutes.BehindTheTunnelUntold(), resolved: FakeRoutes.ResolvedAt("02:11:22:33:44:99"));
        await HalfAMinuteOnAsync(client);
        var response = await client.GetAsync(Route);
        var answer = await response.ReadAsync<RoutesDto>();
        var body = await response.Content.ReadAsStringAsync();

        var finding = Assert.Single(answer.Findings);
        Assert.Equal((RouteCheck.Gateway, RouteSeverity.Now), (finding.Check, finding.Severity));
        Assert.Equal(new GatewayChangeDto("192.168.20.1", "02:11:22:33:44:99", "02:11:22:33:44:01"), finding.Gateway);
        Assert.StartsWith("The system resolved 02:11:22:33:44:99 for the gateway 192.168.20.1 on en0 when it configured the link.", finding.Seen, StringComparison.Ordinal);
        Assert.Contains("It may not move when only this Mac's neighbour cache is deceived", finding.Seen, StringComparison.Ordinal);
        Assert.Contains(
            "\"gateway\":{\"address\":\"192.168.20.1\",\"interface\":\"en0\",\"range\":\"192.168.20.0/24\",\"hardwareAddress\":\"02:11:22:33:44:99\",\"hardwareAddressFirstSeen\":\"02:11:22:33:44:01\",\"firstSeenAt\":",
            body,
            StringComparison.Ordinal);
        Assert.Contains("\"hardwareAddressSource\":\"SystemConfiguration\"}", body, StringComparison.Ordinal);

        // Half a minute on neither tells: the gateway has no hardware address now, and so no source for one.
        Routes.Reading = FakeRoutes.Read(FakeRoutes.BehindTheTunnelUntold());
        await HalfAMinuteOnAsync(client);
        var untold = await (await client.GetAsync(Route)).Content.ReadAsStringAsync();

        Assert.Contains("\"hardwareAddress\":null,\"hardwareAddressFirstSeen\":\"02:11:22:33:44:01\",", untold, StringComparison.Ordinal);
        Assert.Contains("\"hardwareAddressSource\":null}", untold, StringComparison.Ordinal);
    }

    // Reading the routes is not a control action: nothing of it is in the audit trail.
    [Fact]
    public async Task Reading_the_routes_leaves_nothing_in_the_audit_trail()
    {
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe | AccessPermissions.Administer);

        await client.GetAsync(Route);
        await HalfAMinuteOnAsync(client);
        var audit = await (await client.GetAsync("/v1/platform/audit")).ReadAsync<ListControlAuditResponse>();

        Assert.Equal([ControlActionKind.IssueAccessToken], audit.Entries.Select(entry => entry.Action));
    }

    // SECURITY INVARIANT: addresses, hardware addresses, and the names of interfaces are in the answer and never
    // in a line of the daemon's log. The log says that something changed, which check, and when: once, when it
    // changes, and not every thirty seconds.
    [Fact]
    public async Task What_was_read_is_in_the_answer_and_never_in_the_daemons_log()
    {
        Routes.Reading = FakeRoutes.Read(FakeRoutes.BehindTheTunnel());
        Routes.Engine = FakeRoutes.TunnelOn;
        using var client = await _factory.CreateClientAsync(AccessPermissions.Observe);
        await UntilAsync(() => AskAsync(client).GetAwaiter().GetResult().AsOf is not null);
        await HalfAMinuteOnAsync(client);
        Assert.DoesNotContain(_log.Lines, line => line.Source == Record);

        Routes.Reading = FakeRoutes.Read(
            FakeRoutes.BehindTheTunnel("02:11:22:33:44:99", FakeRoutes.Through("203.0.113.0/24", FakeRoutes.Router, FakeRoutes.Link), FakeRoutes.DirectlyOn("198.51.100.0/24", FakeRoutes.Link)),
            FakeRoutes.LeaseWith(("203.0.113.0/24", FakeRoutes.Router)));
        var found = await HalfAMinuteOnAsync(client);

        // For as long as it stays so, nothing more is said.
        for (var reading = 0; reading < 5; reading++)
        {
            await HalfAMinuteOnAsync(client);
        }

        Routes.Reading = RouteReading.NotRead(RouteNotToldReason.Refused, "macOS refused the account SwitchBoard runs as.");
        await HalfAMinuteOnAsync(client);
        await HalfAMinuteOnAsync(client);
        Routes.Reading = FakeRoutes.Read(FakeRoutes.BehindTheTunnel());
        await HalfAMinuteOnAsync(client);

        var said = _log.Lines.Where(line => line.Source == Record).Select(line => line.Text).ToList();
        Assert.Equal(
            [
                $"What this Mac's routes show changed at {found.AsOf!.Value.ToUniversalTime().ToString("u", CultureInfo.InvariantCulture)}. Appeared: AroundTunnel (1, Now), PushedByNetwork (1, Now), OwnRange (1, Now), Gateway (1, Now). Went: nothing. The gateway's hardware address changed: yes. GET /v1/network/routes says which routes and which gateway.",
                "This Mac's route table was not read: Refused. Every check that needs it says that it cannot tell. This is said once, until it is read again or the reason changes.",
                "This Mac's lease of the primary link was not read: Refused. Every check that needs it says that it cannot tell. This is said once, until it is read again or the reason changes.",
                "This Mac's router as the system resolved it was not read: Refused. Every check that needs it says that it cannot tell. This is said once, until it is read again or the reason changes.",
                "This Mac's route table is read again.",
                "This Mac's lease of the primary link is read again.",
                "This Mac's router as the system resolved it is read again.",
                said[^1],
            ],
            said);
        Assert.Contains("Appeared: nothing. Went: AroundTunnel (1), PushedByNetwork (1), OwnRange (1), Gateway (1). The gateway's hardware address changed: yes.", said[^1], StringComparison.Ordinal);

        // The answer named them; no line of the log, by whoever wrote it, does.
        var body = await (await client.GetAsync(Route)).Content.ReadAsStringAsync();
        Assert.Contains("203.0.113.0", body, StringComparison.Ordinal);
        Assert.Contains("02:11:22:33:44:99", body, StringComparison.Ordinal);
        Assert.NotEmpty(_log.Lines);
        Assert.All(_log.Lines, line => Assert.All(WhatWasRead, read => Assert.DoesNotContain(read, line.Text, StringComparison.OrdinalIgnoreCase)));
        Assert.All(said, line => Assert.All(WhatARouteHolds, read => Assert.DoesNotContain(read, line, StringComparison.OrdinalIgnoreCase)));
    }
}
