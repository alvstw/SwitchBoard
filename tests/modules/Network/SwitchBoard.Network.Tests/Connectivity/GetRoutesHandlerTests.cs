using Microsoft.Extensions.Time.Testing;
using SwitchBoard.Network.Application.Connectivity;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;
using SwitchBoard.Network.Tests.Fakes;
using static SwitchBoard.Network.Tests.Connectivity.MadeUpMac;

namespace SwitchBoard.Network.Tests.Connectivity;

/// <summary>The question about this Mac's routes: answered from what is kept, in the words the API answers in.</summary>
public sealed class GetRoutesHandlerTests
{
    private readonly FakeTimeProvider _time = new(new DateTimeOffset(2026, 10, 11, 8, 0, 0, TimeSpan.Zero));
    private readonly FakeRouteSource _source = new(Read(BehindTheTunnel()));
    private readonly FakeEngineFacts _engine = FakeEngineFacts.TunnelOn();

    private RouteRecord Record() => new(_source, FakeRunningSystem.Verified, _engine, _time, new RecordingLogger<RouteRecord>());

    private static RoutesDto Ask(IRouteRecord record) => GetRoutesHandler.Handle(new GetRoutes(), record).Value;

    // SECURITY INVARIANT: before the first reading the answer says so. Every check is in it, as not told, and
    // it is never an answer with three empty lists, which would read as nothing found.
    [Fact]
    public void Before_the_first_reading_the_answer_says_so_and_is_not_an_empty_one()
    {
        var answer = Ask(Record());

        Assert.Null(answer.AsOf);
        Assert.Equal((null, "macOS 27.0.1"), (answer.Verified, answer.VerifiedOn));
        Assert.Empty(answer.Findings);
        Assert.Empty(answer.InOrder);
        Assert.Equal(Enum.GetValues<RouteCheck>(), answer.CannotBeTold.Select(notTold => notTold.Check));
        Assert.All(answer.CannotBeTold, notTold => Assert.Equal(RouteNotToldReason.NotReadYet, notTold.Reason));
        Assert.All(answer.CannotBeTold, notTold => Assert.StartsWith("This Mac's routes have not been read yet.", notTold.Because, StringComparison.Ordinal));
        Assert.Null(answer.Gateway);
        Assert.Empty(answer.Changes);
        Assert.Equal((0, 0), (_source.Asked, _engine.Asked));
    }

    // Asking reads nothing: the answer is what the record keeps, however often it is asked.
    [Fact]
    public async Task The_answer_is_what_was_last_read_and_asking_reads_nothing()
    {
        var record = Record();
        await record.RefreshAsync(CancellationToken.None);

        var first = Ask(record);
        for (var asked = 0; asked < 20; asked++)
        {
            Assert.Equal(first.AsOf, Ask(record).AsOf);
        }

        Assert.Equal(_time.GetUtcNow(), first.AsOf);
        Assert.Equal((true, "macOS 27.0.1"), (first.Verified, first.VerifiedOn));
        Assert.Equal((1, 1), (_source.Asked, _engine.Asked));
        Assert.Equal(5, first.Findings.Count + first.InOrder.Count + first.CannotBeTold.Count);
        Assert.Equal(
            new GatewayDto("192.168.20.1", "en0", "192.168.20.0/24", "02:11:22:33:44:01", "02:11:22:33:44:01", _time.GetUtcNow(), HardwareAddressSource.KernelNeighbourEntry),
            first.Gateway);
    }

    [Fact]
    public async Task A_finding_says_which_route_or_which_gateway_and_what_it_means()
    {
        var record = Record();
        await record.RefreshAsync(CancellationToken.None);
        var firstSeen = _time.GetUtcNow();
        _source.Reading = Read(
            Table(
                TheLinksRoutes(routerAt: "02:11:22:33:44:99"),
                TheTunnelsRoutes(),
                [Through("203.0.113.0/24", Router, Link), DirectlyOn("198.51.100.0/24", Link), Through("::/0", "fe80::1", Link)]),
            LeaseWith(121, ("203.0.113.0/24", Router), ("192.0.2.0/24", null)));
        _time.Advance(TimeSpan.FromSeconds(30));
        await record.RefreshAsync(CancellationToken.None);

        var answer = Ask(record);

        Assert.Equal(_time.GetUtcNow(), answer.AsOf);
        Assert.Equal(Enum.GetValues<RouteCheck>(), answer.Findings.Select(finding => finding.Check));
        Assert.Empty(answer.InOrder);
        Assert.Empty(answer.CannotBeTold);

        var around = answer.Findings[1];
        Assert.Equal([new RouteDto("203.0.113.0", 24, "en0", "192.168.20.1")], around.Routes);
        Assert.Equal((0, null), (around.RoutesNotListed, around.Gateway));
        Assert.Equal(
            "1 route narrower than the tunnel's leaves by another interface than utun8: 203.0.113.0/24 by en0 through 192.168.20.1. It is for addresses of the Internet, by a link that is no tunnel.",
            around.Seen);
        Assert.Equal(RouteSeverity.Now, around.Severity);
        Assert.Equal(RouteRules.Means(RouteCheck.AroundTunnel, RouteSeverity.Now), around.Means);

        Assert.Equal([new RouteDto("::", 0, "en0", "fe80::1")], answer.Findings[0].Routes);
        Assert.Equal([new RouteDto("203.0.113.0", 24, "en0", "192.168.20.1"), new RouteDto("192.0.2.0", 24, null, null)], answer.Findings[2].Routes);
        Assert.Equal([new RouteDto("198.51.100.0", 24, "en0", null)], answer.Findings[3].Routes);

        var gateway = answer.Findings[4];
        Assert.Empty(gateway.Routes);
        Assert.Equal(new GatewayChangeDto("192.168.20.1", "02:11:22:33:44:99", "02:11:22:33:44:01"), gateway.Gateway);
        Assert.Equal(
            new GatewayDto("192.168.20.1", "en0", "192.168.20.0/24", "02:11:22:33:44:99", "02:11:22:33:44:01", firstSeen, HardwareAddressSource.KernelNeighbourEntry),
            answer.Gateway);

        // The changes, newest first, each with the route or the gateway it is about.
        Assert.All(answer.Changes, change => Assert.Equal(answer.AsOf, change.At));
        Assert.Equal(
            [
                (RouteChangeKind.FindingAppeared, RouteCheck.TunnelHoldsDefault), (RouteChangeKind.FindingAppeared, RouteCheck.AroundTunnel),
                (RouteChangeKind.FindingAppeared, RouteCheck.PushedByNetwork), (RouteChangeKind.FindingAppeared, RouteCheck.PushedByNetwork),
                (RouteChangeKind.FindingAppeared, RouteCheck.OwnRange), (RouteChangeKind.FindingAppeared, RouteCheck.Gateway),
                (RouteChangeKind.GatewayChanged, RouteCheck.Gateway),
            ],
            answer.Changes.Select(change => (change.Kind, change.Check)));
        Assert.Equal(new RouteDto("203.0.113.0", 24, "en0", "192.168.20.1"), answer.Changes[1].Route);
        Assert.Equal(new GatewayChangeDto("192.168.20.1", "02:11:22:33:44:99", "02:11:22:33:44:01"), answer.Changes[6].Gateway);
        Assert.Null(answer.Changes[6].Route);
    }

    [Fact]
    public async Task What_could_not_be_told_is_answered_with_its_reason_and_a_gateway_that_was_not_told_has_no_hardware_address()
    {
        _source.Reading = Read(Table(TheLinksRoutes(routerAt: "02:00:00:00:00:00"), TheTunnelsRoutes()));
        _engine.Facts = null;
        var record = Record();
        await record.RefreshAsync(CancellationToken.None);

        var answer = Ask(record);

        Assert.Equal(
            [
                (RouteCheck.TunnelHoldsDefault, RouteNotToldReason.EngineDidNotSay),
                (RouteCheck.AroundTunnel, RouteNotToldReason.EngineDidNotSay),
                (RouteCheck.Gateway, RouteNotToldReason.Refused),
            ],
            answer.CannotBeTold.Select(notTold => (notTold.Check, notTold.Reason)));
        Assert.Equal(new GatewayDto("192.168.20.1", "en0", "192.168.20.0/24", null, null, null, null), answer.Gateway);
    }

    // Where the kernel hands no neighbour's entry over, the answer's gateway holds what the system resolved, and
    // says that it is from there.
    [Fact]
    public async Task A_gateway_told_by_what_the_system_resolved_is_answered_with_where_its_hardware_address_came_from()
    {
        _source.Reading = Read(BehindTheTunnelUntold(), Resolved());
        var record = Record();
        await record.RefreshAsync(CancellationToken.None);
        var firstSeen = _time.GetUtcNow();
        _source.Reading = Read(BehindTheTunnelUntold(), Resolved(at: "02:11:22:33:44:99"));
        _time.Advance(TimeSpan.FromSeconds(30));
        await record.RefreshAsync(CancellationToken.None);

        var answer = Ask(record);

        Assert.Equal(
            new GatewayDto("192.168.20.1", "en0", "192.168.20.0/24", "02:11:22:33:44:99", "02:11:22:33:44:01", firstSeen, HardwareAddressSource.SystemConfiguration),
            answer.Gateway);
        var finding = Assert.Single(answer.Findings);
        Assert.Equal((RouteCheck.Gateway, RouteSeverity.Now), (finding.Check, finding.Severity));
        Assert.Equal(new GatewayChangeDto("192.168.20.1", "02:11:22:33:44:99", "02:11:22:33:44:01"), finding.Gateway);
        Assert.Contains("read from the system's configuration because the kernel's table did not tell the gateway's", finding.Seen, StringComparison.Ordinal);
    }
}
