using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using static SwitchBoard.Network.Tests.Connectivity.MadeUpMac;

namespace SwitchBoard.Network.Tests.Connectivity;

/// <summary>What changed between one survey and the next: a finding that appeared or went, and a gateway that changed.</summary>
public sealed class RouteChangesTests
{
    private static readonly DateTimeOffset At = FirstSeen.AddMinutes(1);

    private static RouteSurvey Survey(RouteTable table, KnownNetworks? remembered = null, TunnelSaid? tunnel = null) =>
        RouteRules.Survey(Read(table), tunnel ?? TunnelOn, remembered ?? Remembering());

    private static FoundRoute Found(Route route) => FoundRoute.Of(route);

    [Fact]
    public void Between_two_surveys_that_show_the_same_nothing_changed()
    {
        var leaking = BehindTheTunnel(Through("203.0.113.0/24", Router, Link));

        Assert.Empty(RouteChanges.Between(Survey(BehindTheTunnel()), Survey(BehindTheTunnel()), Remembering(), At));
        Assert.Empty(RouteChanges.Between(Survey(leaking), Survey(leaking), Remembering(), At));
    }

    [Fact]
    public void A_finding_that_appeared_and_one_that_went_are_each_a_change_that_says_which_route()
    {
        var pushed = Through("203.0.113.0/24", Router, Link);
        var clean = Survey(BehindTheTunnel());
        var leaking = Survey(BehindTheTunnel(pushed));

        Assert.Equal(
            [new RouteChange(At, RouteChangeKind.FindingAppeared, RouteCheck.AroundTunnel, Found(pushed), null)],
            RouteChanges.Between(clean, leaking, Remembering(), At));
        Assert.Equal(
            [new RouteChange(At, RouteChangeKind.FindingWent, RouteCheck.AroundTunnel, Found(pushed), null)],
            RouteChanges.Between(leaking, clean, Remembering(), At));
    }

    // A finding is compared by what it is about: a second route that joins one that already stood is a change,
    // and the first is not said again.
    [Fact]
    public void A_route_that_joins_or_leaves_a_finding_that_stands_is_a_change_by_itself()
    {
        var first = Through("203.0.113.0/24", Router, Link);
        var second = Through("198.51.100.0/24", Router, Link);

        var joined = RouteChanges.Between(Survey(BehindTheTunnel(first)), Survey(BehindTheTunnel(first, second)), Remembering(), At);
        var left = RouteChanges.Between(Survey(BehindTheTunnel(first, second)), Survey(BehindTheTunnel(second)), Remembering(), At);

        Assert.Equal([new RouteChange(At, RouteChangeKind.FindingAppeared, RouteCheck.AroundTunnel, Found(second), null)], joined);
        Assert.Equal([new RouteChange(At, RouteChangeKind.FindingWent, RouteCheck.AroundTunnel, Found(first), null)], left);
    }

    // Before the first survey nothing was found, so whatever the first one finds has appeared.
    [Fact]
    public void What_the_first_survey_finds_has_appeared()
    {
        var pushed = Through("203.0.113.0/24", Router, Link);
        var onLink = DirectlyOn("198.51.100.0/24", Link);

        var changes = RouteChanges.Between(null, Survey(BehindTheTunnel(pushed, onLink)), Remembering(), At);

        Assert.Equal(
            [
                new RouteChange(At, RouteChangeKind.FindingAppeared, RouteCheck.AroundTunnel, Found(pushed), null),
                new RouteChange(At, RouteChangeKind.FindingAppeared, RouteCheck.OwnRange, Found(onLink), null),
            ],
            changes);
    }

    [Fact]
    public void A_gateway_at_another_hardware_address_than_it_last_had_is_a_change_that_says_both()
    {
        var spoofed = Table(TheLinksRoutes(routerAt: "02:11:22:33:44:99"), TheTunnelsRoutes());
        var remembered = Remembering();
        var change = new GatewayChange(Address(Router), Hardware("02:11:22:33:44:99"), Hardware(RouterAt));

        var changes = RouteChanges.Between(Survey(BehindTheTunnel(), remembered), Survey(spoofed, remembered), remembered, At);

        // The finding against the address the network was first seen with, and the change against the latest.
        Assert.Equal(
            [
                new RouteChange(At, RouteChangeKind.FindingAppeared, RouteCheck.Gateway, null, change),
                new RouteChange(At, RouteChangeKind.GatewayChanged, RouteCheck.Gateway, null, change),
            ],
            changes);

        // Once it has been seen there, it has not changed again, and the finding stands without a word.
        var seenThere = remembered.Seeing(new NetworkIdentity(Address(Router), Range("192.168.20.0/24")), Hardware("02:11:22:33:44:99"), At);
        Assert.Empty(RouteChanges.Between(Survey(spoofed, seenThere), Survey(spoofed, seenThere), seenThere, At));

        // And back: a change again, against the latest, while the finding goes.
        var back = RouteChanges.Between(Survey(spoofed, seenThere), Survey(BehindTheTunnel(), seenThere), seenThere, At);
        Assert.Equal(
            [
                new RouteChange(At, RouteChangeKind.FindingWent, RouteCheck.Gateway, null, change),
                new RouteChange(At, RouteChangeKind.GatewayChanged, RouteCheck.Gateway, null, new GatewayChange(Address(Router), Hardware(RouterAt), Hardware("02:11:22:33:44:99"))),
            ],
            back);
    }

    // A network that is new is not a gateway that changed, and neither is a gateway whose address was not told.
    [Fact]
    public void A_network_seen_for_the_first_time_and_a_gateway_that_was_not_told_are_no_change()
    {
        Assert.Empty(RouteChanges.Between(null, Survey(BehindTheTunnel(), KnownNetworks.None), KnownNetworks.None, At));

        var withheld = Table(TheLinksRoutes(routerAt: "02:00:00:00:00:00"), TheTunnelsRoutes());
        Assert.Empty(RouteChanges.Between(Survey(BehindTheTunnel()), Survey(withheld), Remembering(), At));
    }

    // SECURITY INVARIANT: that a finding could not be looked at again is not that it went. A check that cannot
    // tell leaves what it last told in place, so a reading that failed is never remembered as the moment
    // everything was put right, and the same finding is not said to appear a second time.
    [Fact]
    public void A_check_that_cannot_tell_leaves_what_it_last_told_in_place()
    {
        var pushed = Through("203.0.113.0/24", Router, Link);
        var leaking = Survey(BehindTheTunnel(pushed));
        var notRead = RouteRules.Survey(RouteReading.NotRead(RouteNotToldReason.NoAnswerInTime, "It did not answer within 5 seconds."), TunnelOn, Remembering());
        var clean = Survey(BehindTheTunnel());

        var first = RouteChanges.LastTold(null, leaking);
        var second = RouteChanges.LastTold(first, notRead);
        var third = RouteChanges.LastTold(second, leaking);
        var fourth = RouteChanges.LastTold(third, clean);

        Assert.Same(leaking, first);
        Assert.Equal(leaking.Of(RouteCheck.AroundTunnel), second.Of(RouteCheck.AroundTunnel));
        Assert.Empty(RouteChanges.Between(first, second, Remembering(), At));
        Assert.Empty(RouteChanges.Between(second, third, Remembering(), At));
        Assert.Equal(
            [new RouteChange(At, RouteChangeKind.FindingWent, RouteCheck.AroundTunnel, Found(pushed), null)],
            RouteChanges.Between(third, fourth, Remembering(), At));

        // The same when the engine stops saying its tunnel is on: nothing is known to have gone.
        var off = RouteChanges.LastTold(first, Survey(BehindTheTunnel(pushed), tunnel: TunnelSaid.Off));
        Assert.Empty(RouteChanges.Between(first, off, Remembering(), At));

        // What a check tells now always replaces what it told before.
        Assert.IsType<RouteCheckInOrder>(fourth.Of(RouteCheck.AroundTunnel));
        Assert.IsType<RouteCheckNotTold>(RouteChanges.LastTold(null, notRead).Of(RouteCheck.AroundTunnel));
    }

    // A route a lease carries is one route whether or not it is in the table: that it was installed since, and
    // is now named with its interface, is not the lease carrying another.
    [Fact]
    public void A_pushed_route_that_is_installed_since_is_the_same_pushed_route()
    {
        var lease = LeaseWith(121, ("203.0.113.0/24", Router));
        var carried = RouteRules.Survey(Read(BehindTheTunnel(), lease), TunnelOn, Remembering());
        var installed = RouteRules.Survey(Read(BehindTheTunnel(Through("203.0.113.0/24", Router, Link)), lease), TunnelOn, Remembering());

        Assert.Null(Assert.IsType<RouteFinding>(carried.Of(RouteCheck.PushedByNetwork)).Routes[0].Interface);
        Assert.Equal(Interface(Link), Assert.IsType<RouteFinding>(installed.Of(RouteCheck.PushedByNetwork)).Routes[0].Interface);
        Assert.Equal(
            [RouteCheck.AroundTunnel],
            RouteChanges.Between(carried, installed, Remembering(), At).Select(change => change.Check));

        var another = RouteRules.Survey(Read(BehindTheTunnel(), LeaseWith(121, ("203.0.113.0/24", "192.168.20.254"))), TunnelOn, Remembering());
        Assert.Equal(
            [RouteChangeKind.FindingAppeared, RouteChangeKind.FindingWent],
            RouteChanges.Between(carried, another, Remembering(), At).Select(change => change.Kind));
    }

    // A finding that names no route and no gateway is still something that can appear and go.
    [Fact]
    public void A_finding_that_names_nothing_appears_and_goes_as_itself()
    {
        var unreadable = new Lease(Held: true, [new ClasslessRoutesOption(121, [], Understood: false, CutShort: false)]);
        var carrying = RouteRules.Survey(Read(BehindTheTunnel(), unreadable), TunnelOn, Remembering());

        Assert.Equal(
            [new RouteChange(At, RouteChangeKind.FindingAppeared, RouteCheck.PushedByNetwork, null, null)],
            RouteChanges.Between(Survey(BehindTheTunnel()), carrying, Remembering(), At));
        Assert.Equal(
            [new RouteChange(At, RouteChangeKind.FindingWent, RouteCheck.PushedByNetwork, null, null)],
            RouteChanges.Between(carrying, Survey(BehindTheTunnel()), Remembering(), At));
    }
}
