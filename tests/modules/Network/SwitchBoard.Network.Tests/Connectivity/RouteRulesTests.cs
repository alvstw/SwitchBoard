using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using static SwitchBoard.Network.Tests.Connectivity.MadeUpMac;

namespace SwitchBoard.Network.Tests.Connectivity;

/// <summary>
/// The rules over this Mac's own routes, check by check, over readings a test makes up, and then what holds of
/// every survey: each check ends in exactly one way, and what was not looked at is never in order.
/// </summary>
public sealed class RouteRulesTests
{
    private static readonly RouteNotToldReason[] WhyATableIsNotRead =
    [
        RouteNotToldReason.OutsideVerifiedBuilds, RouteNotToldReason.Refused, RouteNotToldReason.Failed,
        RouteNotToldReason.NotUnderstood, RouteNotToldReason.TooMuch, RouteNotToldReason.NoAnswerInTime,
    ];

    private static RouteSurvey Survey(RouteTable table, TunnelSaid? tunnel = null, KnownNetworks? remembered = null) =>
        RouteRules.Survey(Read(table), tunnel ?? TunnelOn, remembered ?? Remembering());

    private static RouteFinding Finding(RouteCheck check, RouteTable table, TunnelSaid? tunnel = null, KnownNetworks? remembered = null) =>
        Assert.IsType<RouteFinding>(Survey(table, tunnel, remembered).Of(check));

    private static RouteCheckInOrder InOrder(RouteCheck check, RouteTable table, TunnelSaid? tunnel = null, KnownNetworks? remembered = null) =>
        Assert.IsType<RouteCheckInOrder>(Survey(table, tunnel, remembered).Of(check));

    private static RouteCheckNotTold NotTold(RouteCheck check, RouteTable table, TunnelSaid? tunnel = null, KnownNetworks? remembered = null) =>
        Assert.IsType<RouteCheckNotTold>(Survey(table, tunnel, remembered).Of(check));

    private static FoundRoute Found(string range, string? by, string? gateway) =>
        new(Range(range), by is null ? null : Interface(by), gateway is null ? null : Address(gateway));

    // ---- the survey as a whole -------------------------------------------------------------------------------

    [Fact]
    public void A_mac_behind_the_tunnel_on_an_ordinary_network_it_has_seen_before_has_every_check_in_order()
    {
        var survey = Survey(BehindTheTunnel());

        Assert.Empty(survey.Findings);
        Assert.Empty(survey.CannotBeTold);
        Assert.Equal(
            [RouteCheck.TunnelHoldsDefault, RouteCheck.AroundTunnel, RouteCheck.PushedByNetwork, RouteCheck.OwnRange, RouteCheck.Gateway],
            survey.InOrder.Select(inOrder => inOrder.Check));
        Assert.Equal(new GatewaySeen(Address(Router), Interface(Link), Range("192.168.20.0/24"), Hardware(RouterAt), HardwareAddressSource.KernelNeighbourEntry), survey.Gateway);
    }

    public static TheoryData<string> Readings => new()
    {
        "nothing read", "table only", "lease only", "tunnel off", "engine silent", "everything wrong", "ordinary", "cut short",
    };

    // Every check ends in exactly one way, whatever it is handed.
    [Theory]
    [MemberData(nameof(Readings))]
    public void Every_check_ends_in_exactly_one_of_a_finding_in_order_and_not_told(string which)
    {
        var notRead = RouteReading.NotRead(RouteNotToldReason.Failed, "The call failed (error 5).");
        var wrong = BehindTheTunnel(
            Through("203.0.113.0/24", Router, Link),
            DirectlyOn("198.51.100.0/24", Link),
            Through("::/0", "fe80::1", Link));
        var survey = which switch
        {
            "nothing read" => RouteRules.Survey(notRead, TunnelSaid.NotSaid, KnownNetworks.None),
            "table only" => RouteRules.Survey(notRead with { Table = Observed<RouteTable>.Of(BehindTheTunnel()) }, TunnelOn, KnownNetworks.None),
            "lease only" => RouteRules.Survey(notRead with { Lease = Observed<Lease>.Of(Lease.None) }, TunnelOn, KnownNetworks.None),
            "tunnel off" => Survey(BehindTheTunnel(), TunnelSaid.Off),
            "engine silent" => Survey(BehindTheTunnel(), TunnelSaid.NotSaid),
            "everything wrong" => RouteRules.Survey(Read(wrong, LeaseWith(121, ("203.0.113.0/24", Router))), TunnelOn, Remembering("02:11:22:33:44:99")),
            "cut short" => Survey(BehindTheTunnel() with { CutShort = true }),
            _ => Survey(BehindTheTunnel()),
        };

        Assert.Equal(RouteRules.Checks, survey.Outcomes.Select(outcome => outcome.Check));
        Assert.Equal(5, survey.Findings.Count() + survey.InOrder.Count() + survey.CannotBeTold.Count());
        Assert.All(survey.Findings, finding => Assert.Equal(RouteRules.Means(finding.Check, finding.Severity), finding.Means));
        Assert.All(survey.Outcomes, outcome => Assert.False(string.IsNullOrWhiteSpace(outcome switch
        {
            RouteFinding finding => finding.Seen,
            RouteCheckInOrder inOrder => inOrder.Seen,
            RouteCheckNotTold notTold => notTold.Because,
            _ => null,
        })));
    }

    // SECURITY INVARIANT: what a check must never say is tried by taking away what it needs. With nothing read
    // and nothing said, every check says that it cannot tell, each with the reason, and none is in order.
    [Fact]
    public void With_nothing_read_and_nothing_said_no_check_is_in_order()
    {
        var survey = RouteRules.Survey(
            RouteReading.NotRead(RouteNotToldReason.Refused, "macOS refused the account SwitchBoard runs as."),
            TunnelSaid.NotSaid,
            Remembering());

        Assert.Empty(survey.InOrder);
        Assert.Empty(survey.Findings);
        Assert.Equal(RouteRules.Checks, survey.CannotBeTold.Select(notTold => notTold.Check));
        Assert.All(survey.CannotBeTold, notTold => Assert.Equal(RouteNotToldReason.Refused, notTold.Reason));
        Assert.All(survey.CannotBeTold, notTold => Assert.EndsWith("macOS refused the account SwitchBoard runs as.", notTold.Because, StringComparison.Ordinal));
        Assert.Null(survey.Gateway);
    }

    // SECURITY INVARIANT: a table that was not read is never a table with no route in it. Whatever the reason,
    // the four checks that need the table say that reason, and the lease's check goes by the lease alone.
    [Fact]
    public void A_table_that_was_not_read_leaves_every_check_that_needs_it_not_told_whatever_the_reason()
    {
        Assert.All(WhyATableIsNotRead, why =>
        {
            var reading = new RouteReading(Observed<RouteTable>.Not(why, "What was met."), Observed<Lease>.Of(Lease.None), NothingResolved);

            var survey = RouteRules.Survey(reading, TunnelOn, Remembering());

            Assert.Equal(
                [RouteCheck.TunnelHoldsDefault, RouteCheck.AroundTunnel, RouteCheck.OwnRange, RouteCheck.Gateway],
                survey.CannotBeTold.Select(notTold => notTold.Check));
            Assert.All(survey.CannotBeTold, notTold => Assert.Equal((why, "This Mac's route table was not read. What was met."), (notTold.Reason, notTold.Because)));
            Assert.Equal([RouteCheck.PushedByNetwork], survey.InOrder.Select(inOrder => inOrder.Check));
            Assert.Empty(survey.Findings);
        });
    }

    // SECURITY INVARIANT: a table that was cut at the cap has a part nobody looked at. A finding in the part
    // that was read stands; nothing is in order by a table that was cut.
    [Fact]
    public void A_table_that_was_cut_puts_nothing_in_order_and_keeps_what_it_did_find()
    {
        var cut = Survey(BehindTheTunnel() with { CutShort = true });

        Assert.Equal(
            [RouteCheck.TunnelHoldsDefault, RouteCheck.AroundTunnel, RouteCheck.OwnRange],
            cut.CannotBeTold.Select(notTold => notTold.Check));
        Assert.All(cut.CannotBeTold, notTold => Assert.Equal(RouteNotToldReason.TooMuch, notTold.Reason));
        Assert.Contains("more than the 4096 routes that are read", cut.CannotBeTold.First().Because, StringComparison.Ordinal);

        // The gateway's entry was among what was read, so that check looked at all it needs.
        Assert.IsType<RouteCheckInOrder>(cut.Of(RouteCheck.Gateway));

        var found = Survey(BehindTheTunnel(Through("203.0.113.0/24", Router, Link), DirectlyOn("198.51.100.0/24", Link)) with { CutShort = true });
        Assert.Equal([RouteCheck.AroundTunnel, RouteCheck.OwnRange], found.Findings.Select(finding => finding.Check));

        var noEntry = Survey(new RouteTable([.. BehindTheTunnel().Routes.Where(route => !route.Is(RouteTraits.Neighbour))], CutShort: true));
        Assert.Equal(RouteNotToldReason.TooMuch, Assert.IsType<RouteCheckNotTold>(noEntry.Of(RouteCheck.Gateway)).Reason);
    }

    // What it may cost: the rules run every thirty seconds for as long as the daemon is up, over a table that a
    // network can fill. At the cap on the routes that are taken, with a route around the tunnel for every route
    // of the tunnel's, a survey is made in a small part of a second.
    [Fact]
    public void A_table_at_the_cap_is_surveyed_in_a_small_part_of_the_time_between_two_readings()
    {
        var mostTime = TimeSpan.FromSeconds(1);
        var routes = new List<Route>(TheLinksRoutes());
        for (var index = 0; routes.Count < RouteConsts.MostRoutes; index++)
        {
            var range = $"{(index % 200) + 20}.{(index / 200) % 250}.{index % 250}.0/24";
            routes.Add(index % 2 == 0 ? Through(range, TunnelAddress, Tunnel) : Through(range.Replace("/24", "/25", StringComparison.Ordinal), Router, Link));
        }

        var table = new RouteTable([.. routes.Take(RouteConsts.MostRoutes), .. TheTunnelsRoutes(ipv6: true)], CutShort: false);
        _ = Survey(table);

        var watch = System.Diagnostics.Stopwatch.StartNew();
        var survey = Survey(table);
        watch.Stop();

        Assert.Equal(RouteConsts.MostRoutesListed, Assert.IsType<RouteFinding>(survey.Of(RouteCheck.AroundTunnel)).Routes.Count);
        Assert.True(watch.Elapsed < mostTime, $"A survey of a table at the cap took {watch.Elapsed.TotalMilliseconds:0} ms.");
    }

    // ---- a version of macOS nobody checked -------------------------------------------------------------------

    private static readonly VerifiedVersions Listed = VerifiedVersions.Of("27.0.1", "27.0.1");

    // SECURITY INVARIANT: a reading taken on a version of macOS its source was not verified on is unverified.
    // What it finds stands as a finding, with that said in its words, and nothing is in order by it: what
    // would have been in order cannot be told, with a reason of its own and what was read beside it.
    [Fact]
    public void On_a_version_nobody_checked_a_finding_still_stands_and_nothing_is_in_order()
    {
        var verified = Survey(BehindTheTunnel(Through("203.0.113.0/24", Router, Link)), remembered: KnownNetworks.None);
        Assert.Equal([RouteCheck.TunnelHoldsDefault, RouteCheck.PushedByNetwork, RouteCheck.OwnRange], verified.InOrder.Select(inOrder => inOrder.Check));
        const string readOn = "This was read on macOS 27.1, which the source of this Mac's routes was not verified on: it was verified on macOS 27.0.1.";

        var unverified = RouteRules.ReadOnAnUnverifiedVersion(verified, Listed, MacOSVersion.Create("27.1").Value);

        Assert.Empty(unverified.InOrder);
        Assert.Equal(RouteRules.Checks, unverified.Outcomes.Select(outcome => outcome.Check));

        // The finding stands, as it was, and says what it was read on.
        var before = Assert.IsType<RouteFinding>(verified.Of(RouteCheck.AroundTunnel));
        var finding = Assert.Single(unverified.Findings);
        Assert.Equal(before with { Seen = $"{before.Seen} {readOn}" }, finding with { Routes = before.Routes });
        Assert.Equal(before.Routes, finding.Routes);

        // What looked in order is not counted as that, and what was read is still shown.
        Assert.All(verified.InOrder, inOrder =>
        {
            var notTold = Assert.IsType<RouteCheckNotTold>(unverified.Of(inOrder.Check));
            Assert.Equal(RouteNotToldReason.UnverifiedVersion, notTold.Reason);
            Assert.Equal($"{readOn} What was read looked in order and is not counted as that: {inOrder.Seen}", notTold.Because);
        });

        // What could not be told for a reason of its own keeps that reason.
        Assert.Equal(verified.Of(RouteCheck.Gateway), unverified.Of(RouteCheck.Gateway));
        Assert.Equal(RouteNotToldReason.FirstSeenNow, Assert.IsType<RouteCheckNotTold>(unverified.Of(RouteCheck.Gateway)).Reason);
        Assert.Equal(verified.Gateway, unverified.Gateway);
    }

    // A version that could not be told at all is not one anybody checked.
    [Fact]
    public void A_version_that_could_not_be_told_is_one_nobody_checked()
    {
        var everythingInOrder = Survey(BehindTheTunnel());
        Assert.Equal(5, everythingInOrder.InOrder.Count());

        var unverified = RouteRules.ReadOnAnUnverifiedVersion(everythingInOrder, Listed, running: null);

        Assert.Empty(unverified.InOrder);
        Assert.Empty(unverified.Findings);
        Assert.Equal(RouteRules.Checks, unverified.CannotBeTold.Select(notTold => notTold.Check));
        Assert.All(unverified.CannotBeTold, notTold =>
        {
            Assert.Equal(RouteNotToldReason.UnverifiedVersion, notTold.Reason);
            Assert.StartsWith(
                "This was read on a version of macOS that could not be told, and the source of this Mac's routes was verified on macOS 27.0.1. What was read looked in order and is not counted as that: ",
                notTold.Because,
                StringComparison.Ordinal);
        });
    }

    // ---- the tunnel holds the route for everything -----------------------------------------------------------

    [Fact]
    public void Eight_routes_of_the_tunnels_that_together_cover_everything_hold_it_as_one_route_for_everything_would()
    {
        var eight = InOrder(RouteCheck.TunnelHoldsDefault, BehindTheTunnel());

        Assert.Equal(
            "IPv4: 8 routes by the tunnel's device utun8 together cover every address but 0.0.0.0/8. "
            + "IPv6: no route leaves by the tunnel's device utun8, and no other route carries IPv6 traffic off this Mac either.",
            eight.Seen);

        // An engine that takes the route for everything itself leaves the link's own one scoped to the link.
        var one = Table(
            TheLinksRoutes().Where(route => !route.Destination.IsEverything),
            [Through("0.0.0.0/0", TunnelAddress, Tunnel), Through("0.0.0.0/0", Router, Link, RouteTraits.Scoped)]);
        Assert.StartsWith("IPv4: the route for everything leaves by the tunnel's device utun8.", InOrder(RouteCheck.TunnelHoldsDefault, one).Seen, StringComparison.Ordinal);

        // The two halves another kind of tunnel installs cover everything as well.
        var halves = Table(TheLinksRoutes(), [Through("0.0.0.0/1", TunnelAddress, Tunnel), Through("128.0.0.0/1", TunnelAddress, Tunnel)]);
        Assert.StartsWith("IPv4: 2 routes by the tunnel's device utun8 together cover every address", InOrder(RouteCheck.TunnelHoldsDefault, halves).Seen, StringComparison.Ordinal);
    }

    [Fact]
    public void A_tunnel_that_is_on_with_no_route_by_its_device_is_a_finding_that_names_the_route_traffic_follows()
    {
        var finding = Finding(RouteCheck.TunnelHoldsDefault, Table(TheLinksRoutes()));

        Assert.Equal([Found("0.0.0.0/0", Link, Router)], finding.Routes);
        Assert.Equal(0, finding.RoutesNotListed);
        Assert.Null(finding.Gateway);
        Assert.StartsWith(
            "IPv4: no route leaves by the tunnel's device utun8, and traffic follows 0.0.0.0/0 by en0 through 192.168.20.1.",
            finding.Seen,
            StringComparison.Ordinal);
        Assert.Contains("leaves this Mac by that route and not by the tunnel", finding.Means, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("1.0.0.0/8")]
    [InlineData("64.0.0.0/2")]
    [InlineData("128.0.0.0/1")]
    public void A_gap_in_what_the_tunnels_routes_cover_is_a_finding_when_another_route_carries_it(string missing)
    {
        var table = Table(TheLinksRoutes(), TheTunnelsRoutes().Where(route => route.Destination != Range(missing)));

        var finding = Finding(RouteCheck.TunnelHoldsDefault, table);

        Assert.Equal([Found("0.0.0.0/0", Link, Router)], finding.Routes);
        Assert.StartsWith("IPv4: the routes by the tunnel's device utun8 do not cover every address, and what they leave follows 0.0.0.0/0 by en0 through 192.168.20.1.", finding.Seen, StringComparison.Ordinal);
    }

    // The same seen from IPv6: the link has a route for everything and the tunnel carries no IPv6 at all.
    [Fact]
    public void An_ipv6_route_for_everything_by_the_link_while_the_tunnel_has_no_ipv6_route_is_a_finding()
    {
        var finding = Finding(RouteCheck.TunnelHoldsDefault, BehindTheTunnel(Through("::/0", "fe80::1", Link)));

        Assert.Equal([Found("::/0", Link, "fe80::1")], finding.Routes);
        Assert.Contains("IPv4: 8 routes by the tunnel's device utun8 together cover every address but 0.0.0.0/8.", finding.Seen, StringComparison.Ordinal);
        Assert.EndsWith("IPv6: no route leaves by the tunnel's device utun8, and traffic follows ::/0 by en0 through fe80::1.", finding.Seen, StringComparison.Ordinal);
    }

    // Every route that carries what the tunnel leaves is named, not only a route for everything: those that
    // carry addresses of the Internet first, and among them and among the rest the widest first.
    [Fact]
    public void Whatever_carries_what_the_tunnel_leaves_is_named_what_matters_now_first()
    {
        var table = Table(TheLinksRoutes(), [Through("10.0.0.0/8", "10.8.0.1", "utun5"), Through("203.0.113.0/24", Router, Link)]);

        var finding = Finding(RouteCheck.TunnelHoldsDefault, table);

        Assert.Equal([Found("0.0.0.0/0", Link, Router), Found("203.0.113.0/24", Link, Router), Found("10.0.0.0/8", "utun5", "10.8.0.1")], finding.Routes);
        Assert.Equal(RouteSeverity.Now, finding.Severity);
    }

    // A route of the tunnel's that is only for traffic bound to the tunnel takes no ordinary traffic.
    [Fact]
    public void Routes_of_the_tunnels_that_are_scoped_to_it_or_down_hold_nothing()
    {
        Assert.All(new[] { RouteTraits.Scoped, RouteTraits.Refusing }, trait =>
        {
            var table = Table(TheLinksRoutes(), TheTunnelsRoutes().Select(route => route with { Traits = route.Traits | trait }));
            Assert.Equal([Found("0.0.0.0/0", Link, Router)], Finding(RouteCheck.TunnelHoldsDefault, table).Routes);
        });

        var down = Table(TheLinksRoutes(), TheTunnelsRoutes().Select(route => route with { Traits = route.Traits & ~RouteTraits.Up }));
        Assert.Equal([Found("0.0.0.0/0", Link, Router)], Finding(RouteCheck.TunnelHoldsDefault, down).Routes);
    }

    // The lowest /8 is left out by the engine's eight routes. In IPv6 it holds the prefixes a NAT64 translates
    // from, so where a route carries it around the tunnel that is said, and the check is still in order.
    [Fact]
    public void What_follows_the_reserved_range_of_ipv6_around_the_tunnel_is_said()
    {
        var table = Table(TheLinksRoutes(), TheTunnelsRoutes(ipv6: true), [Through("::/0", "fe80::1", Link)]);

        var inOrder = InOrder(RouteCheck.TunnelHoldsDefault, table);

        Assert.EndsWith(
            "IPv6: 8 routes by the tunnel's device utun8 together cover every address but ::/8. That range is reserved and holds the prefixes a NAT64 translates from, "
            + "64:ff9b::/96 among them: traffic to it follows ::/0 by en0 through fe80::1, around the tunnel.",
            inOrder.Seen,
            StringComparison.Ordinal);
    }

    // A Mac with no way out at all has no route for everything to hold or to lose.
    [Fact]
    public void A_mac_with_no_route_for_everything_at_all_has_nothing_leave_by_one()
    {
        var offline = Table(TheLinksRoutes().Where(route => !route.Destination.IsEverything));

        var inOrder = InOrder(RouteCheck.TunnelHoldsDefault, offline);

        Assert.StartsWith("IPv4: no route leaves by the tunnel's device utun8, and no other route carries IPv4 traffic off this Mac either.", inOrder.Seen, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: the two checks that compare with the tunnel cannot tell without the engine's word on
    // its tunnel. An engine that could not be asked is not taken for one whose tunnel is off, and a tunnel that
    // is off puts nothing in order.
    [Fact]
    public void Without_the_engines_word_on_its_tunnel_the_checks_that_compare_with_it_cannot_tell()
    {
        var comparing = new[] { RouteCheck.TunnelHoldsDefault, RouteCheck.AroundTunnel };
        var leaking = BehindTheTunnel(Through("203.0.113.0/24", Router, Link));

        Assert.All(comparing, check =>
        {
            var silent = NotTold(check, leaking, TunnelSaid.NotSaid);
            Assert.Equal((RouteNotToldReason.EngineDidNotSay, "The engine could not be asked whether its tunnel is on, and by which device."), (silent.Reason, silent.Because));

            var off = NotTold(check, leaking, TunnelSaid.Off);
            Assert.Equal((RouteNotToldReason.DoesNotApply, "The engine says its tunnel is off, so no route is expected to leave by it."), (off.Reason, off.Because));

            Assert.All(new[] { null, "", " ", "utun8\n", "a name that is far too long", "../etc", "8utun" }, device =>
            {
                var unnamed = NotTold(check, leaking, TunnelSaid.From(enabled: true, device));
                Assert.Equal(RouteNotToldReason.EngineDidNotSay, unnamed.Reason);
                Assert.Equal("The engine says its tunnel is on, and what it names as the tunnel's device is no interface's name.", unnamed.Because);
            });
        });

        // The other three do not need the tunnel, and go on as they would.
        Assert.Equal(
            [RouteCheck.PushedByNetwork, RouteCheck.OwnRange, RouteCheck.Gateway],
            Survey(leaking, TunnelSaid.NotSaid).InOrder.Select(inOrder => inOrder.Check));
    }

    // ---- a route around the tunnel ---------------------------------------------------------------------------

    [Fact]
    public void A_route_narrower_than_the_tunnels_by_the_link_is_a_finding_that_says_which_route()
    {
        var finding = Finding(RouteCheck.AroundTunnel, BehindTheTunnel(Through("203.0.113.0/24", Router, Link)));

        Assert.Equal([Found("203.0.113.0/24", Link, Router)], finding.Routes);
        Assert.Equal(
            "1 route narrower than the tunnel's leaves by another interface than utun8: 203.0.113.0/24 by en0 through 192.168.20.1. It is for addresses of the Internet, by a link that is no tunnel.",
            finding.Seen);
        Assert.Equal(RouteSeverity.Now, finding.Severity);
        Assert.Contains("TunnelVision, CVE-2024-3661", finding.Means, StringComparison.Ordinal);
        Assert.Contains("The table does not say who did.", finding.Means, StringComparison.Ordinal);
    }

    public static TheoryData<string, string, string?, string?> RoutesAround => new()
    {
        // What a lease pushes: a range, one address, half of everything, a private range by the gateway.
        { "203.0.113.0/24", Link, "192.168.20.1", "192.168.20.1" },
        { "198.51.100.7/32", Link, "192.168.20.1", "192.168.20.1" },
        { "128.0.0.0/2", Link, "192.168.20.1", "192.168.20.1" },
        { "10.0.0.0/8", Link, "192.168.20.1", "192.168.20.1" },

        // The range the engine hands out names from, pushed away from it.
        { "198.18.0.0/16", Link, "192.168.20.1", "192.168.20.1" },

        // Another tunnel, and a second link.
        { "10.0.0.0/8", "utun5", "10.8.0.1", "10.8.0.1" },
        { "192.0.2.0/24", "en5", "172.16.9.1", "172.16.9.1" },

        // A public range that a link other than the primary one says it is directly on.
        { "198.51.100.0/24", "en5", null, null },
        { "203.0.113.9/32", "utun5", null, null },
    };

    [Theory]
    [MemberData(nameof(RoutesAround))]
    public void Each_of_these_is_a_route_around_the_tunnel(string range, string by, string? gateway, string? found)
    {
        var route = gateway is null ? DirectlyOn(range, by) : Through(range, gateway, by);

        var finding = Finding(RouteCheck.AroundTunnel, BehindTheTunnel(route));

        Assert.Equal([Found(range, by, found)], finding.Routes);
        Assert.Equal(RouteReckoning.CarriesTraffic, RouteRules.Reckon(route, BehindTheTunnel(route), Interface(Tunnel)));
    }

    [Fact]
    public void The_same_holds_in_ipv6_against_the_tunnels_ipv6_routes()
    {
        var table = Table(
            TheLinksRoutes(),
            TheTunnelsRoutes(ipv6: true),
            [
                Through("::/0", "fe80::1", Link),
                Through("2001:db8:5::/48", "fe80::1", Link),
                DirectlyOn("2001:db8:20:37::/64", Link),
                Neighbour("2001:db8:20:37::1", Link, "02:11:22:33:44:02"),
                Neighbour("fe80::1", Link, RouterAt),
                DirectlyOn("fe80::/64", "en5", RouteTraits.Scoped),
                Through("fd00:1234::/32", "fe80::2", "utun5"),
            ]);

        var finding = Finding(RouteCheck.AroundTunnel, table);

        Assert.Equal([Found("2001:db8:5::/48", Link, "fe80::1"), Found("fd00:1234::/32", "utun5", "fe80::2")], finding.Routes);
        Assert.Equal(
            "2 routes narrower than the tunnel's leave by another interface than utun8: 2001:db8:5::/48 by en0 through fe80::1 and fd00:1234::/32 by utun5 through fe80::2. "
            + "1 of them, named first, is for addresses of the Internet by a link that is no tunnel; the rest are for private, shared, or unique-local ranges, or leave by another tunnel.",
            finding.Seen);
    }

    public static TheoryData<string, RouteReckoning> NotAround => new()
    {
        { "the range the primary link is directly on", RouteReckoning.OnThePrimaryLink },
        { "an address directly on the primary link", RouteReckoning.OnThePrimaryLink },
        { "a neighbour's entry", RouteReckoning.Neighbour },
        { "a neighbour's entry for a public address", RouteReckoning.Neighbour },
        { "the gateway's own route", RouteReckoning.TheGatewaysOwn },
        { "the own route of a second link's gateway", RouteReckoning.TheGatewaysOwn },
        { "link-local", RouteReckoning.LinkLocal },
        { "link-local by a gateway", RouteReckoning.LinkLocal },
        { "link-local in IPv6", RouteReckoning.LinkLocal },
        { "multicast", RouteReckoning.Multicast },
        { "multicast in IPv6", RouteReckoning.Multicast },
        { "every machine on the link", RouteReckoning.Broadcast },
        { "the link's broadcast address", RouteReckoning.Broadcast },
        { "the loopback's range", RouteReckoning.Loopback },
        { "anything by the loopback", RouteReckoning.Loopback },
        { "the loopback address in IPv6", RouteReckoning.Loopback },
        { "a route of the tunnel's own", RouteReckoning.TheTunnels },
        { "the tunnel's own address", RouteReckoning.TheTunnels },
        { "a route only for traffic bound to its interface", RouteReckoning.Scoped },
        { "this Mac's own address", RouteReckoning.ThisMacsOwn },
        { "a route the kernel cloned", RouteReckoning.Cloned },
        { "a route that is down", RouteReckoning.NotUp },
        { "a route that refuses", RouteReckoning.Refusing },
        { "a private range another link is directly on", RouteReckoning.ALinksOwnRange },
        { "a shared range another tunnel is directly on", RouteReckoning.ALinksOwnRange },
        { "a /64 another link is directly on", RouteReckoning.ALinksOwnRange },
    };

    // SECURITY INVARIANT: what is no route around the tunnel is a list, and each entry of it has its case here.
    // Each of these is narrower than a route of the tunnel's and leaves by another interface, and is set aside
    // for the reason named, and for no other.
    [Theory]
    [MemberData(nameof(NotAround))]
    public void Each_of_these_is_no_route_around_the_tunnel(string what, RouteReckoning because)
    {
        var route = what switch
        {
            "the range the primary link is directly on" => DirectlyOn("192.168.20.0/24", Link),
            "an address directly on the primary link" => DirectlyOn("192.168.20.37/32", Link),
            "a neighbour's entry" => Neighbour("192.168.20.9", Link, "02:11:22:33:44:09"),
            "a neighbour's entry for a public address" => Neighbour("203.0.113.9", Link, "02:11:22:33:44:09"),
            "the gateway's own route" => DirectlyOn("192.168.20.1/32", Link),
            "the own route of a second link's gateway" => DirectlyOn("203.0.113.1/32", "en5"),
            "link-local" => DirectlyOn("169.254.0.0/16", "en5"),
            "link-local by a gateway" => Through("169.254.169.254/32", Router, Link),
            "link-local in IPv6" => DirectlyOn("fe80::/64", "en5"),
            "multicast" => DirectlyOn("224.0.0.0/4", "en5", RouteTraits.Multicast),
            "multicast in IPv6" => DirectlyOn("ff02::/16", "en5"),
            "every machine on the link" => DirectlyOn("255.255.255.255/32", "en5"),
            "the link's broadcast address" => DirectlyOn("203.0.113.255/32", "en5", RouteTraits.Broadcast),
            "the loopback's range" => Through("127.0.0.0/8", "127.0.0.1", "en5"),
            "anything by the loopback" => Through("203.0.113.0/24", "127.0.0.1", "lo0"),
            "the loopback address in IPv6" => Through("::1/128", "::1", "en5"),
            "a route of the tunnel's own" => Through("203.0.113.0/24", TunnelAddress, Tunnel),
            "the tunnel's own address" => Through("198.18.0.1/32", TunnelAddress, Tunnel, RouteTraits.ThisMacsOwn),
            "a route only for traffic bound to its interface" => Through("203.0.113.0/24", Router, Link, RouteTraits.Scoped),
            "this Mac's own address" => Through("203.0.113.7/32", "203.0.113.7", "en5", RouteTraits.ThisMacsOwn),
            "a route the kernel cloned" => Through("203.0.113.7/32", Router, Link, RouteTraits.Cloned),
            "a route that is down" => Through("203.0.113.0/24", Router, Link) with { Traits = RouteTraits.ThroughGateway },
            "a route that refuses" => Through("203.0.113.0/24", Router, Link, RouteTraits.Refusing),
            "a private range another link is directly on" => DirectlyOn("192.168.64.0/24", "bridge100"),
            "a shared range another tunnel is directly on" => DirectlyOn("100.64.0.0/10", "utun5"),
            "a /64 another link is directly on" => DirectlyOn("2001:db8:64::/64", "bridge100"),
            _ => throw new ArgumentOutOfRangeException(nameof(what)),
        };
        var table = Table(
            TheLinksRoutes(),
            TheTunnelsRoutes(ipv6: true),
            [Through("0.0.0.0/0", "203.0.113.1", "en5", RouteTraits.Scoped), route]);

        Assert.Equal(because, RouteRules.Reckon(route, table, Interface(Tunnel)));
        Assert.IsType<RouteCheckInOrder>(Survey(table).Of(RouteCheck.AroundTunnel));
    }

    // SECURITY INVARIANT: a route is set aside for what it is, never for what it says of itself. A route that
    // calls itself a neighbour's, a broadcast, or multicast and is none of them still counts.
    [Fact]
    public void A_route_that_only_calls_itself_one_of_these_still_counts()
    {
        Route[] pretending =
        [
            Through("203.0.113.0/24", Router, Link, RouteTraits.Neighbour),
            DirectlyOn("198.51.100.0/24", "en5", RouteTraits.Neighbour),
            Through("203.0.113.7/32", Router, Link, RouteTraits.Neighbour),
            Through("203.0.113.0/24", Router, Link, RouteTraits.Multicast),
            Through("203.0.113.0/24", Router, Link, RouteTraits.Broadcast),
            DirectlyOn("198.51.100.0/24", "en5", RouteTraits.Broadcast),
            Through("203.0.113.255/32", Router, Link, RouteTraits.Broadcast),
        ];

        Assert.All(pretending, route =>
        {
            var table = BehindTheTunnel(route);
            Assert.Equal(RouteReckoning.CarriesTraffic, RouteRules.Reckon(route, table, Interface(Tunnel)));
            Assert.Equal([FoundRoute.Of(route)], Finding(RouteCheck.AroundTunnel, table).Routes);
        });
    }

    // The route for everything by the link is wider than any route of the tunnel's. So is a route that holds
    // several of the tunnel's: the tunnel's narrower routes take everything it covers.
    [Fact]
    public void A_route_that_is_no_narrower_than_the_tunnels_takes_nothing_from_it()
    {
        Assert.IsType<RouteCheckInOrder>(Survey(BehindTheTunnel()).Of(RouteCheck.AroundTunnel));

        var wide = Survey(BehindTheTunnel(Through("0.0.0.0/1", Router, Link)));
        Assert.IsType<RouteCheckInOrder>(wide.Of(RouteCheck.AroundTunnel));
        Assert.IsType<RouteCheckInOrder>(wide.Of(RouteCheck.TunnelHoldsDefault));

        // As wide as one of the tunnel's is not narrower than it.
        var same = Survey(BehindTheTunnel(Through("64.0.0.0/2", Router, Link, RouteTraits.Scoped)));
        Assert.IsType<RouteCheckInOrder>(same.Of(RouteCheck.AroundTunnel));
    }

    // "Narrower than the tunnel's" is against the tunnel's route that covers the destination. Where the tunnel
    // has routes narrower still that take all of a route's range back, that route takes nothing; where they
    // take back only a part, it takes the rest.
    [Fact]
    public void A_route_the_tunnel_takes_all_of_back_is_no_finding_and_one_it_takes_part_of_back_is()
    {
        var pushed = Through("203.0.113.0/24", Router, Link);
        var firstHalf = Through("203.0.113.0/25", TunnelAddress, Tunnel);
        var secondHalf = Through("203.0.113.128/25", TunnelAddress, Tunnel);

        Assert.IsType<RouteCheckInOrder>(Survey(BehindTheTunnel(pushed, firstHalf, secondHalf)).Of(RouteCheck.AroundTunnel));
        Assert.Equal([FoundRoute.Of(pushed)], Finding(RouteCheck.AroundTunnel, BehindTheTunnel(pushed, firstHalf)).Routes);
    }

    // With no route of its own in the table the tunnel has nothing a route could be narrower than. That is said
    // as not applying, never as in order, and the other check says where traffic goes.
    [Fact]
    public void With_no_route_by_the_tunnels_device_the_check_does_not_apply()
    {
        var table = Table(TheLinksRoutes(), [Through("203.0.113.0/24", Router, Link)]);

        var notTold = NotTold(RouteCheck.AroundTunnel, table);

        Assert.Equal(RouteNotToldReason.DoesNotApply, notTold.Reason);
        Assert.Equal("No route in the table leaves by the tunnel's device utun8, so none is narrower than one of the tunnel's. The check TunnelHoldsDefault says where traffic goes instead.", notTold.Because);
        Assert.Equal([Found("0.0.0.0/0", Link, Router), Found("203.0.113.0/24", Link, Router)], Finding(RouteCheck.TunnelHoldsDefault, table).Routes);
    }

    // A finding names a bounded number of routes, and says how many more there are.
    [Fact]
    public void A_finding_names_at_most_twenty_routes_and_says_how_many_more_there_are()
    {
        var many = Enumerable.Range(0, 47).Select(index => Through($"203.0.{index}.0/24", Router, Link)).ToArray();

        var finding = Finding(RouteCheck.AroundTunnel, BehindTheTunnel(many));

        Assert.Equal(RouteConsts.MostRoutesListed, finding.Routes.Count);
        Assert.Equal(27, finding.RoutesNotListed);
        Assert.StartsWith("47 routes narrower than the tunnel's leave by another interface than utun8: 203.0.0.0/24 by en0 through 192.168.20.1, ", finding.Seen, StringComparison.Ordinal);
        Assert.EndsWith(" and 42 more. Each is for addresses of the Internet, by a link that is no tunnel.", finding.Seen, StringComparison.Ordinal);
    }

    // ---- what the lease pushes -------------------------------------------------------------------------------

    [Fact]
    public void A_lease_that_carries_classless_static_routes_is_a_finding_that_says_which()
    {
        var table = BehindTheTunnel(Through("203.0.113.0/24", Router, Link));
        var lease = LeaseWith(121, ("0.0.0.0/0", Router), ("203.0.113.0/24", Router), ("198.51.100.0/24", null), ("192.0.2.0/24", "192.168.20.254"));

        var finding = Assert.IsType<RouteFinding>(RouteRules.Survey(Read(table, lease), TunnelOn, Remembering()).Of(RouteCheck.PushedByNetwork));

        // A pushed route that is in the table is named with the interface it has there; one that is not has none.
        // The one that sends a part of the Internet the network's way and is installed is named first.
        Assert.Equal(
            [Found("203.0.113.0/24", Link, Router), Found("0.0.0.0/0", Link, Router), Found("198.51.100.0/24", null, null), Found("192.0.2.0/24", null, "192.168.20.254")],
            finding.Routes);
        Assert.Equal(
            "The lease of the primary link carries 4 classless static routes in option 121: 203.0.113.0/24 by en0 through 192.168.20.1, "
            + "0.0.0.0/0 by en0 through 192.168.20.1, 198.51.100.0/24, directly on the link and 192.0.2.0/24 through 192.168.20.254. "
            + "2 of them are in the route table now. 1 of them, named first, sends a part of the Internet the network's way.",
            finding.Seen);
        Assert.Equal(RouteSeverity.Now, finding.Severity);
        Assert.Contains("TunnelVision, CVE-2024-3661", finding.Means, StringComparison.Ordinal);
    }

    [Fact]
    public void Both_options_are_read_and_what_could_not_be_understood_or_was_cut_is_said()
    {
        var lease = new Lease(
            Held: true,
            [
                new ClasslessRoutesOption(121, [new PushedRoute(Range("203.0.113.0/24"), Address(Router))], Understood: false, CutShort: false),
                new ClasslessRoutesOption(249, [new PushedRoute(Range("203.0.113.0/24"), Address(Router)), new PushedRoute(Range("192.0.2.0/24"), Address(Router))], Understood: true, CutShort: true),
            ]);

        var finding = Assert.IsType<RouteFinding>(RouteRules.Survey(
            new RouteReading(Observed<RouteTable>.Not(RouteNotToldReason.Failed, "The call failed (error 5)."), Observed<Lease>.Of(lease), NothingResolved),
            TunnelOn,
            Remembering()).Of(RouteCheck.PushedByNetwork));

        Assert.Equal([Found("203.0.113.0/24", null, Router), Found("192.0.2.0/24", null, Router)], finding.Routes);
        Assert.Equal(
            "The lease of the primary link carries 2 classless static routes in option 121 and 249: 203.0.113.0/24 through 192.168.20.1 and 192.0.2.0/24 through 192.168.20.1. "
            + "Not all of what the option holds could be understood. It holds more routes than are read. Whether they are in the route table could not be told. "
            + "2 of them, named first, send a part of the Internet the network's way.",
            finding.Seen);

        // That the lease carries the option at all is the finding, even when nothing of it could be read.
        var unreadable = new Lease(Held: true, [new ClasslessRoutesOption(121, [], Understood: false, CutShort: false)]);
        var nothing = Assert.IsType<RouteFinding>(RouteRules.Survey(Read(BehindTheTunnel(), unreadable), TunnelOn, Remembering()).Of(RouteCheck.PushedByNetwork));
        Assert.Empty(nothing.Routes);
        Assert.StartsWith("The lease of the primary link carries 0 classless static routes in option 121. Not all of what the option holds could be understood.", nothing.Seen, StringComparison.Ordinal);
    }

    [Fact]
    public void A_lease_without_them_and_a_link_without_a_lease_are_in_order()
    {
        var without = RouteRules.Survey(Read(BehindTheTunnel(), new Lease(Held: true, [])), TunnelOn, Remembering()).Of(RouteCheck.PushedByNetwork);
        var none = RouteRules.Survey(Read(BehindTheTunnel(), Lease.None), TunnelOn, Remembering()).Of(RouteCheck.PushedByNetwork);

        Assert.StartsWith("The lease of the primary link carries no classless static routes.", Assert.IsType<RouteCheckInOrder>(without).Seen, StringComparison.Ordinal);
        Assert.Equal("The primary link has no DHCP lease, so no route was pushed by one.", Assert.IsType<RouteCheckInOrder>(none).Seen);
    }

    // SECURITY INVARIANT: a lease that could not be read is never a lease that carries nothing.
    [Fact]
    public void A_lease_that_could_not_be_read_is_not_told_whatever_the_table_says()
    {
        Assert.All(new[] { RouteNotToldReason.Refused, RouteNotToldReason.Failed, RouteNotToldReason.NotUnderstood, RouteNotToldReason.TooMuch }, why =>
        {
            var reading = new RouteReading(Observed<RouteTable>.Of(BehindTheTunnel()), Observed<Lease>.Not(why, "What was met."), NothingResolved);

            var notTold = Assert.IsType<RouteCheckNotTold>(RouteRules.Survey(reading, TunnelOn, Remembering()).Of(RouteCheck.PushedByNetwork));

            Assert.Equal((why, "The lease of the primary link was not read. What was met."), (notTold.Reason, notTold.Because));
        });
    }

    // ---- the link's own range --------------------------------------------------------------------------------

    [Fact]
    public void A_private_and_a_link_local_range_are_a_links_own()
    {
        var inOrder = InOrder(RouteCheck.OwnRange, BehindTheTunnel());

        Assert.Equal(
            "The primary link en0 is directly on 169.254.0.0/16, 192.168.20.0/24 and fe80::/64: private, shared, or link-local, or in IPv6 no wider than a network gives its link.",
            inOrder.Seen);
    }

    [Theory]
    [InlineData("203.0.113.0/24")]
    [InlineData("198.51.100.128/25")]
    [InlineData("192.0.0.0/8")]
    [InlineData("172.0.0.0/8")]
    [InlineData("100.0.0.0/8")]
    [InlineData("0.0.0.0/0")]
    [InlineData("2001:db8::/32")]
    [InlineData("2001:db8:20::/63")]
    [InlineData("64:ff9b::/96")]
    [InlineData("::/0")]
    public void A_range_that_is_no_links_own_directly_on_the_primary_link_is_a_finding_that_says_which(string range)
    {
        var finding = Finding(RouteCheck.OwnRange, BehindTheTunnel(DirectlyOn(range, Link)));

        Assert.Equal([Found(range, Link, null)], finding.Routes);
        Assert.Equal($"The primary link en0 is directly on {range}, which is not a range a network may call its own.", finding.Seen);
        Assert.Contains("TunnelCrack's LocalNet", finding.Means, StringComparison.Ordinal);

        // It is this check's to say, and is not said a second time as a route around the tunnel.
        Assert.IsNotType<RouteFinding>(Survey(BehindTheTunnel(DirectlyOn(range, Link))).Of(RouteCheck.AroundTunnel));
    }

    [Theory]
    [InlineData("10.0.0.0/8", true)]
    [InlineData("10.20.30.0/24", true)]
    [InlineData("172.16.0.0/12", true)]
    [InlineData("172.31.255.0/24", true)]
    [InlineData("192.168.0.0/16", true)]
    [InlineData("100.64.0.0/10", true)]
    [InlineData("100.127.255.0/24", true)]
    [InlineData("169.254.0.0/16", true)]
    [InlineData("fe80::/64", true)]
    [InlineData("fe80::/10", true)]
    [InlineData("fd00:1234::/32", true)]
    [InlineData("fc00::/7", true)]
    [InlineData("2001:db8:20:37::/64", true)]
    [InlineData("2001:db8:20:37::1/128", true)]
    [InlineData("9.0.0.0/8", false)]
    [InlineData("10.0.0.0/7", false)]
    [InlineData("172.32.0.0/12", false)]
    [InlineData("172.16.0.0/11", false)]
    [InlineData("192.169.0.0/16", false)]
    [InlineData("192.168.0.0/15", false)]
    [InlineData("100.128.0.0/10", false)]
    [InlineData("100.64.0.0/9", false)]
    [InlineData("169.254.0.0/15", false)]
    [InlineData("198.18.0.0/15", false)]
    [InlineData("203.0.113.0/24", false)]
    [InlineData("2001:db8:20::/63", false)]
    [InlineData("2001:db8::/32", false)]
    [InlineData("fe80::/9", false)]
    [InlineData("fc00::/6", false)]
    [InlineData("64:ff9b::/96", false)]
    [InlineData("::ffff:0:0/96", false)]
    [InlineData("4000::/64", false)]
    public void What_a_link_may_call_its_own(string range, bool own) =>
        Assert.Equal(own, RouteRules.IsALinksOwn(Range(range)));

    // A range inside another one that is named says nothing the wider one does not.
    [Fact]
    public void Of_ranges_that_hold_one_another_the_widest_is_named()
    {
        var finding = Finding(RouteCheck.OwnRange, BehindTheTunnel(DirectlyOn("203.0.113.0/24", Link), DirectlyOn("203.0.113.7/32", Link), DirectlyOn("198.51.100.0/24", Link)));

        Assert.Equal([Found("203.0.113.0/24", Link, null), Found("198.51.100.0/24", Link, null)], finding.Routes);
        Assert.Equal("The primary link en0 is directly on 203.0.113.0/24 and 198.51.100.0/24, which are not ranges a network may call its own.", finding.Seen);
    }

    [Fact]
    public void Without_a_primary_link_or_a_range_it_is_directly_on_the_links_own_range_cannot_be_told()
    {
        var offline = Table(TheLinksRoutes().Where(route => !route.Destination.IsEverything));
        var noLink = NotTold(RouteCheck.OwnRange, offline);
        Assert.Equal(RouteNotToldReason.NoPrimaryLink, noLink.Reason);
        Assert.StartsWith("No route for everything names one link that is not the tunnel's", noLink.Because, StringComparison.Ordinal);

        var noRange = NotTold(RouteCheck.OwnRange, Table([Through("0.0.0.0/0", Router, Link)]));
        Assert.Equal((RouteNotToldReason.NoPrimaryLink, "No route says which range the primary link en0 is directly on."), (noRange.Reason, noRange.Because));
    }

    // ---- the primary link ------------------------------------------------------------------------------------

    [Fact]
    public void The_primary_link_is_the_one_the_route_for_everything_that_is_not_the_tunnels_names()
    {
        Assert.Equal(new PrimaryLink(Interface(Link), Address(Router)), RouteRules.PrimaryLinkOf(BehindTheTunnel(), Interface(Tunnel)));

        // The tunnel's own route for everything names no link, and the link's scoped one then does.
        var held = Table([Through("0.0.0.0/0", TunnelAddress, Tunnel), Through("0.0.0.0/0", Router, Link, RouteTraits.Scoped)]);
        Assert.Equal(new PrimaryLink(Interface(Link), Address(Router)), RouteRules.PrimaryLinkOf(held, Interface(Tunnel)));

        // The route the kernel uses for ordinary traffic decides over ones that are scoped.
        var two = Table([Through("0.0.0.0/0", "172.16.9.1", "en5", RouteTraits.Scoped), Through("0.0.0.0/0", Router, Link)]);
        Assert.Equal(new PrimaryLink(Interface(Link), Address(Router)), RouteRules.PrimaryLinkOf(two, Interface(Tunnel)));

        // A route for everything that is directly on its link names the link and no gateway.
        Assert.Equal(new PrimaryLink(Interface(Link), null), RouteRules.PrimaryLinkOf(Table([DirectlyOn("0.0.0.0/0", Link)]), null));

        // Without IPv4, the IPv6 one.
        var six = Table([Through("::/0", "fe80::1", Link)]);
        Assert.Equal(new PrimaryLink(Interface(Link), Address("fe80::1")), RouteRules.PrimaryLinkOf(six, Interface(Tunnel)));
    }

    // Two links are not told apart by guessing, and what is down, refuses, or stays on this Mac names none.
    [Fact]
    public void Where_no_one_link_is_named_there_is_no_primary_link()
    {
        var twoScoped = Table([Through("0.0.0.0/0", TunnelAddress, Tunnel), Through("0.0.0.0/0", Router, Link, RouteTraits.Scoped), Through("0.0.0.0/0", "172.16.9.1", "en5", RouteTraits.Scoped)]);
        Assert.Null(RouteRules.PrimaryLinkOf(twoScoped, Interface(Tunnel)));
        Assert.Equal(RouteNotToldReason.NoPrimaryLink, NotTold(RouteCheck.Gateway, twoScoped).Reason);

        Assert.Null(RouteRules.PrimaryLinkOf(Table([Through("0.0.0.0/0", TunnelAddress, Tunnel)]), Interface(Tunnel)));
        Assert.Null(RouteRules.PrimaryLinkOf(Table([Through("0.0.0.0/0", Router, Link) with { Traits = RouteTraits.ThroughGateway }]), null));
        Assert.Null(RouteRules.PrimaryLinkOf(Table([Through("0.0.0.0/0", Router, Link, RouteTraits.Refusing)]), null));
        Assert.Null(RouteRules.PrimaryLinkOf(Table([Through("0.0.0.0/0", "127.0.0.1", "lo0")]), null));
        Assert.Null(RouteRules.PrimaryLinkOf(Table([Through("10.0.0.0/8", Router, Link)]), null));
    }

    // ---- the gateway -----------------------------------------------------------------------------------------

    [Fact]
    public void A_gateway_that_answers_where_it_did_when_its_network_was_first_seen_is_in_order()
    {
        var inOrder = InOrder(RouteCheck.Gateway, BehindTheTunnel());

        Assert.Equal(
            "The gateway 192.168.20.1 on en0 answers at 02:11:22:33:44:01, as it did when this network, 192.168.20.0/24, was first seen at 2026-10-11 08:00:00Z.",
            inOrder.Seen);
    }

    [Fact]
    public void A_gateway_at_another_hardware_address_than_when_its_network_was_first_seen_is_a_finding_that_says_both()
    {
        var table = Table(TheLinksRoutes(routerAt: "02:11:22:33:44:99"), TheTunnelsRoutes());

        var finding = Finding(RouteCheck.Gateway, table);

        Assert.Equal(new GatewayChange(Address(Router), Hardware("02:11:22:33:44:99"), Hardware(RouterAt)), finding.Gateway);
        Assert.Empty(finding.Routes);
        Assert.Equal(
            "The gateway 192.168.20.1 on en0 answers at 02:11:22:33:44:99. When this network, 192.168.20.0/24, was first seen at 2026-10-11 08:00:00Z, it answered at 02:11:22:33:44:01.",
            finding.Seen);
        Assert.Contains("ARP spoofing", finding.Means, StringComparison.Ordinal);
        Assert.Contains("A router that was replaced or failed over looks the same", finding.Means, StringComparison.Ordinal);
        Assert.Contains("another network that uses the same addresses", finding.Means, StringComparison.Ordinal);
        Assert.Equal(Hardware("02:11:22:33:44:99"), Survey(table).Gateway!.HardwareAddress);
    }

    // SECURITY INVARIANT: knowing a network never puts a finding in order, and not knowing one puts nothing in
    // order either. A network seen for the first time is said as that.
    [Fact]
    public void A_network_seen_for_the_first_time_is_not_told_and_never_in_order()
    {
        var first = NotTold(RouteCheck.Gateway, BehindTheTunnel(), remembered: KnownNetworks.None);

        Assert.Equal(RouteNotToldReason.FirstSeenNow, first.Reason);
        Assert.Equal(
            "The network of the gateway 192.168.20.1 in 192.168.20.0/24 is seen for the first time since SwitchBoard started, with its gateway at 02:11:22:33:44:01. There is nothing yet to compare that with.",
            first.Because);

        // The same gateway address in another range is another network, and so is another gateway in the same range.
        Assert.Equal(RouteNotToldReason.FirstSeenNow, NotTold(RouteCheck.Gateway, BehindTheTunnel(), remembered: Remembering(range: "192.168.0.0/16")).Reason);
        Assert.Equal(RouteNotToldReason.FirstSeenNow, NotTold(RouteCheck.Gateway, BehindTheTunnel(), remembered: Remembering(router: "192.168.20.254")).Reason);
    }

    // SECURITY INVARIANT: without the gateway's hardware address there is nothing to compare, and that is never
    // in order: no entry, an entry without an address, and an address macOS held back each say so, where the
    // system's configuration holds none that the system resolved either.
    [Fact]
    public void Without_the_gateways_hardware_address_the_gateway_cannot_be_told()
    {
        Route[] links = [.. TheLinksRoutes().Where(route => route.Destination != Range("192.168.20.1/32") || !route.Is(RouteTraits.Neighbour))];

        // No neighbour's entry for the gateway, among other neighbours.
        var noEntry = NotTold(RouteCheck.Gateway, Table(links, TheTunnelsRoutes()));
        Assert.Equal(
            (RouteNotToldReason.NoNeighbourEntry, "The table holds no neighbour's entry for the gateway 192.168.20.1 on en0. The system's configuration holds no hardware address that the system resolved for a router either."),
            (noEntry.Reason, noEntry.Because));

        // No neighbour's entry for anything off this Mac: what an account is handed that is not told them.
        var none = NotTold(RouteCheck.Gateway, Table(links.Where(route => !route.Is(RouteTraits.Neighbour) || route.Is(RouteTraits.ThisMacsOwn)), TheTunnelsRoutes()));
        Assert.Equal(RouteNotToldReason.NoNeighbourEntry, none.Reason);
        Assert.Equal(
            "The table holds no neighbour's entry for the gateway 192.168.20.1 on en0. It holds no neighbour's entry for any address off this Mac, which is what macOS hands an account it does not tell them to. "
            + "The system's configuration holds no hardware address that the system resolved for a router either.",
            none.Because);

        // An entry on another interface is not the gateway's.
        Assert.Equal(RouteNotToldReason.NoNeighbourEntry, NotTold(RouteCheck.Gateway, Table(links, TheTunnelsRoutes(), [Neighbour(Router, "en5", RouterAt)])).Reason);

        // An entry that is not resolved yet.
        var unresolved = NotTold(RouteCheck.Gateway, Table(links, TheTunnelsRoutes(), [Neighbour(Router, Link, at: null)]));
        Assert.Equal(
            (RouteNotToldReason.NoNeighbourEntry, "The neighbour's entry for the gateway 192.168.20.1 on en0 holds no hardware address yet. The system's configuration holds no hardware address that the system resolved for a router either."),
            (unresolved.Reason, unresolved.Because));

        // The kernel's stand-in for an address it held back is not an address, and is never compared as one.
        var withheld = Table(links, TheTunnelsRoutes(), [Neighbour(Router, Link, "02:00:00:00:00:00")]);
        var refused = NotTold(RouteCheck.Gateway, withheld, remembered: Remembering(at: "02:00:00:00:00:00"));
        Assert.Equal(
            (RouteNotToldReason.Refused, "macOS held back the hardware address of the gateway 192.168.20.1 on en0 from the account SwitchBoard runs as. The system's configuration holds no hardware address that the system resolved for a router either."),
            (refused.Reason, refused.Because));
        Assert.Null(Survey(withheld).Gateway!.HardwareAddress);
    }

    [Fact]
    public void Without_a_gateway_or_the_range_it_is_in_the_gateway_cannot_be_told()
    {
        var onLink = NotTold(RouteCheck.Gateway, Table([DirectlyOn("0.0.0.0/0", Link), DirectlyOn("192.168.20.0/24", Link)]));
        Assert.Equal((RouteNotToldReason.NoPrimaryLink, "The route for everything names the link en0 and no gateway on it."), (onLink.Reason, onLink.Because));

        var noRange = NotTold(RouteCheck.Gateway, Table([Through("0.0.0.0/0", Router, Link), Neighbour(Router, Link, RouterAt)]));
        Assert.Equal(RouteNotToldReason.NoPrimaryLink, noRange.Reason);
        Assert.Equal("No route says which range the gateway 192.168.20.1 on en0 is in, and a network is known by its gateway's address and that range.", noRange.Because);
        Assert.Equal(new GatewaySeen(Address(Router), Interface(Link), null, Hardware(RouterAt), HardwareAddressSource.KernelNeighbourEntry), Survey(Table([Through("0.0.0.0/0", Router, Link), Neighbour(Router, Link, RouterAt)])).Gateway);
    }

    // The range a gateway is in is the narrowest one its link is directly on that holds it.
    [Fact]
    public void The_gateways_network_is_its_address_and_the_narrowest_range_of_its_link_that_holds_it()
    {
        var table = BehindTheTunnel(DirectlyOn("192.168.0.0/16", Link), DirectlyOn("192.168.20.0/30", Link), DirectlyOn("192.168.20.0/25", "en5"));

        Assert.Equal(new NetworkIdentity(Address(Router), Range("192.168.20.0/30")), Survey(table).Gateway!.Network);
    }

    // A link that has only IPv6: its gateway is a link-local address, in the range every link has.
    [Fact]
    public void An_ipv6_only_links_gateway_is_judged_the_same_way()
    {
        var table = Table(
        [
            Through("::/0", "fe80::1", Link),
            DirectlyOn("fe80::/64", Link, RouteTraits.Scoped),
            DirectlyOn("2001:db8:20:37::/64", Link),
            Neighbour("fe80::1", Link, RouterAt),
        ]);
        var known = KnownNetworks.None.Seeing(new NetworkIdentity(Address("fe80::1"), Range("fe80::/64")), Hardware(RouterAt), FirstSeen);

        Assert.StartsWith("The gateway fe80::1 on en0 answers at 02:11:22:33:44:01, as it did when this network, fe80::/64, was first seen", InOrder(RouteCheck.Gateway, table, remembered: known).Seen, StringComparison.Ordinal);
        Assert.Equal(RouteNotToldReason.FirstSeenNow, NotTold(RouteCheck.Gateway, table, remembered: KnownNetworks.None).Reason);
        Assert.IsType<RouteCheckInOrder>(Survey(table, remembered: known).Of(RouteCheck.OwnRange));
    }
}
