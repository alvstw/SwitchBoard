using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using static SwitchBoard.Network.Tests.Connectivity.MadeUpMac;

namespace SwitchBoard.Network.Tests.Connectivity;

/// <summary>
/// How much a finding matters, case by case: <c>Now</c> for what really takes addresses of the Internet past the
/// tunnel, a public range as a link's own, and a gateway that changed; <c>WorthKnowing</c> for what an honest
/// network, a second tunnel, or a router among its own machines leaves standing for good.
/// </summary>
public sealed class RouteSeverityTests
{
    private static RouteSurvey Survey(RouteTable table, Lease? lease = null, KnownNetworks? remembered = null) =>
        RouteRules.Survey(Read(table, lease ?? Lease.None), TunnelOn, remembered ?? Remembering());

    private static RouteFinding Finding(RouteCheck check, RouteTable table, Lease? lease = null, KnownNetworks? remembered = null) =>
        Assert.IsType<RouteFinding>(Survey(table, lease, remembered).Of(check));

    private static RouteTable BehindBothTunnels(params Route[] more) => Table(TheLinksRoutes(), TheTunnelsRoutes(ipv6: true), more);

    /// <summary>The tunnel's IPv4 routes with one private range left out of them, as an engine told to leave a range alone installs them.</summary>
    private static IEnumerable<Route> TheTunnelsRoutesWithout10Slash8() =>
        new[] { "1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1" }
            .Select(range => Through(range, TunnelAddress, Tunnel));

    // ---- the two levels, and what holds of every finding -----------------------------------------------------

    [Fact]
    public void There_are_two_levels_with_the_leak_audits_names_and_now_comes_first()
    {
        Assert.Equal(["Now", "WorthKnowing"], Enum.GetNames<RouteSeverity>());
        Assert.Equal([1, 2], Enum.GetValues<RouteSeverity>().Select(severity => (int)severity));
    }

    // What is a leak or an exposure now is named before what is only worth knowing, whatever the order of the checks.
    [Fact]
    public void Findings_are_given_with_what_matters_now_first()
    {
        var table = Table(TheLinksRoutes(routerAt: "02:11:22:33:44:99"), TheTunnelsRoutes(), [Through("10.0.0.0/8", Router, Link), DirectlyOn("198.51.100.0/24", Link)]);

        var survey = Survey(table, LeaseWith(121, ("0.0.0.0/0", Router)));

        Assert.Equal(
            [
                (RouteCheck.OwnRange, RouteSeverity.Now), (RouteCheck.Gateway, RouteSeverity.Now),
                (RouteCheck.AroundTunnel, RouteSeverity.WorthKnowing), (RouteCheck.PushedByNetwork, RouteSeverity.WorthKnowing),
            ],
            survey.Findings.Select(finding => (finding.Check, finding.Severity)));

        // The outcomes themselves stay one for each check, in the order of the checks.
        Assert.Equal(RouteRules.Checks, survey.Outcomes.Select(outcome => outcome.Check));
        Assert.All(survey.Findings, finding => Assert.Equal(RouteRules.Means(finding.Check, finding.Severity), finding.Means));
    }

    [Fact]
    public void What_a_finding_means_is_said_for_its_check_and_its_level()
    {
        var sentences = RouteRules.Checks.SelectMany(check => Enum.GetValues<RouteSeverity>().Select(severity => RouteRules.Means(check, severity))).ToList();

        Assert.All(sentences, sentence => Assert.True(sentence.Length > 60 && sentence.EndsWith('.')));

        // The three checks that have both levels say something else at each.
        Assert.All(new[] { RouteCheck.TunnelHoldsDefault, RouteCheck.AroundTunnel, RouteCheck.PushedByNetwork }, check =>
            Assert.NotEqual(RouteRules.Means(check, RouteSeverity.Now), RouteRules.Means(check, RouteSeverity.WorthKnowing)));
        Assert.Contains("None of it is traffic to the Internet over the network this Mac is on", RouteRules.Means(RouteCheck.AroundTunnel, RouteSeverity.WorthKnowing), StringComparison.Ordinal);
        Assert.Contains("TunnelVision, CVE-2024-3661", RouteRules.Means(RouteCheck.AroundTunnel, RouteSeverity.Now), StringComparison.Ordinal);
        Assert.Throws<ArgumentOutOfRangeException>(() => RouteRules.Means((RouteCheck)0, RouteSeverity.Now));
    }

    // ---- which ranges are of the Internet, and which interfaces are tunnels ------------------------------------

    [Theory]
    [InlineData("203.0.113.0/24", true)]
    [InlineData("198.51.100.7/32", true)]
    [InlineData("0.0.0.0/0", true)]
    [InlineData("0.0.0.0/1", true)]
    [InlineData("128.0.0.0/1", true)]
    [InlineData("10.0.0.0/7", true)]
    [InlineData("172.16.0.0/11", true)]
    [InlineData("192.168.0.0/15", true)]
    [InlineData("100.64.0.0/9", true)]
    [InlineData("198.18.0.0/16", true)]
    [InlineData("240.0.0.0/4", true)]
    [InlineData("10.0.0.0/8", false)]
    [InlineData("10.20.30.0/24", false)]
    [InlineData("172.16.0.0/12", false)]
    [InlineData("192.168.99.0/24", false)]
    [InlineData("100.64.0.0/10", false)]
    [InlineData("169.254.169.254/32", false)]
    [InlineData("127.0.0.0/8", false)]
    [InlineData("224.0.0.0/4", false)]
    [InlineData("255.255.255.255/32", false)]
    [InlineData("0.0.0.0/8", false)]
    [InlineData("::/0", true)]
    [InlineData("2000::/3", true)]
    [InlineData("2001:db8:5::/48", true)]
    [InlineData("64:ff9b::/96", true)]
    [InlineData("fc00::/6", true)]
    [InlineData("fc00::/7", false)]
    [InlineData("fd00:1234::/32", false)]
    [InlineData("fe80::/64", false)]
    [InlineData("ff02::/16", false)]
    [InlineData("::1/128", false)]
    public void A_range_holds_addresses_of_the_internet_unless_all_of_it_is_in_a_range_that_is_never_routed_there(string range, bool ofTheInternet) =>
        Assert.Equal(ofTheInternet, RouteRules.HoldsAddressesOfTheInternet(Range(range)));

    // A tunnel is known by its driver. Only something installed on this Mac with an administrator's rights can
    // make one, and no network can: so a route by one is another matter than a route by a link.
    [Theory]
    [InlineData("utun5", true)]
    [InlineData("utun0", true)]
    [InlineData("ipsec0", true)]
    [InlineData("ppp0", true)]
    [InlineData("gif0", true)]
    [InlineData("stf0", true)]
    [InlineData("tun3", true)]
    [InlineData("tap0", true)]
    [InlineData("en0", false)]
    [InlineData("en5", false)]
    [InlineData("bridge100", false)]
    [InlineData("awdl0", false)]
    [InlineData("lo0", false)]
    [InlineData("vmenet0", false)]
    [InlineData("utunnel0", false)]
    [InlineData("tunnel", false)]
    public void A_tunnel_is_known_by_its_driver(string name, bool tunnel) =>
        Assert.Equal(tunnel, Interface(name).IsTunnel);

    // ---- a route around the tunnel ---------------------------------------------------------------------------

    public static TheoryData<string, string, string?, RouteSeverity> RoutesAround => new()
    {
        // Addresses of the Internet, narrower than the tunnel's, by a link that is no tunnel: now.
        { "203.0.113.0/24", Link, Router, RouteSeverity.Now },
        { "198.51.100.7/32", Link, Router, RouteSeverity.Now },
        { "128.0.0.0/2", Link, Router, RouteSeverity.Now },
        { "10.0.0.0/7", Link, Router, RouteSeverity.Now },
        { "192.0.2.0/24", "en5", "172.16.9.1", RouteSeverity.Now },
        { "2001:db8:5::/48", Link, "fe80::1", RouteSeverity.Now },

        // The range the engine hands out made-up addresses from is not private: taking it takes every name's traffic.
        { "198.18.0.0/16", Link, Router, RouteSeverity.Now },

        // A public range a link that is no tunnel and not the primary one says it is directly on: the same
        // as on the primary link, where it is now as well.
        { "198.51.100.0/24", "en5", null, RouteSeverity.Now },
        { "2001:db8::/32", "en5", null, RouteSeverity.Now },

        // A private, shared, or unique-local range through a gateway: a router among its own machines.
        { "10.0.0.0/8", Link, Router, RouteSeverity.WorthKnowing },
        { "172.16.0.0/12", Link, Router, RouteSeverity.WorthKnowing },
        { "192.168.99.0/24", Link, Router, RouteSeverity.WorthKnowing },
        { "100.64.0.0/10", Link, Router, RouteSeverity.WorthKnowing },
        { "fd00:1234::/32", Link, "fe80::2", RouteSeverity.WorthKnowing },
        { "fd12:3456:789a::/64", "en5", "fe80::9", RouteSeverity.WorthKnowing },

        // Another tunnel's routes, whatever they are for.
        { "10.0.0.0/8", "utun5", "10.8.0.1", RouteSeverity.WorthKnowing },
        { "203.0.113.0/24", "utun5", "10.8.0.1", RouteSeverity.WorthKnowing },
        { "203.0.113.9/32", "utun5", null, RouteSeverity.WorthKnowing },
        { "192.0.2.0/24", "ipsec0", "10.9.0.1", RouteSeverity.WorthKnowing },
        { "2001:db8:5::/48", "utun5", "fe80::2", RouteSeverity.WorthKnowing },
    };

    [Theory]
    [MemberData(nameof(RoutesAround))]
    public void A_route_around_the_tunnel_matters_now_only_when_it_takes_addresses_of_the_internet_by_a_link(string range, string by, string? gateway, RouteSeverity severity)
    {
        var route = gateway is null ? DirectlyOn(range, by) : Through(range, gateway, by);

        var finding = Finding(RouteCheck.AroundTunnel, BehindBothTunnels(route));

        Assert.Equal(severity, finding.Severity);
        Assert.Equal([FoundRoute.Of(route)], finding.Routes);
        Assert.Equal(RouteRules.Means(RouteCheck.AroundTunnel, severity), finding.Means);
        Assert.EndsWith(
            severity == RouteSeverity.Now
                ? " It is for addresses of the Internet, by a link that is no tunnel."
                : " It is for a private, shared, or unique-local range, or leaves by another tunnel: no address of the Internet goes by it over a link.",
            finding.Seen,
            StringComparison.Ordinal);
    }

    // One route that matters now makes the finding matter now, and it is named before the rest.
    [Fact]
    public void Among_several_routes_the_ones_that_matter_now_are_named_first_and_make_the_finding_matter_now()
    {
        var home = Through("10.0.0.0/8", Router, Link);
        var other = Through("192.0.2.0/24", "10.8.0.1", "utun5");
        var pushed = Through("203.0.113.0/24", Router, Link);
        var alsoPushed = Through("198.51.100.0/25", Router, Link);

        var mixed = Finding(RouteCheck.AroundTunnel, BehindTheTunnel(home, other, pushed, alsoPushed));
        var none = Finding(RouteCheck.AroundTunnel, BehindTheTunnel(home, other));
        var all = Finding(RouteCheck.AroundTunnel, BehindTheTunnel(pushed, alsoPushed));

        Assert.Equal(RouteSeverity.Now, mixed.Severity);
        Assert.Equal([FoundRoute.Of(pushed), FoundRoute.Of(alsoPushed), FoundRoute.Of(home), FoundRoute.Of(other)], mixed.Routes);
        Assert.Equal(
            "4 routes narrower than the tunnel's leave by another interface than utun8: 203.0.113.0/24 by en0 through 192.168.20.1, 198.51.100.0/25 by en0 through 192.168.20.1, "
            + "10.0.0.0/8 by en0 through 192.168.20.1 and 192.0.2.0/24 by utun5 through 10.8.0.1. "
            + "2 of them, named first, are for addresses of the Internet by a link that is no tunnel; the rest are for private, shared, or unique-local ranges, or leave by another tunnel.",
            mixed.Seen);

        Assert.Equal(RouteSeverity.WorthKnowing, none.Severity);
        Assert.EndsWith(" Each is for a private, shared, or unique-local range, or leaves by another tunnel: no address of the Internet goes by them over a link.", none.Seen, StringComparison.Ordinal);

        Assert.Equal(RouteSeverity.Now, all.Severity);
        Assert.EndsWith(" Each is for addresses of the Internet, by a link that is no tunnel.", all.Seen, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: a finding names a bounded number of routes, and the ones that matter now are among
    // them: however many routes that are only worth knowing a network or a tunnel adds, they do not push the
    // one that takes the Internet past the tunnel out of what is named.
    [Fact]
    public void Routes_that_are_only_worth_knowing_never_push_one_that_matters_now_out_of_what_is_named()
    {
        var noise = Enumerable.Range(0, 60).Select(index => Through($"10.{index}.0.0/16", Router, Link));
        var pushed = Through("203.0.113.0/24", Router, Link);

        var finding = Finding(RouteCheck.AroundTunnel, BehindTheTunnel([.. noise, pushed]));

        Assert.Equal(RouteSeverity.Now, finding.Severity);
        Assert.Equal(FoundRoute.Of(pushed), finding.Routes[0]);
        Assert.Equal((RouteConsts.MostRoutesListed, 41), (finding.Routes.Count, finding.RoutesNotListed));
    }

    // ---- the tunnel holds the route for everything -----------------------------------------------------------

    [Fact]
    public void A_tunnel_that_does_not_hold_addresses_of_the_internet_while_it_is_on_matters_now()
    {
        // No route by the tunnel's device at all; the link's IPv6 route for everything while the tunnel carries
        // none; a gap in the tunnel's routes that is public.
        var noRoutes = Finding(RouteCheck.TunnelHoldsDefault, Table(TheLinksRoutes()));
        var ipv6ByTheLink = Finding(RouteCheck.TunnelHoldsDefault, BehindTheTunnel(Through("::/0", "fe80::1", Link)));
        var publicGap = Finding(RouteCheck.TunnelHoldsDefault, Table(TheLinksRoutes(), TheTunnelsRoutes().Where(route => route.Destination != Range("64.0.0.0/2"))));

        Assert.All(new[] { noRoutes, ipv6ByTheLink, publicGap }, finding =>
        {
            Assert.Equal(RouteSeverity.Now, finding.Severity);
            Assert.Equal(RouteRules.Means(RouteCheck.TunnelHoldsDefault, RouteSeverity.Now), finding.Means);
            Assert.DoesNotContain("holds no address of the Internet", finding.Seen, StringComparison.Ordinal);
        });
    }

    // It is the engine not holding the traffic that matters, whoever carries it instead: another tunnel that
    // has the route for everything leaves none of the engine's rules applied.
    [Fact]
    public void It_matters_now_as_well_when_another_tunnel_carries_what_the_engines_does_not_hold()
    {
        var table = Table(TheLinksRoutes().Where(route => !route.Destination.IsEverything), [Through("0.0.0.0/0", "10.8.0.1", "utun5"), Through("0.0.0.0/0", Router, Link, RouteTraits.Scoped)]);

        var finding = Finding(RouteCheck.TunnelHoldsDefault, table);

        Assert.Equal(RouteSeverity.Now, finding.Severity);
        Assert.Equal([new FoundRoute(Range("0.0.0.0/0"), Interface("utun5"), Address("10.8.0.1"))], finding.Routes);
    }

    // What the tunnel leaves out and another route carries can be no address of the Internet at all: a private
    // range the engine was told to leave alone, or a unique-local range a border router on the link announces
    // while the tunnel carries no IPv6.
    [Fact]
    public void What_the_tunnel_does_not_hold_is_only_worth_knowing_when_none_of_it_is_of_the_internet()
    {
        var leftAlone = Finding(RouteCheck.TunnelHoldsDefault, Table(TheLinksRoutes(), TheTunnelsRoutesWithout10Slash8()));
        var borderRouter = Finding(RouteCheck.TunnelHoldsDefault, BehindTheTunnel(Through("fd12:3456:789a::/64", "fe80::9", Link)));

        Assert.Equal(RouteSeverity.WorthKnowing, leftAlone.Severity);
        Assert.Equal([new FoundRoute(Range("0.0.0.0/0"), Interface(Link), Address(Router))], leftAlone.Routes);
        Assert.Equal(
            "IPv4: the routes by the tunnel's device utun8 do not cover every address, and what they leave follows 0.0.0.0/0 by en0 through 192.168.20.1. "
            + "IPv6: no route leaves by the tunnel's device utun8, and no other route carries IPv6 traffic off this Mac either. "
            + "What follows them holds no address of the Internet: it is private, shared, unique-local, or never routed there.",
            leftAlone.Seen);
        Assert.Equal(RouteRules.Means(RouteCheck.TunnelHoldsDefault, RouteSeverity.WorthKnowing), leftAlone.Means);

        Assert.Equal(RouteSeverity.WorthKnowing, borderRouter.Severity);
        Assert.Equal([new FoundRoute(Range("fd12:3456:789a::/64"), Interface(Link), Address("fe80::9"))], borderRouter.Routes);

        // The same gap beside one that is public matters now, and the route that carries the public one is first.
        var both = Finding(RouteCheck.TunnelHoldsDefault, Table(TheLinksRoutes(), TheTunnelsRoutesWithout10Slash8(), [Through("fd12:3456:789a::/64", "fe80::9", Link), Through("::/0", "fe80::1", Link)]));
        Assert.Equal(RouteSeverity.Now, both.Severity);
        Assert.Equal(Range("::/0"), both.Routes[0].Destination);
    }

    // ---- what the lease pushes -------------------------------------------------------------------------------

    public static TheoryData<string, RouteSeverity> Leases => new()
    {
        // A route for everything says no more than the lease's router option would.
        { "everything", RouteSeverity.WorthKnowing },

        // The network's own ranges, to route among its own machines.
        { "everything and private ranges", RouteSeverity.WorthKnowing },

        // A part of the Internet, sent the network's way, and installed.
        { "a public range in the table", RouteSeverity.Now },
        { "half of everything in the table", RouteSeverity.Now },
        { "a public range directly on the link in the table", RouteSeverity.Now },

        // Carried and not installed: nothing goes by it now.
        { "a public range not in the table", RouteSeverity.WorthKnowing },

        // What it holds beyond what was read is not known, and that is not waved through.
        { "an option that could not be understood", RouteSeverity.Now },
        { "an option that was cut", RouteSeverity.Now },
    };

    [Theory]
    [MemberData(nameof(Leases))]
    public void A_lease_matters_now_only_when_it_sends_a_part_of_the_internet_the_networks_way(string which, RouteSeverity severity)
    {
        var (table, lease) = which switch
        {
            "everything" => (BehindTheTunnel(), LeaseWith(121, ("0.0.0.0/0", Router))),
            "everything and private ranges" => (
                BehindTheTunnel(Through("10.0.0.0/8", Router, Link)),
                LeaseWith(121, ("0.0.0.0/0", Router), ("10.0.0.0/8", Router), ("192.168.20.0/24", null), ("169.254.169.254/32", Router))),
            "a public range in the table" => (BehindTheTunnel(Through("203.0.113.0/24", Router, Link)), LeaseWith(121, ("0.0.0.0/0", Router), ("203.0.113.0/24", Router))),
            "half of everything in the table" => (BehindTheTunnel(Through("0.0.0.0/1", Router, Link)), LeaseWith(121, ("0.0.0.0/1", Router))),
            "a public range directly on the link in the table" => (BehindTheTunnel(DirectlyOn("198.51.100.0/24", Link)), LeaseWith(121, ("198.51.100.0/24", null))),
            "a public range not in the table" => (BehindTheTunnel(), LeaseWith(121, ("0.0.0.0/0", Router), ("203.0.113.0/24", Router))),
            "an option that could not be understood" => (BehindTheTunnel(), new Lease(Held: true, [new ClasslessRoutesOption(121, [new PushedRoute(Range("0.0.0.0/0"), Address(Router))], Understood: false, CutShort: false)])),
            _ => (BehindTheTunnel(), new Lease(Held: true, [new ClasslessRoutesOption(121, [new PushedRoute(Range("0.0.0.0/0"), Address(Router))], Understood: true, CutShort: true)])),
        };

        var finding = Finding(RouteCheck.PushedByNetwork, table, lease);

        Assert.Equal(severity, finding.Severity);
        Assert.Equal(RouteRules.Means(RouteCheck.PushedByNetwork, severity), finding.Means);
    }

    // SECURITY INVARIANT: whether a pushed route is installed is said only of a table that was read. Where the
    // table could not be read, a lease that carries a part of the Internet matters now: unknown is not taken
    // for not installed.
    [Fact]
    public void A_lease_that_carries_a_part_of_the_internet_matters_now_when_the_table_could_not_be_read()
    {
        var reading = new RouteReading(
            Observed<RouteTable>.Not(RouteNotToldReason.Failed, "The call failed (error 5)."),
            Observed<Lease>.Of(LeaseWith(121, ("0.0.0.0/0", Router), ("203.0.113.0/24", Router))),
            NothingResolved);

        var finding = Assert.IsType<RouteFinding>(RouteRules.Survey(reading, TunnelOn, Remembering()).Of(RouteCheck.PushedByNetwork));

        Assert.Equal(RouteSeverity.Now, finding.Severity);
        Assert.Equal(Range("203.0.113.0/24"), finding.Routes[0].Destination);
        Assert.Equal(
            "The lease of the primary link carries 2 classless static routes in option 121: 203.0.113.0/24 through 192.168.20.1 and 0.0.0.0/0 through 192.168.20.1. "
            + "Whether they are in the route table could not be told. 1 of them, named first, sends a part of the Internet the network's way.",
            finding.Seen);

        // With nothing but a route for everything there is nothing that could be installed and matter.
        var everything = reading with { Lease = Observed<Lease>.Of(LeaseWith(121, ("0.0.0.0/0", Router))) };
        Assert.Equal(RouteSeverity.WorthKnowing, Assert.IsType<RouteFinding>(RouteRules.Survey(everything, TunnelOn, Remembering()).Of(RouteCheck.PushedByNetwork)).Severity);
    }

    [Fact]
    public void What_a_lease_pushes_is_said_with_what_makes_it_matter_or_not()
    {
        var worth = Finding(RouteCheck.PushedByNetwork, BehindTheTunnel(), LeaseWith(121, ("0.0.0.0/0", Router), ("10.0.0.0/8", Router)));
        var notUnderstood = Finding(RouteCheck.PushedByNetwork, BehindTheTunnel(), new Lease(Held: true, [new ClasslessRoutesOption(121, [], Understood: false, CutShort: false)]));

        Assert.Equal(
            "The lease of the primary link carries 2 classless static routes in option 121: 0.0.0.0/0 by en0 through 192.168.20.1 and 10.0.0.0/8 through 192.168.20.1. "
            + "1 of them is in the route table now. None of them sends a part of the Internet the network's way: a route for everything says no more than the lease's router option would, "
            + "and the rest are for private, shared, or link-local ranges, or are not in the table.",
            worth.Seen);
        Assert.Equal(
            "The lease of the primary link carries 0 classless static routes in option 121. Not all of what the option holds could be understood. "
            + "0 of them are in the route table now. What the option holds beyond what was read is not known.",
            notUnderstood.Seen);
    }

    // ---- the link's own range, and the gateway ---------------------------------------------------------------

    // A public range as the primary link's own is how a network keeps this Mac's traffic to those addresses on
    // the link, and a gateway at another hardware address is how someone on the link takes all of it: both now.
    [Theory]
    [InlineData("203.0.113.0/24")]
    [InlineData("0.0.0.0/0")]
    [InlineData("2001:db8::/32")]
    [InlineData("64:ff9b::/96")]
    public void A_range_that_is_no_links_own_on_the_primary_link_matters_now(string range)
    {
        var finding = Finding(RouteCheck.OwnRange, BehindTheTunnel(DirectlyOn(range, Link)));

        Assert.Equal(RouteSeverity.Now, finding.Severity);
        Assert.Equal(RouteRules.Means(RouteCheck.OwnRange, RouteSeverity.Now), finding.Means);
    }

    [Fact]
    public void A_gateway_that_changed_matters_now()
    {
        var finding = Finding(RouteCheck.Gateway, Table(TheLinksRoutes(routerAt: "02:11:22:33:44:99"), TheTunnelsRoutes()));

        Assert.Equal(RouteSeverity.Now, finding.Severity);
        Assert.Equal(RouteRules.Means(RouteCheck.Gateway, RouteSeverity.Now), finding.Means);
    }

    // A reading on a version nobody checked changes what a finding says, not how much it matters.
    [Fact]
    public void A_finding_keeps_its_level_on_a_version_nobody_checked()
    {
        var survey = Survey(BehindTheTunnel(Through("10.0.0.0/8", Router, Link), DirectlyOn("198.51.100.0/24", Link)));

        var unverified = RouteRules.ReadOnAnUnverifiedVersion(survey, VerifiedVersions.Of("27.0.1", "27.0.1"), MacOSVersion.Create("28.0").Value);

        Assert.Equal(
            [(RouteCheck.OwnRange, RouteSeverity.Now), (RouteCheck.AroundTunnel, RouteSeverity.WorthKnowing)],
            unverified.Findings.Select(finding => (finding.Check, finding.Severity)));
    }
}
