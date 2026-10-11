using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using static SwitchBoard.Network.Tests.Connectivity.MadeUpMac;

namespace SwitchBoard.Network.Tests.Connectivity;

/// <summary>
/// Where the gateway's hardware address comes from, over readings a test makes up: the kernel's own neighbour
/// entry whenever it tells, and what the system resolved when it configured the link where the kernel's does
/// not tell. What is said by the second says what it is worth.
/// </summary>
public sealed class RouteGatewaySourceTests
{
    private const string Worth =
        "That is the hardware address the system itself resolved when it configured the link, read from the system's configuration because the kernel's table did not tell the gateway's. "
        + "It shows a gateway that is another machine than when this network was first seen. "
        + "It may not move when only this Mac's neighbour cache is deceived, and an address that is as it was does not rule that out.";

    private static RouteSurvey Survey(RouteTable table, Observed<RouterSaid> router, KnownNetworks? remembered = null) =>
        RouteRules.Survey(Read(table, router), TunnelOn, remembered ?? Remembering());

    private static RouteCheckNotTold NotTold(RouteTable table, Observed<RouterSaid> router, KnownNetworks? remembered = null) =>
        Assert.IsType<RouteCheckNotTold>(Survey(table, router, remembered).Of(RouteCheck.Gateway));

    // SECURITY INVARIANT: the kernel's own entry for the gateway is the one that counts whenever it tells. What
    // the system resolved is not looked at then: it neither clears a gateway the kernel shows changed, nor
    // makes a finding of one the kernel shows as it was.
    [Fact]
    public void The_kernels_own_entry_is_the_one_that_counts_whenever_it_tells()
    {
        var survey = Survey(BehindTheTunnel(), Resolved(at: "02:11:22:33:44:77"));

        Assert.Equal(new GatewaySeen(Address(Router), Interface(Link), Range("192.168.20.0/24"), Hardware(RouterAt), HardwareAddressSource.KernelNeighbourEntry), survey.Gateway);
        Assert.Equal(
            "The gateway 192.168.20.1 on en0 answers at 02:11:22:33:44:01, as it did when this network, 192.168.20.0/24, was first seen at 2026-10-11 08:00:00Z.",
            Assert.IsType<RouteCheckInOrder>(survey.Of(RouteCheck.Gateway)).Seen);

        // The kernel shows it changed, and the system resolved what it was first seen with: it is a finding.
        var changed = Survey(Table(TheLinksRoutes(routerAt: "02:11:22:33:44:99"), TheTunnelsRoutes()), Resolved());
        var finding = Assert.IsType<RouteFinding>(changed.Of(RouteCheck.Gateway));
        Assert.Equal(new GatewayChange(Address(Router), Hardware("02:11:22:33:44:99"), Hardware(RouterAt)), finding.Gateway);
        Assert.Equal(HardwareAddressSource.KernelNeighbourEntry, changed.Gateway!.Source);
        Assert.DoesNotContain("system", finding.Seen, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Where_the_kernel_hands_no_entry_over_what_the_system_resolved_is_used_and_says_what_it_is_worth()
    {
        var survey = Survey(BehindTheTunnelUntold(), Resolved());

        Assert.Equal(new GatewaySeen(Address(Router), Interface(Link), Range("192.168.20.0/24"), Hardware(RouterAt), HardwareAddressSource.SystemConfiguration), survey.Gateway);
        Assert.Equal(
            $"The system resolved 02:11:22:33:44:01 for the gateway 192.168.20.1 on en0 when it configured the link, as when this network, 192.168.20.0/24, was first seen at 2026-10-11 08:00:00Z. {Worth}",
            Assert.IsType<RouteCheckInOrder>(survey.Of(RouteCheck.Gateway)).Seen);
    }

    [Fact]
    public void What_the_system_resolved_at_another_address_than_when_the_network_was_first_seen_is_a_finding_that_matters_now()
    {
        var survey = Survey(BehindTheTunnelUntold(), Resolved(at: "02:11:22:33:44:99"));

        var finding = Assert.IsType<RouteFinding>(survey.Of(RouteCheck.Gateway));
        Assert.Equal(RouteSeverity.Now, finding.Severity);
        Assert.Equal(new GatewayChange(Address(Router), Hardware("02:11:22:33:44:99"), Hardware(RouterAt)), finding.Gateway);
        Assert.Empty(finding.Routes);
        Assert.Equal(
            $"The system resolved 02:11:22:33:44:99 for the gateway 192.168.20.1 on en0 when it configured the link. When this network, 192.168.20.0/24, was first seen at 2026-10-11 08:00:00Z, its gateway was at 02:11:22:33:44:01. {Worth}",
            finding.Seen);
        Assert.Equal(RouteRules.Means(RouteCheck.Gateway, RouteSeverity.Now), finding.Means);
        Assert.Equal((Hardware("02:11:22:33:44:99"), HardwareAddressSource.SystemConfiguration), (survey.Gateway!.HardwareAddress, survey.Gateway.Source));
    }

    // SECURITY INVARIANT: a network seen for the first time is never in order, whichever way its gateway's
    // hardware address was told. It is said as that, with the address, so that it is remembered for the next.
    [Fact]
    public void A_network_first_seen_by_what_the_system_resolved_is_not_told_and_is_remembered_by_it()
    {
        var first = NotTold(BehindTheTunnelUntold(), Resolved(), remembered: KnownNetworks.None);

        Assert.Equal(RouteNotToldReason.FirstSeenNow, first.Reason);
        Assert.Equal(
            $"The network of the gateway 192.168.20.1 in 192.168.20.0/24 is seen for the first time since SwitchBoard started, with its gateway at 02:11:22:33:44:01. There is nothing yet to compare that with. {Worth}",
            first.Because);
        Assert.Equal(Hardware(RouterAt), Survey(BehindTheTunnelUntold(), Resolved(), KnownNetworks.None).Gateway!.HardwareAddress);
    }

    public static TheoryData<string> WaysTheKernelDoesNotTell => new() { "no entry for the gateway", "no entry off this Mac", "an entry on another interface", "an entry with no address yet", "the stand-in" };

    private static RouteTable Untold(string how)
    {
        Route[] links = [.. TheLinksRoutes().Where(route => route.Destination != Range("192.168.20.1/32") || !route.Is(RouteTraits.Neighbour))];
        return how switch
        {
            "no entry for the gateway" => Table(links, TheTunnelsRoutes()),
            "no entry off this Mac" => BehindTheTunnelUntold(),
            "an entry on another interface" => Table(links, TheTunnelsRoutes(), [Neighbour(Router, "en5", "02:11:22:33:44:55")]),
            "an entry with no address yet" => Table(links, TheTunnelsRoutes(), [Neighbour(Router, Link, at: null)]),
            "the stand-in" => Table(links, TheTunnelsRoutes(), [Neighbour(Router, Link, "02:00:00:00:00:00")]),
            _ => throw new ArgumentOutOfRangeException(nameof(how), how, "No such table."),
        };
    }

    // However the kernel's table fails to tell the gateway's hardware address, what the system resolved is used.
    [Theory]
    [MemberData(nameof(WaysTheKernelDoesNotTell))]
    public void However_the_kernel_does_not_tell_what_the_system_resolved_is_used(string how)
    {
        var survey = Survey(Untold(how), Resolved());

        Assert.Equal((Hardware(RouterAt), HardwareAddressSource.SystemConfiguration), (survey.Gateway!.HardwareAddress, survey.Gateway.Source));
        Assert.StartsWith("The system resolved 02:11:22:33:44:01 for the gateway 192.168.20.1 on en0", Assert.IsType<RouteCheckInOrder>(survey.Of(RouteCheck.Gateway)).Seen, StringComparison.Ordinal);
        Assert.IsType<RouteFinding>(Survey(Untold(how), Resolved(at: "02:11:22:33:44:99")).Of(RouteCheck.Gateway));
    }

    // SECURITY INVARIANT: where neither the kernel nor the system's configuration tells, the check cannot tell,
    // for the reason the kernel did not, and says what the system's configuration came to. It is never in order.
    [Theory]
    [MemberData(nameof(WaysTheKernelDoesNotTell))]
    public void Where_neither_tells_the_gateway_cannot_be_told_as_before(string how)
    {
        var (reason, kernel) = how switch
        {
            "no entry off this Mac" => (RouteNotToldReason.NoNeighbourEntry, "The table holds no neighbour's entry for the gateway 192.168.20.1 on en0. It holds no neighbour's entry for any address off this Mac, which is what macOS hands an account it does not tell them to."),
            "an entry with no address yet" => (RouteNotToldReason.NoNeighbourEntry, "The neighbour's entry for the gateway 192.168.20.1 on en0 holds no hardware address yet."),
            "the stand-in" => (RouteNotToldReason.Refused, "macOS held back the hardware address of the gateway 192.168.20.1 on en0 from the account SwitchBoard runs as."),
            _ => (RouteNotToldReason.NoNeighbourEntry, "The table holds no neighbour's entry for the gateway 192.168.20.1 on en0."),
        };

        var nothing = NotTold(Untold(how), NothingResolved);
        var notRead = NotTold(Untold(how), Observed<RouterSaid>.Not(RouteNotToldReason.Refused, "macOS refused the account SwitchBoard runs as."));

        Assert.Equal((reason, $"{kernel} The system's configuration holds no hardware address that the system resolved for a router either."), (nothing.Reason, nothing.Because));
        Assert.Equal((reason, $"{kernel} What the system itself resolved for the router was not read either. macOS refused the account SwitchBoard runs as."), (notRead.Reason, notRead.Because));
        Assert.Equal((null, null), (Survey(Untold(how), NothingResolved).Gateway!.HardwareAddress, Survey(Untold(how), NothingResolved).Gateway!.Source));
    }

    // SECURITY INVARIANT: what the system resolved is used only for this very gateway on this very link, and
    // only when it is a machine's address. What it resolved for another router, or on another link, says
    // nothing of this gateway, and is never compared as if it did.
    [Fact]
    public void What_the_system_resolved_for_another_router_or_another_link_or_as_the_stand_in_says_nothing_of_this_gateway()
    {
        const string Kernel = "The table holds no neighbour's entry for the gateway 192.168.20.1 on en0. It holds no neighbour's entry for any address off this Mac, which is what macOS hands an account it does not tell them to.";
        var known = Remembering(at: "02:11:22:33:44:99");

        var otherRouter = NotTold(BehindTheTunnelUntold(), Resolved(at: "02:11:22:33:44:99", router: "192.168.20.254"), known);
        var otherLink = NotTold(BehindTheTunnelUntold(), Resolved(at: "02:11:22:33:44:99", by: "en5"), known);
        var standIn = NotTold(BehindTheTunnelUntold(), Resolved(at: "02:00:00:00:00:00"), Remembering(at: "02:00:00:00:00:00"));

        Assert.Equal(
            (RouteNotToldReason.NoNeighbourEntry, $"{Kernel} What the system's configuration holds is the hardware address the system resolved for 192.168.20.254, which is not this gateway, so it says nothing of it."),
            (otherRouter.Reason, otherRouter.Because));
        Assert.Equal(
            (RouteNotToldReason.NoNeighbourEntry, $"{Kernel} What the system's configuration holds is the hardware address the system resolved for the router on en5, which is not this link, so it says nothing of this gateway."),
            (otherLink.Reason, otherLink.Because));
        Assert.Equal(
            (RouteNotToldReason.NoNeighbourEntry, $"{Kernel} What the system's configuration holds for the router is the kernel's stand-in for a hardware address that is held back, and no machine's."),
            (standIn.Reason, standIn.Because));
        Assert.All(
            new[] { Resolved(router: "192.168.20.254"), Resolved(by: "en5"), Resolved(at: "02:00:00:00:00:00") },
            router => Assert.Equal((null, null), (Survey(BehindTheTunnelUntold(), router).Gateway!.HardwareAddress, Survey(BehindTheTunnelUntold(), router).Gateway!.Source)));
    }

    // A link that has only IPv6 has a gateway the system resolved nothing for in this way: what it holds is for
    // IPv4, and is not taken for the IPv6 gateway's.
    [Fact]
    public void An_ipv6_gateway_is_not_told_by_what_the_system_resolved_for_ipv4()
    {
        var table = Table([Through("::/0", "fe80::1", Link), DirectlyOn("fe80::/64", Link, RouteTraits.Scoped), DirectlyOn("2001:db8:20:37::/64", Link)]);
        var known = KnownNetworks.None.Seeing(new NetworkIdentity(Address("fe80::1"), Range("fe80::/64")), Hardware(RouterAt), FirstSeen);

        var notTold = NotTold(table, Resolved(), known);

        Assert.Equal(RouteNotToldReason.NoNeighbourEntry, notTold.Reason);
        Assert.EndsWith("What the system's configuration holds is the hardware address the system resolved for 192.168.20.1, which is not this gateway, so it says nothing of it.", notTold.Because, StringComparison.Ordinal);
    }

    // SECURITY INVARIANT: nothing is in order on a table that was cut short. A table that holds more routes than
    // are read and shows no entry for the gateway may hold one in what was not read, and the kernel's entry is
    // the one that counts: so the check cannot tell, as before, and what the system resolved is not used.
    [Fact]
    public void A_table_cut_short_without_the_gateways_entry_is_not_made_up_for_by_what_the_system_resolved()
    {
        var cut = BehindTheTunnelUntold() with { CutShort = true };

        var survey = Survey(cut, Resolved());

        Assert.Equal(RouteNotToldReason.TooMuch, Assert.IsType<RouteCheckNotTold>(survey.Of(RouteCheck.Gateway)).Reason);
        Assert.Equal((null, null), (survey.Gateway!.HardwareAddress, survey.Gateway.Source));

        // An entry that was read and holds the stand-in was read: there the kernel did not tell, and the system's is used.
        var withheld = Untold("the stand-in") with { CutShort = true };
        Assert.Equal(HardwareAddressSource.SystemConfiguration, Survey(withheld, Resolved()).Gateway!.Source);
    }

    // The source is one of two, each by its name, and a gateway without a hardware address has none.
    [Fact]
    public void There_are_two_sources_and_each_has_its_number()
    {
        Assert.Equal(
            [(HardwareAddressSource.KernelNeighbourEntry, 1), (HardwareAddressSource.SystemConfiguration, 2)],
            Enum.GetValues<HardwareAddressSource>().Select(source => (source, (int)source)));
    }
}
