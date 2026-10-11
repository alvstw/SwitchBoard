using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using static SwitchBoard.Network.Tests.Connectivity.MadeUpMac;

namespace SwitchBoard.Network.Tests.Connectivity;

/// <summary>What is remembered of the networks that were seen: each one's gateway, and no more of them than the cap.</summary>
public sealed class KnownNetworksTests
{
    private static readonly NetworkIdentity Home = new(Address(Router), Range("192.168.20.0/24"));

    private static NetworkIdentity Network(int number) => new(Address($"10.{number / 256}.{number % 256}.1"), Range($"10.{number / 256}.{number % 256}.0/24"));

    [Fact]
    public void A_network_keeps_the_hardware_address_it_was_first_seen_with_and_takes_the_latest_beside_it()
    {
        var later = FirstSeen.AddMinutes(5);

        var known = KnownNetworks.None.Seeing(Home, Hardware(RouterAt), FirstSeen);
        var again = known.Seeing(Home, Hardware("02:11:22:33:44:99"), later);

        Assert.Equal(new KnownNetwork(Home, Hardware(RouterAt), FirstSeen, Hardware(RouterAt), FirstSeen), known.Find(Home));
        Assert.Equal(new KnownNetwork(Home, Hardware(RouterAt), FirstSeen, Hardware("02:11:22:33:44:99"), later), again.Find(Home));
        Assert.Equal(1, again.Count);

        // It is a value: what was handed out before is as it was.
        Assert.Equal(Hardware(RouterAt), known.Find(Home)!.Latest);
        Assert.Null(KnownNetworks.None.Find(Home));
        Assert.Equal(0, KnownNetworks.None.Count);
    }

    // A network is its gateway's address and its range, both: either one alone is another network.
    [Fact]
    public void A_network_is_known_by_its_gateways_address_and_its_range_together()
    {
        var known = KnownNetworks.None.Seeing(Home, Hardware(RouterAt), FirstSeen);

        Assert.Null(known.Find(Home with { Range = Range("192.168.0.0/16") }));
        Assert.Null(known.Find(Home with { Gateway = Address("192.168.20.254") }));
        Assert.NotNull(known.Find(new NetworkIdentity(Address("192.168.20.1"), Range("192.168.20.99/24"))));
    }

    // SECURITY INVARIANT: what is remembered has a cap. However many networks a Mac is shown, it remembers no
    // more than that, and the one it forgets is the one it saw longest ago.
    [Fact]
    public void No_more_networks_are_remembered_than_the_cap_and_the_one_seen_longest_ago_goes_first()
    {
        Assert.Equal(64, RouteConsts.MostNetworksRemembered);
        Assert.Equal(RouteConsts.MostNetworksRemembered, KnownNetworks.Most);

        var known = KnownNetworks.None;
        for (var number = 0; number < KnownNetworks.Most; number++)
        {
            known = known.Seeing(Network(number), Hardware(RouterAt), FirstSeen.AddMinutes(number));
        }

        Assert.Equal(KnownNetworks.Most, known.Count);
        Assert.NotNull(known.Find(Network(0)));

        // The first network is seen again, so the second is now the one seen longest ago.
        known = known.Seeing(Network(0), Hardware(RouterAt), FirstSeen.AddDays(1));
        known = known.Seeing(Network(1000), Hardware(RouterAt), FirstSeen.AddDays(2));

        Assert.Equal(KnownNetworks.Most, known.Count);
        Assert.NotNull(known.Find(Network(0)));
        Assert.Null(known.Find(Network(1)));
        Assert.NotNull(known.Find(Network(2)));
        Assert.NotNull(known.Find(Network(1000)));

        // Far beyond the cap it is still the cap, and what is kept is what was seen last.
        for (var number = 2000; number < 2000 + (10 * KnownNetworks.Most); number++)
        {
            known = known.Seeing(Network(number), Hardware(RouterAt), FirstSeen.AddDays(3).AddMinutes(number));
        }

        Assert.Equal(KnownNetworks.Most, known.Count);
        Assert.Null(known.Find(Network(0)));
        Assert.NotNull(known.Find(Network(2000 + (10 * KnownNetworks.Most) - 1)));
        Assert.Null(known.Find(Network(2000)));
    }

    // A network that was forgotten is seen for the first time when it is met again: with whatever its gateway
    // answers at then, and nothing is in order by it.
    [Fact]
    public void A_network_that_was_forgotten_is_first_seen_again_when_it_is_met()
    {
        var known = KnownNetworks.None.Seeing(Home, Hardware(RouterAt), FirstSeen);
        for (var number = 0; number < KnownNetworks.Most; number++)
        {
            known = known.Seeing(Network(number), Hardware(RouterAt), FirstSeen.AddMinutes(number + 1));
        }

        Assert.Null(known.Find(Home));

        var survey = RouteRules.Survey(Read(BehindTheTunnel()), TunnelOn, known);

        Assert.Equal(RouteNotToldReason.FirstSeenNow, Assert.IsType<RouteCheckNotTold>(survey.Of(RouteCheck.Gateway)).Reason);
    }
}
