using System.Globalization;
using System.Net;
using SwitchBoard.Network.Domain.Connectivity;

namespace SwitchBoard.Network.Tests.Connectivity;

/// <summary>
/// A Mac that does not exist, for the rules to look at: its routes, its neighbours, and its lease, in the shapes
/// a Mac behind an engine's tunnel has them. Every address is made up: the link's own range is a private one,
/// what stands for the Internet is from the ranges kept for documentation, and no hardware address is anyone's.
/// </summary>
internal static class MadeUpMac
{
    /// <summary>The interface the engine names as its tunnel.</summary>
    public const string Tunnel = "utun8";

    /// <summary>The primary link.</summary>
    public const string Link = "en0";

    /// <summary>The primary link's gateway, and the hardware address it answers at.</summary>
    public const string Router = "192.168.20.1";

    public const string RouterAt = "02:11:22:33:44:01";

    /// <summary>What the tunnel's routes go by: the tunnel's own address.</summary>
    public const string TunnelAddress = "198.18.0.1";

    public static readonly TunnelSaid TunnelOn = TunnelSaid.On(Interface(Tunnel));

    public static HostAddress Address(string text)
    {
        Assert.True(HostAddress.TryFromBytes(IPAddress.Parse(text).GetAddressBytes(), out var address), $"'{text}' is no address.");
        return address;
    }

    /// <summary>A range written as an address, a stroke, and how many leading bits it fixes.</summary>
    public static AddressRange Range(string text)
    {
        var parts = text.Split('/');
        Assert.True(AddressRange.TryCreate(Address(parts[0]), int.Parse(parts[1], CultureInfo.InvariantCulture), out var range), $"'{text}' is no range.");
        return range;
    }

    public static HardwareAddress Hardware(string text)
    {
        var bytes = text.Split(':').Select(part => byte.Parse(part, NumberStyles.HexNumber, CultureInfo.InvariantCulture)).ToArray();
        Assert.True(HardwareAddress.TryFromBytes(bytes, out var address), $"'{text}' is no hardware address.");
        return address;
    }

    public static InterfaceName Interface(string name) => InterfaceName.Create(name).Value;

    /// <summary>A route that hands its range to a gateway.</summary>
    public static Route Through(string range, string gateway, string by, RouteTraits also = RouteTraits.None) =>
        new(Range(range), Interface(by), Address(gateway), null, RouteTraits.Up | RouteTraits.ThroughGateway | also);

    /// <summary>A route whose range is directly on its link.</summary>
    public static Route DirectlyOn(string range, string by, RouteTraits also = RouteTraits.None) =>
        new(Range(range), Interface(by), null, null, RouteTraits.Up | also);

    /// <summary>One neighbour's entry: an address on the link, and the hardware address it answers at, when there is one.</summary>
    public static Route Neighbour(string address, string by, string? at, RouteTraits also = RouteTraits.None) =>
        new(AddressRange.Of(Address(address)), Interface(by), null, at is null ? null : Hardware(at), RouteTraits.Up | RouteTraits.Neighbour | also);

    /// <summary>
    /// The eight routes mihomo installs by its tunnel in place of one route for everything, for each family it
    /// carries: each half as wide as the one before, together every address but the lowest /8.
    /// </summary>
    public static IEnumerable<Route> TheTunnelsRoutes(bool ipv6 = false, string by = Tunnel)
    {
        string[] ipv4 = ["1.0.0.0/8", "2.0.0.0/7", "4.0.0.0/6", "8.0.0.0/5", "16.0.0.0/4", "32.0.0.0/3", "64.0.0.0/2", "128.0.0.0/1"];
        foreach (var range in ipv4)
        {
            yield return Through(range, TunnelAddress, by);
        }

        if (!ipv6)
        {
            yield break;
        }

        string[] six = ["100::/8", "200::/7", "400::/6", "800::/5", "1000::/4", "2000::/3", "4000::/2", "8000::/1"];
        foreach (var range in six)
        {
            yield return Through(range, "fdfe:dcba:9876::1", by);
        }
    }

    /// <summary>
    /// What a Mac on an ordinary network has in its table whatever the engine does: its loopback, the link's
    /// own range and the link-local one, the gateway with its own route and its neighbour's entry, this Mac's
    /// own address, and the multicast and broadcast entries a link brings.
    /// </summary>
    public static IEnumerable<Route> TheLinksRoutes(string routerAt = RouterAt) =>
    [
        Through("0.0.0.0/0", Router, Link),
        Through("127.0.0.0/8", "127.0.0.1", "lo0"),
        Through("127.0.0.1/32", "127.0.0.1", "lo0", RouteTraits.ThisMacsOwn),
        DirectlyOn("169.254.0.0/16", Link),
        DirectlyOn("192.168.20.0/24", Link),
        DirectlyOn("192.168.20.1/32", Link),
        Neighbour(Router, Link, routerAt),
        DirectlyOn("192.168.20.37/32", Link),
        Neighbour("192.168.20.37", "lo0", "02:11:22:33:44:37", RouteTraits.ThisMacsOwn),
        Neighbour("192.168.20.255", Link, "ff:ff:ff:ff:ff:ff", RouteTraits.Broadcast),
        DirectlyOn("224.0.0.0/4", Link, RouteTraits.Multicast),
        DirectlyOn("255.255.255.255/32", Link, RouteTraits.Broadcast),
        Through("::1/128", "::1", "lo0", RouteTraits.ThisMacsOwn),
        DirectlyOn("fe80::/64", Link, RouteTraits.Scoped),
        DirectlyOn("ff00::/8", Link, RouteTraits.Scoped | RouteTraits.Multicast),
    ];

    /// <summary>A Mac behind the engine's tunnel on an ordinary network, with whatever a test adds.</summary>
    public static RouteTable BehindTheTunnel(params Route[] more) => new([.. TheLinksRoutes(), .. TheTunnelsRoutes(), .. more], CutShort: false);

    public static RouteTable Table(params IEnumerable<Route>[] routes) => new([.. routes.SelectMany(some => some)], CutShort: false);

    /// <summary>What the system's configuration says when the system resolved no router: it was read, and holds none.</summary>
    public static Observed<RouterSaid> NothingResolved { get; } = Observed<RouterSaid>.Of(RouterSaid.Nothing);

    /// <summary>What the system's configuration says when the system resolved a router: its hardware address, the address that is for, and the link.</summary>
    public static Observed<RouterSaid> Resolved(string at = RouterAt, string router = Router, string by = Link) =>
        Observed<RouterSaid>.Of(new RouterSaid(new ResolvedRouter(Address(router), Hardware(at), Interface(by))));

    /// <summary>A reading whose table was read, whose primary link has no lease, and for whose router the system resolved nothing.</summary>
    public static RouteReading Read(RouteTable table) => new(Observed<RouteTable>.Of(table), Observed<Lease>.Of(Lease.None), NothingResolved);

    public static RouteReading Read(RouteTable table, Lease lease) => new(Observed<RouteTable>.Of(table), Observed<Lease>.Of(lease), NothingResolved);

    /// <summary>A reading whose table was read, with what the system's configuration says of the router it resolved.</summary>
    public static RouteReading Read(RouteTable table, Observed<RouterSaid> router) => new(Observed<RouteTable>.Of(table), Observed<Lease>.Of(Lease.None), router);

    /// <summary>
    /// The link's routes as macOS hands them to an account it does not tell neighbours to: no neighbour's entry
    /// for any address off this Mac, the gateway's among them.
    /// </summary>
    public static IEnumerable<Route> TheLinksRoutesWithoutNeighbours() =>
        TheLinksRoutes().Where(route => !route.Is(RouteTraits.Neighbour) || route.Is(RouteTraits.ThisMacsOwn));

    /// <summary>A Mac behind the engine's tunnel whose kernel hands no neighbour's entry over, with whatever a test adds.</summary>
    public static RouteTable BehindTheTunnelUntold(params Route[] more) => Table(TheLinksRoutesWithoutNeighbours(), TheTunnelsRoutes(), more);

    /// <summary>A lease that carries classless static routes in one option, each as a range and its router, or no router.</summary>
    public static Lease LeaseWith(int option, params (string Range, string? Router)[] routes) => new(
        Held: true,
        [new ClasslessRoutesOption(option, [.. routes.Select(route => new PushedRoute(Range(route.Range), route.Router is null ? null : Address(route.Router)))], Understood: true, CutShort: false)]);

    /// <summary>What is remembered once the made-up network has been seen with its gateway at a hardware address.</summary>
    public static KnownNetworks Remembering(string at = RouterAt, string router = Router, string range = "192.168.20.0/24") =>
        KnownNetworks.None.Seeing(new NetworkIdentity(Address(router), Range(range)), Hardware(at), FirstSeen);

    public static DateTimeOffset FirstSeen { get; } = new(2026, 10, 11, 8, 0, 0, TimeSpan.Zero);
}
