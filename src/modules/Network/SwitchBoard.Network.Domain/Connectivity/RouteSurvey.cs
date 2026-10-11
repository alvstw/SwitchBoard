using SwitchBoard.Network.Contracts.Connectivity;

namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// What every check found in one reading of this Mac's routes. A check ends in exactly one of three ways, a
/// finding, in order, or not told, and every check there is ends in one, so a survey never reads as all clear
/// where it could not look. It is evidence. Nothing is changed by it or because of it.
/// </summary>
/// <param name="Outcomes">One for each check, in the order of <see cref="RouteRules.Checks"/>.</param>
/// <param name="Gateway">The gateway of the primary link as the table shows it, when a route names one.</param>
public sealed record RouteSurvey(IReadOnlyList<RouteCheckOutcome> Outcomes, GatewaySeen? Gateway)
{
    /// <summary>What was found: what matters now first, and then in the order of the checks.</summary>
    public IEnumerable<RouteFinding> Findings => Outcomes.OfType<RouteFinding>().OrderBy(finding => finding.Severity);

    public IEnumerable<RouteCheckInOrder> InOrder => Outcomes.OfType<RouteCheckInOrder>();

    public IEnumerable<RouteCheckNotTold> CannotBeTold => Outcomes.OfType<RouteCheckNotTold>();

    /// <summary>How one check ended.</summary>
    public RouteCheckOutcome Of(RouteCheck check) => Outcomes.Single(outcome => outcome.Check == check);

    /// <summary>
    /// The survey of a reading that never was: no check could tell, each for the same reason. It is what there
    /// is before the first reading, and it is never empty.
    /// </summary>
    public static RouteSurvey OfNothing(RouteNotToldReason why, string because) =>
        new([.. RouteRules.Checks.Select(check => new RouteCheckNotTold(check, why, because))], Gateway: null);
}

/// <summary>How one check ended.</summary>
public abstract record RouteCheckOutcome(RouteCheck Check);

/// <summary>One thing about this Mac's routes, its lease, or its gateway that is not as it should be.</summary>
/// <param name="Severity">How much it matters: now, or worth knowing.</param>
/// <param name="Seen">What was seen, in SwitchBoard's words.</param>
/// <param name="Means">What it means for the person.</param>
/// <param name="Routes">The routes it is about, those that make it matter now first, at most <see cref="RouteConsts.MostRoutesListed"/> of them.</param>
/// <param name="RoutesNotListed">How many more routes it is about than are listed.</param>
/// <param name="Gateway">The gateway it is about, when it is about one.</param>
public sealed record RouteFinding(
    RouteCheck Check,
    RouteSeverity Severity,
    string Seen,
    string Means,
    IReadOnlyList<FoundRoute> Routes,
    int RoutesNotListed,
    GatewayChange? Gateway) : RouteCheckOutcome(Check);

/// <summary>The check looked, and found what it looks at in order.</summary>
/// <param name="Seen">What was seen, in SwitchBoard's words.</param>
public sealed record RouteCheckInOrder(RouteCheck Check, string Seen) : RouteCheckOutcome(Check);

/// <summary>The check could not tell. This is never the same as in order.</summary>
/// <param name="Because">Why, in SwitchBoard's words.</param>
public sealed record RouteCheckNotTold(RouteCheck Check, RouteNotToldReason Reason, string Because) : RouteCheckOutcome(Check);

/// <summary>One route as a finding names it: which range, by which interface, by which gateway.</summary>
/// <param name="Interface">Null for a route a lease carries that is not in the table, so that no interface is known for it.</param>
/// <param name="Gateway">Null when the range is directly on the link.</param>
public sealed record FoundRoute(AddressRange Destination, InterfaceName? Interface, HostAddress? Gateway)
{
    public static FoundRoute Of(Route route) => new(route.Destination, route.Interface, route.Gateway);
}

/// <summary>A gateway whose hardware address is another than it was.</summary>
public sealed record GatewayChange(HostAddress Address, HardwareAddress Now, HardwareAddress Before);

/// <summary>The gateway of the primary link, as one reading of the table shows it.</summary>
/// <param name="Range">The range it is in, which the link is directly on. Null when no route says.</param>
/// <param name="HardwareAddress">Its hardware address. Null when neither the kernel's table nor the system's configuration told one.</param>
/// <param name="Source">Where the hardware address was read, which says what it is worth. Null exactly when there is none.</param>
public sealed record GatewaySeen(HostAddress Address, InterfaceName Interface, AddressRange? Range, HardwareAddress? HardwareAddress, HardwareAddressSource? Source)
{
    /// <summary>What its network is known by, when the table says which range it is in.</summary>
    public NetworkIdentity? Network => Range is { } range ? new NetworkIdentity(Address, range) : null;
}

/// <summary>The link this Mac's traffic leaves by when no tunnel takes it: the one its route for everything names.</summary>
/// <param name="Gateway">The gateway that route names. Null when it names the link and no gateway on it.</param>
public sealed record PrimaryLink(InterfaceName Interface, HostAddress? Gateway);

/// <summary>What a route comes to when the rules ask whether traffic can leave by it around the tunnel.</summary>
public enum RouteReckoning
{
    /// <summary>Traffic to its range leaves by it, by another interface than the tunnel's.</summary>
    CarriesTraffic = 1,

    /// <summary>The kernel does not use it.</summary>
    NotUp = 2,

    /// <summary>It refuses or drops what is sent by it, so nothing leaves by it.</summary>
    Refusing = 3,

    /// <summary>It is only for traffic a program has bound to its interface, as the engine binds its own.</summary>
    Scoped = 4,

    /// <summary>It leaves by the tunnel's own device.</summary>
    TheTunnels = 5,

    /// <summary>It stays on this Mac: its interface is the loopback, or its destination is.</summary>
    Loopback = 6,

    /// <summary>Its destination is an address of this Mac's own.</summary>
    ThisMacsOwn = 7,

    /// <summary>It is one neighbour's entry.</summary>
    Neighbour = 8,

    /// <summary>The kernel made it out of another route, and that route is the one that is judged.</summary>
    Cloned = 9,

    /// <summary>Its destination is link-local: it cannot be routed off the link.</summary>
    LinkLocal = 10,

    /// <summary>Its destination is multicast.</summary>
    Multicast = 11,

    /// <summary>Its destination is a broadcast address.</summary>
    Broadcast = 12,

    /// <summary>It is the route to a gateway itself, directly on the link the gateway is on.</summary>
    TheGatewaysOwn = 13,

    /// <summary>Its range is directly on the primary link. The check of that link's own range judges it.</summary>
    OnThePrimaryLink = 14,

    /// <summary>Its range is directly on another link, and is one a link may call its own.</summary>
    ALinksOwnRange = 15,
}
