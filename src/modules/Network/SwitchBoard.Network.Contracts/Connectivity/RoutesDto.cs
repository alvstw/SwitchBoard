namespace SwitchBoard.Network.Contracts.Connectivity;

/// <summary>
/// What this Mac's own route table, its gateway's neighbour entry, and the lease of its primary link say, as
/// they were last read: whether anything sends traffic around the tunnel, and whether the gateway is still the
/// machine it was. Every check is in exactly one of the three lists, so that what could not be looked at is
/// never read as all clear. It is evidence: nothing is changed because of it.
/// </summary>
/// <param name="AsOf">When the reading was taken. Null before the first one, and then every check is in <paramref name="CannotBeTold"/>.</param>
/// <param name="Verified">
/// Whether the reading was taken on a version of macOS its source was verified on. False on any other, and when
/// the version could not be told: a finding then still stands, and nothing is in <paramref name="InOrder"/>.
/// Null before the first reading.
/// </param>
/// <param name="VerifiedOn">The versions of macOS the source was verified on, in words.</param>
/// <param name="Findings">What was found: what matters now first, and then in the order of the checks.</param>
/// <param name="InOrder">What was looked at and found in order.</param>
/// <param name="CannotBeTold">What could not be told, each with why.</param>
/// <param name="Gateway">The gateway of the primary link as it is seen now, when a route names one.</param>
/// <param name="Changes">What changed between readings, newest first: a finding that appeared or went, a gateway that changed.</param>
public sealed record RoutesDto(
    DateTimeOffset? AsOf,
    bool? Verified,
    string VerifiedOn,
    IReadOnlyList<RouteFindingDto> Findings,
    IReadOnlyList<RouteCheckInOrderDto> InOrder,
    IReadOnlyList<RouteCheckNotToldDto> CannotBeTold,
    GatewayDto? Gateway,
    IReadOnlyList<RouteChangeDto> Changes);

/// <param name="Check">The check that found it.</param>
/// <param name="Severity">How much it matters: now, or worth knowing.</param>
/// <param name="Seen">What was seen, in SwitchBoard's words.</param>
/// <param name="Means">What it means for the person.</param>
/// <param name="Routes">The routes it is about, those that make it matter now first, at most <see cref="RouteConsts.MostRoutesListed"/> of them.</param>
/// <param name="RoutesNotListed">How many more routes it is about than are listed.</param>
/// <param name="Gateway">The gateway it is about, when it is about one.</param>
public sealed record RouteFindingDto(
    RouteCheck Check,
    RouteSeverity Severity,
    string Seen,
    string Means,
    IReadOnlyList<RouteDto> Routes,
    int RoutesNotListed,
    GatewayChangeDto? Gateway);

/// <summary>One route, as a finding names it.</summary>
/// <param name="Destination">The first address of the range it is for.</param>
/// <param name="PrefixLength">How many leading bits of the destination the range fixes.</param>
/// <param name="Interface">The interface it leaves by. Null for a route a lease carries when no link could be named.</param>
/// <param name="Gateway">The gateway it goes by. Null when the range is directly on the link.</param>
public sealed record RouteDto(string Destination, int PrefixLength, string? Interface, string? Gateway);

/// <summary>A gateway whose hardware address is another than it was.</summary>
/// <param name="Address">The gateway's address.</param>
/// <param name="HardwareAddress">Its hardware address now.</param>
/// <param name="HardwareAddressBefore">Its hardware address before.</param>
public sealed record GatewayChangeDto(string Address, string HardwareAddress, string HardwareAddressBefore);

/// <param name="Seen">What was seen, in SwitchBoard's words.</param>
public sealed record RouteCheckInOrderDto(RouteCheck Check, string Seen);

/// <param name="Because">Why it could not be told, in SwitchBoard's words.</param>
public sealed record RouteCheckNotToldDto(RouteCheck Check, RouteNotToldReason Reason, string Because);

/// <summary>The gateway of the primary link, as it is seen now.</summary>
/// <param name="Address">Its address.</param>
/// <param name="Interface">The interface it is reached by.</param>
/// <param name="Range">The range it is in, which the link is directly on. Null when no route says.</param>
/// <param name="HardwareAddress">Its hardware address now. Null when neither the kernel's table nor the system's configuration told one.</param>
/// <param name="HardwareAddressFirstSeen">The hardware address this network's gateway had when the network was first seen.</param>
/// <param name="FirstSeenAt">When this network was first seen since the program started.</param>
/// <param name="HardwareAddressSource">Where <paramref name="HardwareAddress"/> was read, which says what it is worth. Null when there is none.</param>
public sealed record GatewayDto(
    string Address,
    string Interface,
    string? Range,
    string? HardwareAddress,
    string? HardwareAddressFirstSeen,
    DateTimeOffset? FirstSeenAt,
    HardwareAddressSource? HardwareAddressSource);

/// <summary>One change between two readings.</summary>
/// <param name="At">When the reading that showed it was taken.</param>
/// <param name="Check">The check it is about.</param>
/// <param name="Route">The route it is about, when it is about one.</param>
/// <param name="Gateway">The gateway it is about, when it is about one.</param>
public sealed record RouteChangeDto(
    DateTimeOffset At,
    RouteChangeKind Kind,
    RouteCheck Check,
    RouteDto? Route,
    GatewayChangeDto? Gateway);
