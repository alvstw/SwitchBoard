namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// What the kernel says of one route beside where it goes, in the model's words. A route can be several of
/// these at once.
/// </summary>
[Flags]
public enum RouteTraits
{
    None = 0,

    /// <summary>The kernel uses it.</summary>
    Up = 1,

    /// <summary>It hands its traffic to a gateway. Without this, its range is directly on the link.</summary>
    ThroughGateway = 2,

    /// <summary>It is the entry of one neighbour on the link: an address, and the hardware address it answers at.</summary>
    Neighbour = 4,

    /// <summary>It is for traffic that a program has bound to its interface, and for no other.</summary>
    Scoped = 8,

    /// <summary>Its destination is an address of this Mac's own.</summary>
    ThisMacsOwn = 16,

    /// <summary>Its destination is a link's broadcast address.</summary>
    Broadcast = 32,

    /// <summary>Its destination is a multicast address or range.</summary>
    Multicast = 64,

    /// <summary>The kernel made it for one destination out of another route, which is in the table as well.</summary>
    Cloned = 128,

    /// <summary>It refuses or drops what is sent by it.</summary>
    Refusing = 256,
}

/// <summary>
/// One route of this Mac's as the model sees it: the range it is for, the interface it leaves by, and the
/// gateway it goes by. A neighbour's entry is a route too, to one address, with a hardware address where a
/// gateway would be.
/// </summary>
/// <param name="Destination">The range it is for.</param>
/// <param name="Interface">The interface it leaves by.</param>
/// <param name="Gateway">The address it hands traffic to. Null when it names none: the range is directly on the link.</param>
/// <param name="HardwareAddress">For a neighbour's entry, the hardware address the neighbour answers at, when the table holds one.</param>
public sealed record Route(
    AddressRange Destination,
    InterfaceName Interface,
    HostAddress? Gateway,
    HardwareAddress? HardwareAddress,
    RouteTraits Traits)
{
    public bool Is(RouteTraits trait) => (Traits & trait) == trait;
}

/// <summary>This Mac's routes as they were read, neighbours' entries among them.</summary>
/// <param name="Routes">The routes, in the kernel's order.</param>
/// <param name="CutShort">Whether the table held more than were taken. What was not taken was not looked at.</param>
public sealed record RouteTable(IReadOnlyList<Route> Routes, bool CutShort);
