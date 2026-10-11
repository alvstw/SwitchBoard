namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// What the lease of this Mac's primary link says that the rules look at: the classless static routes the
/// network's DHCP server sent with it.
/// </summary>
/// <param name="Held">Whether there is a lease at all. A link that is set by hand has none.</param>
/// <param name="ClasslessRoutes">The options that carry classless static routes, each as it was read. Empty when the lease carries none.</param>
public sealed record Lease(bool Held, IReadOnlyList<ClasslessRoutesOption> ClasslessRoutes)
{
    /// <summary>The primary link has no lease: its addresses are not from DHCP, or there is no primary link.</summary>
    public static Lease None { get; } = new(false, []);
}

/// <summary>One option of a lease that carries classless static routes.</summary>
/// <param name="Code">The option's number: 121, or 249 for the older form of the same.</param>
/// <param name="Routes">The routes it carries, as far as they were understood.</param>
/// <param name="Understood">Whether all of it was understood. An option that ends in the middle of a route was not.</param>
/// <param name="CutShort">Whether it carries more routes than were taken.</param>
public sealed record ClasslessRoutesOption(int Code, IReadOnlyList<PushedRoute> Routes, bool Understood, bool CutShort);

/// <summary>One route a lease tells this Mac to install.</summary>
/// <param name="Destination">The range it is for.</param>
/// <param name="Router">The router to send it to. Null when the lease says the range is directly on the link.</param>
public sealed record PushedRoute(AddressRange Destination, HostAddress? Router);
