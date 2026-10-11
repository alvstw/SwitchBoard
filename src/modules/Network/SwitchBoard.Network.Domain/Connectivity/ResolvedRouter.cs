namespace SwitchBoard.Network.Domain.Connectivity;

/// <summary>
/// The router of this Mac's primary service for IPv4 as the system's configuration holds it: the address the
/// system resolved a hardware address for when it configured the link, that hardware address, and the
/// interface of the service.
/// </summary>
/// <remarks>
/// It is what the system resolved then, and not what the kernel sends to now. It is another address once the
/// link is configured again and another machine answers for the router. It need not move when only this Mac's
/// neighbour cache is deceived afterwards. So it is read as input and used only where the kernel hands no
/// usable neighbour entry over, and whatever is said by it says where it came from.
/// </remarks>
public sealed record ResolvedRouter(HostAddress Address, HardwareAddress HardwareAddress, InterfaceName Interface);

/// <summary>
/// What the system's configuration says of the router it resolved for the primary service: one, or that it
/// holds none. That it could not be read is neither, and is said by <see cref="Observed{T}"/>.
/// </summary>
/// <param name="Router">Null when it holds none: there is no primary service for IPv4, or the system has resolved no router for it.</param>
public sealed record RouterSaid(ResolvedRouter? Router)
{
    /// <summary>The system's configuration holds no router that it resolved.</summary>
    public static RouterSaid Nothing { get; } = new((ResolvedRouter?)null);
}
