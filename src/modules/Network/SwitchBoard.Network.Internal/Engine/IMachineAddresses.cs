using SwitchBoard.Network.Domain.Engine;

namespace SwitchBoard.Network.Internal.Engine;

/// <summary>
/// This Mac's own addresses, as far as the leak audit has to know them. An adapter to the operating system
/// answers; reading them sends nothing.
/// </summary>
public interface IMachineAddresses
{
    /// <summary>
    /// Whether this Mac has a global IPv6 address now. It never throws for what it finds: interfaces that
    /// cannot be read, or not in time, are <see cref="MachineIpv6.NotRead"/>, which is neither yes nor no.
    /// </summary>
    Task<MachineIpv6> ReadIpv6Async(CancellationToken cancellationToken);
}
