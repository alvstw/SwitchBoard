namespace SwitchBoard.Network.Domain.Engine;

/// <summary>
/// Whether this Mac has a global IPv6 address now: one that the Internet can be reached from, on an interface
/// that is up. It decides whether a tunnel that carries no IPv6 is a leak now.
/// </summary>
/// <param name="HasGlobalAddress">Null when this Mac's interfaces could not be read.</param>
/// <param name="Interface">The interface that has one, when one has.</param>
public sealed record MachineIpv6(bool? HasGlobalAddress, string? Interface)
{
    /// <summary>This Mac's interfaces could not be read. It counts as neither having one nor having none.</summary>
    public static MachineIpv6 NotRead { get; } = new(null, null);

    public static MachineIpv6 NoGlobalAddress { get; } = new(false, null);

    public static MachineIpv6 GlobalAddressOn(string interfaceName) => new(true, interfaceName);
}
