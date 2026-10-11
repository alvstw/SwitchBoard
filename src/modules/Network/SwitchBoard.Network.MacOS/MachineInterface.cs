using System.Net;
using System.Net.NetworkInformation;

namespace SwitchBoard.Network.MacOS;

/// <summary>
/// One interface of this machine as <see cref="LinkPrimaryProbe"/> and <see cref="MachineAddresses"/> see it: its
/// name, the kind of link it says it is, whether it is up, and the addresses and gateways it has. Their rules
/// are written against this and not against the system, so that a test can lay out any table.
/// </summary>
internal sealed record MachineInterface(
    string Name,
    NetworkInterfaceType Kind,
    OperationalStatus Status,
    IReadOnlyList<IPAddress> Addresses,
    IReadOnlyList<IPAddress> Gateways)
{
    /// <summary>This machine's own table as the system gives it now. Reading it sends nothing.</summary>
    public static IReadOnlyList<MachineInterface> ReadAll() => [.. NetworkInterface.GetAllNetworkInterfaces().Select(Describe)];

    private static MachineInterface Describe(NetworkInterface found)
    {
        var properties = found.GetIPProperties();
        return new MachineInterface(
            found.Name,
            found.NetworkInterfaceType,
            found.OperationalStatus,
            [.. properties.UnicastAddresses.Select(unicast => unicast.Address)],
            [.. properties.GatewayAddresses.Select(gateway => gateway.Address)]);
    }
}
