using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using SwitchBoard.Network.Contracts.Connectivity;
using SwitchBoard.Network.Domain.Connectivity;
using SwitchBoard.Network.Internal.Connectivity;

namespace SwitchBoard.Network.MacOS;

/// <summary>
/// Is there a physical interface that is up, with an address and a gateway? Never a tunnel or loopback. It reads
/// this machine's own interface table and sends nothing.
/// </summary>
internal sealed class LinkPrimaryProbe(Func<IReadOnlyList<MachineInterface>> read, TimeSpan deadline) : INetworkProbe
{
    /// <summary>How long reading the table may take. It is the system's own and waits for nothing off this machine.</summary>
    internal static readonly TimeSpan TableDeadline = TimeSpan.FromSeconds(1);

    // The rule has to hold on a Mac whose default route goes through a VPN's tunnel. There the physical interface
    // keeps its own address and its own gateway, and beside it stand a dozen interfaces that are up, some with
    // an address and a gateway of their own, and none of them a link. An interface is a link when all four hold:
    //
    // 1. It is up.
    // 2. It says it is a kind of link with a cable or a radio. This is a list of what counts, not of what does
    //    not: loopback, a tunnel, PPP, and whatever the system cannot name are out without being listed. A utun
    //    is of that last sort on a Mac, and a new kind of virtual interface starts out not counting.
    // 3. Its driver is not one of those that call themselves Ethernet or Wi-Fi on a Mac and lead nowhere outside.
    // 4. It has an address a program could use, and a gateway of that address's family.
    private static readonly NetworkInterfaceType[] KindsOfLink =
    [
        NetworkInterfaceType.Ethernet,
        NetworkInterfaceType.FastEthernetT,
        NetworkInterfaceType.FastEthernetFx,
        NetworkInterfaceType.GigabitEthernet,
        NetworkInterfaceType.Wireless80211,
        NetworkInterfaceType.Wwanpp,
        NetworkInterfaceType.Wwanpp2,
    ];

    // Drivers by name. The whole name is compared and not its beginning, so that en, which is every real port of
    // a Mac, can never be caught by a longer name, nor a name that is not listed by a shorter one.
    private static readonly string[] NeverALink =
    [
        // Loopback and the tunnels. Their kind rules them out already; they are named as well, so that neither
        // line is the only one that holds if a tunnel should ever say it is Ethernet.
        "lo", "utun", "gif", "stf", "ipsec", "ppp", "tun", "tap",

        // Wi-Fi's side channels: to devices nearby, and this machine as an access point.
        "awdl", "llw", "nan", "ap",

        // What the machine keeps to itself, and what joins interfaces or virtual machines to one another. A
        // bridge has an address when this machine is the others' gateway, which is the opposite of a way out.
        "anpi", "bridge", "vmenet", "vmnet", "vnic", "vboxnet", "feth",
    ];

    private static readonly char[] UnitNumber = ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];

    public ProbeKind Kind => ProbeKind.LinkPrimary;

    public async Task<ProbeReply> AskAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        try
        {
            // Read off the caller's thread and against a deadline. A table that cannot be read, or not in time,
            // is no evidence that the link is down: the probe has learned nothing, and says so.
            var table = await Task.Run(read, cancellationToken).WaitAsync(deadline, cancellationToken);
            return ProbeReply.From(table.Any(IsLink));
        }
        catch (NetworkInformationException)
        {
            return ProbeReply.CouldNotAsk;
        }
        catch (TimeoutException)
        {
            return ProbeReply.CouldNotAsk;
        }
    }

    internal static bool IsLink(MachineInterface candidate) =>
        candidate.Status == OperationalStatus.Up
        && KindsOfLink.Contains(candidate.Kind)
        && !NeverALink.Contains(DriverOf(candidate.Name), StringComparer.Ordinal)
        && candidate.Addresses.Any(address => IsUsable(address) && candidate.Gateways.Any(gateway => IsGatewayFor(address, gateway)));

    /// <summary>An interface's driver: its name without the unit number at its end. bridge100 is of bridge.</summary>
    private static string DriverOf(string name) => name.TrimEnd(UnitNumber);

    // An address an interface gives itself when nothing answered it, 169.254.0.0/16 or fe80::/10, is not one a
    // program can reach the outside from. An interface with only such an address has no address here.
    private static bool IsUsable(IPAddress address) => address.AddressFamily switch
    {
        AddressFamily.InterNetwork => !IsUnspecified(address) && !IPAddress.IsLoopback(address) && address.GetAddressBytes() is not [169, 254, ..],
        AddressFamily.InterNetworkV6 => !IsUnspecified(address) && !IPAddress.IsLoopback(address) && !address.IsIPv6LinkLocal,
        _ => false,
    };

    // An IPv4 address is no use beside a gateway that only speaks IPv6, so the two are matched by family. A
    // link-local gateway is the ordinary thing in IPv6 and counts; an address of all zeroes names no gateway.
    private static bool IsGatewayFor(IPAddress address, IPAddress gateway) =>
        gateway.AddressFamily == address.AddressFamily && !IsUnspecified(gateway);

    private static bool IsUnspecified(IPAddress address) => address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);
}
