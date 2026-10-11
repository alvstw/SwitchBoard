using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace SwitchBoard.Network.MacOS;

/// <summary>Where this Mac would send a packet, asked of the kernel's own routing. Asking sends nothing.</summary>
internal static class MachineRoute
{
    /// <summary>
    /// Whether this Mac would send a packet for a public address out of the interface of that name. A UDP
    /// socket that is connected and never written to sends nothing, and the address the kernel gives it is the
    /// address of the interface the route lands on.
    /// </summary>
    public static bool LandsOn(string device)
    {
        try
        {
            var named = NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(candidate => candidate.Name == device);
            if (named is null)
            {
                return false;
            }

            var own = named.GetIPProperties().UnicastAddresses.Select(address => address.Address).ToList();
            using var lookup = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);

            // An address reserved for documentation: public as far as routing goes, and nobody's.
            lookup.Connect(new IPEndPoint(IPAddress.Parse("192.0.2.1"), 9));
            return lookup.LocalEndPoint is IPEndPoint leaving && own.Contains(leaving.Address);
        }
        catch (Exception unavailable) when (unavailable is SocketException or NetworkInformationException)
        {
            // No route at all, or the interface went away while it was looked at: the route does not land on it.
            return false;
        }
    }
}
