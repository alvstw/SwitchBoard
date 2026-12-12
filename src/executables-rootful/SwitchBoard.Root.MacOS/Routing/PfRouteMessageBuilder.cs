using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace SwitchBoard.Root.MacOS.Routing;

public enum RouteOperation : byte
{
    Add = 1,
    Delete = 2,
}

public static class PfRouteMessageBuilder
{
    internal const int HeaderLength = 92;
    internal const byte Ipv4 = 2;
    internal const byte Ipv6 = 30;
    internal const byte Link = 18;
    internal const int Static = 0x800;
    internal const int Gateway = 2;

    /// <summary>For gateway routes XNU resolves the outgoing physical interface from the next hop.</summary>
    public static byte[] Build(RoutePrefix prefix, uint interfaceIndex, int sequence, int processId,
        RouteOperation operation = RouteOperation.Add, string? gateway = null)
    {
        if (!Enum.IsDefined(operation) || prefix.ValidateNonZeroRoute().IsFailure ||
            gateway is null && interfaceIndex is 0 or > ushort.MaxValue)
        {
            throw new ArgumentException("Invalid route or interface.");
        }

        var length = prefix.IsIpv6 ? 28 : 16;
        var gatewayLength = gateway is null ? 20 : length;
        var bytes = new byte[HeaderLength + length * 2 + gatewayLength];
        BinaryPrimitives.WriteUInt16LittleEndian(bytes, (ushort)bytes.Length);
        bytes[2] = 5;
        bytes[3] = (byte)operation;
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(8), 1 | Static | (gateway is null ? 0 : Gateway));
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(12), 7);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(16), processId);
        BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan(20), sequence);
        WriteAddress(bytes.AsSpan(HeaderLength), prefix.AddressBytes);
        var hop = bytes.AsSpan(HeaderLength + length, gatewayLength);
        if (gateway is null)
        {
            hop[0] = 20;
            hop[1] = Link;
            BinaryPrimitives.WriteUInt16LittleEndian(hop[2..], (ushort)interfaceIndex);
        }
        else
        {
            // Avoid resolving a named zone in this pure serializer. A link-local gateway needs its numeric zone.
            var zone = gateway.IndexOf('%');
            if (gateway.Length is 0 or > 64 || gateway.AsSpan().ContainsAny('[', ']') ||
                zone >= 0 && (zone == gateway.Length - 1 || gateway.AsSpan(zone + 1).ContainsAnyExceptInRange('0', '9')) ||
                !IPAddress.TryParse(gateway, out var address) ||
                (address.AddressFamily == AddressFamily.InterNetworkV6) != prefix.IsIpv6 ||
                !prefix.IsIpv6 && (address.ToString() != gateway || address.GetAddressBytes()[0] is 0 or >= 224) ||
                address.IsIPv4MappedToIPv6 || IPAddress.IsLoopback(address) || address.IsIPv6Multicast ||
                address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any) ||
                address.IsIPv6LinkLocal && address.ScopeId is 0 or > ushort.MaxValue ||
                !address.IsIPv6LinkLocal && zone >= 0)
            {
                throw new ArgumentException("Invalid physical gateway.", nameof(gateway));
            }

            WriteAddress(hop, address.GetAddressBytes());
            if (prefix.IsIpv6)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(hop[24..], (uint)address.ScopeId);
            }
        }

        WriteAddress(bytes.AsSpan(HeaderLength + length + gatewayLength), prefix.NetmaskBytes);
        return bytes;
    }

    internal static void WriteAddress(Span<byte> destination, ReadOnlySpan<byte> address)
    {
        var v6 = address.Length == 16;
        destination[0] = v6 ? (byte)28 : (byte)16;
        destination[1] = v6 ? Ipv6 : Ipv4;
        address.CopyTo(destination[(v6 ? 8 : 4)..]);
    }
}
