using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using SwitchBoard.Root.MacOS.Native;
using SwitchBoard.Root.MacOS.Network;
using static SwitchBoard.Root.MacOS.Routing.PfRouteMessageBuilder;

namespace SwitchBoard.Root.MacOS.Routing;

internal sealed record RouteEntry(RoutePrefix Prefix, uint Index, string? NextHop = null)
{
    internal byte[] Message(RouteOperation operation, int sequence) =>
        Build(Prefix, Index, sequence, Environment.ProcessId, operation, NextHop);
}

internal static class PfRouteTable
{
    private static int _sequence;

    internal static void Change(RouteEntry route, RouteOperation operation)
    {
        var bytes = route.Message(operation, Interlocked.Increment(ref _sequence));
        var fd = MacGuardTunnelDevice.OpenSocket(17, 3, 0); // PF_ROUTE, SOCK_RAW
        try
        {
            if (DarwinNative.Write(fd, bytes, (nuint)bytes.Length) != bytes.Length)
            {
                throw new IOException("The routing socket refused the route.");
            }
        }
        finally
        {
            DarwinNative.Close(fd);
        }
    }

    internal static byte[] Snapshot()
    {
        ReadOnlySpan<int> mib = [4, 17, 0, 0, 1, 0]; // CTL_NET, PF_ROUTE, NET_RT_DUMP
        nuint size = 0;
        if (DarwinNative.Sysctl(mib, 6, [], ref size, 0, 0) != 0 || size > 8 * 1024 * 1024)
        {
            throw new IOException("Could not size the routing table.");
        }

        size += 16384;
        var data = new byte[size];
        if (DarwinNative.Sysctl(mib, 6, data, ref size, 0, 0) != 0 || size > (nuint)data.Length)
        {
            throw new IOException("Could not observe the routing table.");
        }

        Array.Resize(ref data, (int)size);
        return data;
    }

    private static ReadOnlySpan<byte> TakeAddress(ref ReadOnlySpan<byte> payload)
    {
        if (payload.IsEmpty)
        {
            throw new IOException("Missing route address.");
        }

        var length = payload[0];
        var aligned = length == 0 ? 4 : (length + 3) & ~3;
        if (aligned > payload.Length)
        {
            throw new IOException("Truncated route address.");
        }

        var address = payload[..length];
        payload = payload[aligned..];
        return address;
    }

    // XNU shortens a netmask by omitting trailing zero bytes.
    internal static bool Contains(ReadOnlySpan<byte> table, RouteEntry route)
    {
        const int scoped = 0x1000000;
        const int reject = 0x8;
        const int blackhole = 0x1000;
        var prefix = route.Prefix;
        var family = prefix.IsIpv6 ? Ipv6 : Ipv4;
        var offset = prefix.IsIpv6 ? 8 : 4;
        var length = prefix.AddressBytes.Length;
        var gateway = route.NextHop is null ? null : route.Message(RouteOperation.Add, 0);
        while (!table.IsEmpty)
        {
            var size = table.Length >= HeaderLength ? BinaryPrimitives.ReadUInt16LittleEndian(table) : 0;
            if (size < HeaderLength || size > table.Length || table[2] != 5)
            {
                throw new IOException("Malformed routing table.");
            }

            var record = table[..size];
            table = table[size..];
            var flags = BinaryPrimitives.ReadInt32LittleEndian(record[8..]);
            if ((flags & (scoped | Static | 1 | reject | blackhole)) != (Static | 1) || (record[12] & 7) != 7 ||
                ((flags & Gateway) != 0) != (gateway is not null))
            {
                continue;
            }

            var data = record[HeaderLength..];
            var destination = TakeAddress(ref data);
            var hop = TakeAddress(ref data);
            var mask = TakeAddress(ref data);
            if (destination.Length < offset + length || destination[1] != family ||
                !destination.Slice(offset, length).SequenceEqual(prefix.AddressBytes) || mask.Length <= offset)
            {
                continue;
            }

            var used = Math.Min(length, mask.Length - offset);
            if (!mask.Slice(offset, used).SequenceEqual(prefix.NetmaskBytes[..used]) ||
                prefix.NetmaskBytes[used..].ContainsAnyExcept((byte)0))
            {
                continue;
            }

            if (gateway is null
                ? BinaryPrimitives.ReadUInt16LittleEndian(record[4..]) == route.Index &&
                    hop.Length >= 4 && hop[1] == Link && BinaryPrimitives.ReadUInt16LittleEndian(hop[2..]) == route.Index
                : (route.Index == 0 || BinaryPrimitives.ReadUInt16LittleEndian(record[4..]) == route.Index) &&
                    MatchesGateway(hop, gateway.AsSpan(HeaderLength + (prefix.IsIpv6 ? 28 : 16)), family,
                        BinaryPrimitives.ReadUInt16LittleEndian(record[4..])))
            {
                return true;
            }
        }

        return false;
    }

    private static bool MatchesGateway(ReadOnlySpan<byte> observed, ReadOnlySpan<byte> expected, byte family, ushort index)
    {
        if (observed.Length < expected[0] || observed[1] != family)
        {
            return false;
        }

        if (family == Ipv4)
        {
            return observed.Slice(4, 4).SequenceEqual(expected.Slice(4, 4));
        }

        var scope = BinaryPrimitives.ReadUInt32LittleEndian(expected[24..]);
        if (scope == 0)
        {
            return observed.Slice(8, 16).SequenceEqual(expected.Slice(8, 16));
        }

        // XNU can embed the link-local scope in the second 16-bit word of the address.
        var embedded = BinaryPrimitives.ReadUInt16BigEndian(observed[10..]);
        var explicitScope = BinaryPrimitives.ReadUInt32LittleEndian(observed[24..]);
        return scope == index && (embedded == 0 || embedded == scope) && (explicitScope == 0 || explicitScope == scope) &&
            observed.Slice(8, 2).SequenceEqual(expected.Slice(8, 2)) && observed.Slice(12, 12).SequenceEqual(expected.Slice(12, 12));
    }

    internal static void Verify(IEnumerable<RouteEntry> routes)
    {
        var snapshot = Snapshot();
        if (routes.Any(route => !Contains(snapshot, route)))
        {
            throw new IOException("An installed route could not be verified.");
        }
    }

    internal static PrimaryGateways ReadPrimaryGateways(string? guardInterfaceName, string? engineInterfaceName)
    {
        var guardIndex = ResolveOptionalIndex(guardInterfaceName);
        var engineIndex = ResolveOptionalIndex(engineInterfaceName);
        return ParsePrimaryGateways(Snapshot(), guardIndex, engineIndex, static idx => DarwinNative.TryGetInterfaceName(idx));
    }

    // SECURITY INVARIANT: INV-GUARD-ROUTES-DISJOINT
    // Only physical macOS L2 uplinks (en*, vlan*, bond*) are eligible for excluded-route default gateways;
    // virtual/tunnel/peer-to-peer/loopback interfaces (utun*, ipsec*, ppp*, lo*, bridge*, awdl*, llw*, anpi*, ap*, nan*, gif*, stf*) are skipped.
    internal static bool IsPhysicalInterfaceName(string? name)
    {
        if (string.IsNullOrEmpty(name))
        {
            return false;
        }

        ReadOnlySpan<char> suffix;
        if (name.StartsWith("en", StringComparison.Ordinal))
        {
            suffix = name.AsSpan(2);
        }
        else if (name.StartsWith("vlan", StringComparison.Ordinal))
        {
            suffix = name.AsSpan(4);
        }
        else if (name.StartsWith("bond", StringComparison.Ordinal))
        {
            suffix = name.AsSpan(4);
        }
        else
        {
            return false;
        }

        if (suffix.IsEmpty || suffix.Length > 4 || (suffix.Length > 1 && suffix[0] == '0'))
        {
            return false;
        }

        return !suffix.ContainsAnyExceptInRange('0', '9');
    }

    internal static PrimaryGateways ParsePrimaryGateways(
        ReadOnlySpan<byte> table,
        ushort guardIfIndex,
        ushort engineIfIndex,
        Func<ushort, string?>? resolveInterfaceName = null)
    {
        const int rtfUp = 0x1;
        const int rtfReject = 0x8;
        const int rtfBlackhole = 0x1000;
        const int rtfScoped = 0x1000000;
        var resolveName = resolveInterfaceName ?? (static idx => DarwinNative.TryGetInterfaceName(idx));
        PrimaryGateway? ipv4Gateway = null;
        PrimaryGateway? ipv6Gateway = null;
        Span<byte> addrBytes = stackalloc byte[16];

        while (!table.IsEmpty)
        {
            var size = table.Length >= HeaderLength ? BinaryPrimitives.ReadUInt16LittleEndian(table) : 0;
            if (size < HeaderLength || size > table.Length || table[2] != 5)
            {
                throw new IOException("Malformed routing table.");
            }

            var record = table[..size];
            table = table[size..];

            var flags = BinaryPrimitives.ReadInt32LittleEndian(record[8..]);
            if ((flags & (rtfUp | Gateway | rtfScoped | rtfReject | rtfBlackhole)) != (rtfUp | Gateway))
            {
                continue;
            }

            var addrs = BinaryPrimitives.ReadInt32LittleEndian(record[12..]);
            if ((addrs & 0x7) != 0x7) // RTA_DST | RTA_GATEWAY | RTA_NETMASK
            {
                continue;
            }

            var ifIndex = BinaryPrimitives.ReadUInt16LittleEndian(record[4..]);
            var ifName = ifIndex == 0 || ifIndex == guardIfIndex || ifIndex == engineIfIndex
                ? null
                : resolveName(ifIndex);
            if (!IsPhysicalInterfaceName(ifName))
            {
                continue;
            }

            var data = record[HeaderLength..];
            var destination = TakeAddress(ref data);
            var hop = TakeAddress(ref data);
            var mask = TakeAddress(ref data);

            if (ipv4Gateway is null
                && destination.Length >= 8
                && destination[1] == Ipv4
                && IsAllZero(destination.Slice(4, 4))
                && IsZeroMask(mask, offset: 4, length: 4)
                && hop.Length >= 8
                && hop[1] == Ipv4)
            {
                var candidate = new IPAddress(hop.Slice(4, 4));
                var b0 = hop[4];
                if (b0 is not (0 or 127 or >= 224))
                {
                    ipv4Gateway = new PrimaryGateway(candidate.ToString(), ifIndex, ifName!);
                }
            }
            else if (ipv6Gateway is null
                     && destination.Length >= 24
                     && destination[1] == Ipv6
                     && IsAllZero(destination.Slice(8, 16))
                     && IsZeroMask(mask, offset: 8, length: 16)
                     && hop.Length >= 28
                     && hop[1] == Ipv6)
            {
                hop.Slice(8, 16).CopyTo(addrBytes);
                uint embeddedScope = 0;
                if (addrBytes[0] == 0xfe && (addrBytes[1] & 0xc0) == 0x80)
                {
                    embeddedScope = BinaryPrimitives.ReadUInt16BigEndian(addrBytes.Slice(2, 2));
                    addrBytes[2] = 0;
                    addrBytes[3] = 0;
                }

                var candidate = new IPAddress(addrBytes);
                if (!IPAddress.IsLoopback(candidate) && !candidate.IsIPv6Multicast && !candidate.Equals(IPAddress.IPv6Any))
                {
                    if (candidate.IsIPv6LinkLocal)
                    {
                        var explicitScope = BinaryPrimitives.ReadUInt32LittleEndian(hop[24..]);
                        var scope = explicitScope != 0 ? explicitScope : (embeddedScope != 0 ? embeddedScope : ifIndex);
                        if (scope is > 0 and <= ushort.MaxValue)
                        {
                            ipv6Gateway = new PrimaryGateway($"{candidate}%{scope.ToString(CultureInfo.InvariantCulture)}", ifIndex, ifName!);
                        }
                    }
                    else
                    {
                        ipv6Gateway = new PrimaryGateway(candidate.ToString(), ifIndex, ifName!);
                    }
                }
            }

            if (ipv4Gateway is not null && ipv6Gateway is not null)
            {
                break;
            }
        }

        return new PrimaryGateways(ipv4Gateway, ipv6Gateway);
    }

    private static ushort ResolveOptionalIndex(string? interfaceName)
    {
        if (string.IsNullOrEmpty(interfaceName))
        {
            return 0;
        }

        var index = DarwinNative.InterfaceIndex(interfaceName);
        return index <= ushort.MaxValue ? (ushort)index : (ushort)0;
    }

    private static bool IsAllZero(ReadOnlySpan<byte> bytes) => !bytes.ContainsAnyExcept((byte)0);

    private static bool IsZeroMask(ReadOnlySpan<byte> mask, int offset, int length)
    {
        if (mask.Length <= offset)
        {
            return true;
        }

        var count = Math.Min(length, mask.Length - offset);
        return !mask.Slice(offset, count).ContainsAnyExcept((byte)0);
    }
}
